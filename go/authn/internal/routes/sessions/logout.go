package sessions

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/authn/internal/sessions"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"k8s.io/client-go/rest"
)

// LogoutPath is on the public listener.
const LogoutPath = "/logout"

// Causes of a refused logout; a failure is SessionEndFailed.
const (
	CauseTokenExpired status.CauseType = "TokenExpired" // 401
	CauseTokenInvalid status.CauseType = "TokenInvalid" // 401
)

const (
	// logoutWork bounds what authn does for one logout: a browser is waiting.
	logoutWork = 2 * time.Second
	// logoutWait bounds the wait for valid-after to pass. An end sets it at most
	// two seconds ahead; one asked for with "before" can be a minute ahead, and
	// nobody waits that long.
	logoutWait = 3 * time.Second
	// logoutRetry is the Retry-After of a logout that was only partly completed.
	logoutRetry = time.Second
)

// LogoutOptions configure POST /logout. Options.Audience isn't used: the caller
// is a person.
type LogoutOptions struct {
	Options
	RestConfig   *rest.Config
	PublicKey    *rsa.PublicKey
	KeyID        string
	PreviousKeys []jwks.Key

	// wait is a test's; nil is waitFor.
	wait func(context.Context, time.Duration)
}

// LogoutResponse is the 200 answer of a logout.
type LogoutResponse struct {
	Ended bool `json:"ended"`
}

type logout struct {
	route
	owner TokenOwner
	wait  func(context.Context, time.Duration)
}

// LogoutRoute returns POST /logout (authn#192): a person ends all of their own
// sign-ins, on every device, with their own token. Nobody else's: the token
// says whose.
func LogoutRoute(opts LogoutOptions) routes.Route {
	wait := opts.wait
	if wait == nil {
		wait = waitFor
	}
	return &logout{route: route{rc: opts.RestConfig, opts: opts.Options, path: LogoutPath, name: "logout"},
		owner: NewTokenOwner(opts.PublicKey, opts.KeyID, opts.PreviousKeys), wait: wait}
}

// TokenOwner reads whose own sign-in token a request carries.
type TokenOwner struct{ keys keySet }

// NewTokenOwner accepts tokens signed with authn's key or one of its previous
// ones.
func NewTokenOwner(pub *rsa.PublicKey, kid string, previous []jwks.Key) TokenOwner {
	keys := keySet{kid: pub}
	for _, k := range previous {
		keys[k.KID] = k.Pub
	}
	return TokenOwner{keys: keys}
}

// keySet resolves authn's own verification keys by kid.
type keySet map[string]*rsa.PublicKey

func (k keySet) PublicKey(kid string) (*rsa.PublicKey, error) {
	if pub, ok := k[kid]; ok {
		return pub, nil
	}
	return nil, fmt.Errorf("no authn key with kid %q", kid)
}

func waitFor(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (r *logout) now() time.Time {
	if r.opts.Now != nil {
		return r.opts.Now()
	}
	return time.Now()
}

// Person is the person whose own sign-in token the request carries. A token
// that says it is somebody's but isn't theirs to sign out with (a delegated
// one, a service's, one addressed to an audience) is refused NotAPerson. An
// ended token is accepted: signing out is what it is still good for.
//
// The record holds what the verified token says, for that refusal too; its
// Username is empty when nothing was verified.
func (r TokenOwner) Person(req *http.Request) (sessions.SignOutRequest, auditlog.LogoutRecord, error) {
	var who sessions.SignOutRequest
	var rec auditlog.LogoutRecord
	unauthorized := func(cause status.CauseType, msg string) error {
		return status.CauseError{Code: http.StatusUnauthorized, Cause: cause, Err: errors.New(msg)}
	}
	bearer, ok := serviceaccount.BearerToken(req)
	if !ok {
		return who, rec, unauthorized(serviceaccount.CauseMissingBearer, "the person's token must be sent as Authorization: Bearer")
	}
	claims, err := jwtutil.ValidateClaimsWithKeySource(r.keys, bearer)
	switch {
	case errors.Is(err, jwtutil.ErrTokenExpired):
		return who, rec, unauthorized(CauseTokenExpired, "the token has expired: nothing was ended")
	case err != nil || claims.Username == "":
		return who, rec, unauthorized(CauseTokenInvalid, "the token isn't a valid authn token")
	}
	rec = auditlog.LogoutRecord{Username: claims.Username, Roles: claims.Groups, Principal: claims.Principal}
	if claims.Principal != jwtutil.PrincipalHuman || claims.Act != nil || len(claims.Audience) > 0 {
		return who, rec, notTheirs()
	}
	who.Username = claims.Username
	if claims.IssuedAt != nil {
		who.IssuedAt = claims.IssuedAt.Time
	}
	return who, rec, nil
}

// Challenge names the scheme a 401 asks for; it does nothing for another error.
func Challenge(wri http.ResponseWriter, err error) {
	if status.FromError(err).Code == http.StatusUnauthorized {
		wri.Header().Set("WWW-Authenticate", `Bearer realm="krateo"`)
	}
}

func notTheirs() error {
	return status.Refused(CauseNotAPerson, errors.New("only a person can sign out, with the token of their own sign-in"))
}

func (r *logout) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context())
		fail := func(err error) {
			status.LogFailure(*log, err).Msg("logout refused or failed")
			encode.Refusal(wri, err)
		}
		who, rec, err := r.owner.Person(req)
		// Every decision about a verified token is one record.
		record := func(outcome string, code int) {
			if rec.Username == "" {
				return
			}
			rec.Outcome, rec.StatusCode = outcome, code
			r.opts.Audit.Logout(req, rec)
		}
		if err != nil {
			Challenge(wri, err)
			record(audit.OutcomeDenied, http.StatusForbidden)
			fail(err)
			return
		}
		res, err := r.signOut(req.Context(), *log, who)
		rec.Ended, rec.Removed, rec.Remaining, rec.IssuedBefore = res.Ended, res.CredentialsRemoved, res.CredentialsRemaining, res.IssuedBefore
		switch {
		case errors.Is(err, sessions.ErrNotAPerson):
			record(audit.OutcomeDenied, http.StatusForbidden)
			fail(notTheirs())
			return
		case err != nil:
			// Answered at once, never after the wait: the caller repeats it.
			failure := failed(err)
			failure.RetryAfter = logoutRetry
			record(audit.OutcomeFailure, status.FromError(failure).Code)
			fail(failure)
			return
		}
		record(audit.OutcomeSuccess, http.StatusOK)
		log.Info().Bool("ended", res.Ended).Int("removed", res.CredentialsRemoved).Msg("logout done")
		// The access ended with the writes above. A sign-in that begins before
		// valid-after is refused, so the answer says "done" once it has passed:
		// whoever signs in again after it is let in.
		if d := res.IssuedBefore.Sub(r.now()); d > 0 {
			r.wait(req.Context(), min(d, logoutWait))
		}
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(wri).Encode(LogoutResponse{Ended: res.Ended})
	}
}

// signOut does the work within logoutWork. It doesn't stop when the caller goes
// away: a page that signs out is often closed right after.
func (r *logout) signOut(ctx context.Context, log zerolog.Logger, who sessions.SignOutRequest) (sessions.EndResult, error) {
	o, err := r.options(log)
	if err != nil {
		return sessions.EndResult{}, err
	}
	work, cancel := r.workContext(ctx)
	defer cancel()
	return sessions.SignOut(work, o, who)
}

// workContext is the work's own: it outlives the caller's, and is bounded.
func (r *logout) workContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), logoutWork)
}

// ClaimsReader reads whose a username's sessions are, from the person's Secrets
// (sessions.Claims): what the sign-out at a provider compares its answer with.
func ClaimsReader(rc *rest.Config, opts Options) func(context.Context, zerolog.Logger, string) ([]string, error) {
	r := &route{rc: rc, opts: opts}
	return func(ctx context.Context, log zerolog.Logger, username string) ([]string, error) {
		o, err := r.options(log)
		if err != nil {
			return nil, err
		}
		return sessions.Claims(ctx, o, username)
	}
}
