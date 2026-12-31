package auditlog

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// methodPassword is audit's authentication method for a checked password.
const methodPassword = audit.AuthenticationMethodPassword

// The record bodies of a refused sign-in: a closed set, never an error's text.
const (
	msgSignInRefused  = "sign-in refused"
	msgSignInRepeated = "sign-in refused, repeated"
)

// passwordLogin says whether action is a login whose caller proves a password:
// the basic and LDAP logins.
func passwordLogin(action string) bool {
	return action == audit.ActionAuthnLoginBasic || action == audit.ActionAuthnLoginLDAP
}

// policyCodeOf is the code a cluster policy declared for refusing err's write,
// "" when err is no policy refusal, the policy declared no valid code, or
// action is not one the audit schema lets carry policy_refused (a login or a
// step-up, or the delegated credential's).
func policyCodeOf(action string, err error) string {
	var ce status.CauseError
	if !errors.As(err, &ce) || ce.Cause != status.CauseCredentialRefused || !audit.ValidPolicyCode(ce.Declared) {
		return ""
	}
	if action == audit.ActionAuthnDelegateCredential || slices.Contains(audit.SignInActions(), action) {
		return ce.Declared
	}
	return ""
}

// Target is the account a refused attempt was made against, as stored, never
// as typed. Only a bad-password refusal carries one.
type Target struct {
	// Name is the account's name as authn stores or would store it.
	Name string
	// UID is the account object's UID, "" when it has none.
	UID string
}

// SignInError marks an error as a refused sign-in with its cause and target,
// so the route that answers can record it after the answer. It keeps err's
// text and chain: the answer is the one err alone would give.
type SignInError struct {
	Cause  SignInCause
	Target Target
	Err    error
}

func (e *SignInError) Error() string { return e.Err.Error() }
func (e *SignInError) Unwrap() error { return e.Err }

// Refusing marks err as a refused sign-in of cause against target.
func Refusing(err error, cause SignInCause, target Target) error {
	return &SignInError{Cause: cause, Target: target, Err: err}
}

// CauseOf is the sign-in cause of a refusal err: the one a route marked it
// with (Refusing), or the one its answer's cause says (statusCauses).
func CauseOf(err error) (SignInCause, Target, bool) {
	var se *SignInError
	if errors.As(err, &se) {
		return se.Cause, se.Target, true
	}
	var ce status.CauseError
	if errors.As(err, &ce) {
		if c, ok := statusCauses[ce.Cause]; ok {
			return c, Target{}, true
		}
	}
	return "", Target{}, false
}

// Attempt is one refused sign-in.
type Attempt struct {
	// Action is the krateo.action of the sign-in the caller attempted.
	Action string
	Cause  SignInCause
	// Target is the account of a SignInBadPassword refusal.
	Target Target
	// User is the caller's name when the caller is known (SignInAccountDisabled).
	User string
}

// limited says whether a refusal with reason is counted by the flood limit:
// the refusals of a caller nobody identified (audit.CallerUnknownReasons) and
// of a token that did not verify.
func limited(reason string) bool {
	if reason == audit.DenialReasonSubjectTokenInvalid || reason == audit.DenialReasonSubjectTokenExpired {
		return true
	}
	for _, r := range audit.CallerUnknownReasons() {
		if r == reason {
			return true
		}
	}
	return false
}

// RefusedBy records the refused sign-in err stands for, if it is one
// (CauseOf). Call it after the answer is written.
func (r *Recorder) RefusedBy(req *http.Request, action string, err error) {
	if r == nil || r.req == nil {
		return
	}
	cause, target, ok := CauseOf(err)
	if !ok {
		return
	}
	a := Attempt{Action: action, Cause: cause, Target: target}
	if cause == SignInAccountDisabled {
		// The caller is known: Target.Name is its name, not a target.
		a.User, a.Target = target.Name, Target{}
	}
	r.Refused(req, a)
}

// RefusedSubjectToken records a token presented to an exchange (action is
// ActionTokenExchange or ActionPAMExchange) that did not verify: err is what
// the verification returned (nil when it verified but held no username or
// expiry). An expired token is its own reason. A failure of authn's own keys
// is not a refused sign-in and is not recorded. Nothing of the token is read.
func (r *Recorder) RefusedSubjectToken(req *http.Request, action string, err error) {
	if r == nil || r.req == nil || errors.Is(err, jwtutil.ErrKeyUnavailable) {
		return
	}
	cause := SignInSubjectTokenInvalid
	if errors.Is(err, jwtutil.ErrTokenExpired) {
		cause = SignInSubjectTokenExpired
	}
	r.Refused(req, Attempt{Action: action, Cause: cause})
}

// Refused records one refused sign-in (authn#254). It carries only what authn
// established: never anything the caller typed. Call it after the answer is
// written; it writes on a context that survives the caller's disconnect.
//
// A refusal whose caller is unknown goes through the flood limit
// (limiter.go): the first few of a group are written, the rest are counted
// into one summary. A refusal of a known caller (the right password of a
// disabled account) is always written.
func (r *Recorder) Refused(req *http.Request, a Attempt) {
	if r == nil || r.req == nil || r.lim == nil {
		return
	}
	reason, ok := signInDenialReasons[a.Cause]
	if !ok {
		return
	}
	// The caller's disconnect must not drop the record; the request's values
	// (the session baggage, the span) stay.
	ctx := context.WithoutCancel(req.Context())
	ev := audit.Event{
		Action:       a.Action,
		Outcome:      audit.OutcomeDenied,
		DenialReason: reason,
		Message:      msgSignInRefused,
		Verb:         strings.ToLower(req.Method),
		HTTPMethod:   req.Method,
		// Like token.exchange, the record names no object: its target is the
		// path of the endpoint, no query.
		URLPath: req.URL.Path,
		Preview: audit.PreviewFalse,
	}
	if a.User != "" {
		ev.UserName = a.User
		if c, ok := audit.ParseClaim("human"); ok {
			ev.ActorClass = c
		}
		if passwordLogin(a.Action) {
			ev.AuthenticationMethods = []string{methodPassword}
		}
	}
	if a.Cause == SignInBadPassword {
		ev.AffectedUser, ev.AffectedUserUID = a.Target.Name, a.Target.UID
	}
	// Never the query of a basic login: its d parameter is the caller's.
	var keep []string
	if a.Action != audit.ActionAuthnLoginBasic {
		keep = queryParams[a.Action]
	}
	r.request(req, &ev, keep)

	r.handOff(ctx, ev, reason)
}

// handOff writes ev, or counts it when the flood limit applies to reason.
//
// The same cheap work on every path; what is left (the flood limit and the
// emit) runs independently of the handler, which does not wait for it, so
// nothing of it delays the answer.
func (r *Recorder) handOff(ctx context.Context, ev audit.Event, reason string) {
	at := r.lim.now()
	limit := limited(reason) && r.lim != nil
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if limit {
			var write bool
			if ev, write = r.lim.admit(ev, at); !write {
				return // counted into the group's summary
			}
		}
		r.req.Emit(ctx, ev)
	}()
}

// Wait blocks until every record handed off by Refused is written or counted.
// Tests call it; FlushSummaries does, bounded.
func (r *Recorder) Wait() {
	if r == nil || r.wg == nil {
		return
	}
	r.wg.Wait()
}
