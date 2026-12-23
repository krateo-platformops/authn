// Package exchange implements POST /exchange: a person's FRESH step-up token
// swapped for a short token addressed to ONE configured audience. The token
// keeps the person's username and groups unchanged and carries auth_time, so
// the consumer applies its own maximum age. It is never delegated (no act) and
// never a break-glass token (no pam_grant). See docs/behavior.md.
package exchange

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
)

const (
	// Path is the exchange's route, on the public listener.
	Path = "/exchange"

	// StepUpLevel is the assurance level the input token must carry.
	StepUpLevel = 2

	maxBody = 4 << 10

	// authTimeLeeway is how far in the future an auth_time may be on this
	// clock: the same 5s plumbing's CreateToken allows past a token's iat.
	authTimeLeeway = 5 * time.Second
)

// The causes of an exchange, the values of details.causes[0].reason
// (docs/api.md). Added, never renamed.
const (
	CauseTokenMissing       status.CauseType = "token_missing"        // 401
	CauseTokenInvalid       status.CauseType = "token_invalid"        // 401
	CauseInvalidRequest     status.CauseType = "invalid_request"      // 400
	CauseStepUpMissing      status.CauseType = "stepup_missing"       // 403
	CauseStepUpStale        status.CauseType = "stepup_stale"         // 403
	CauseAudienceNotAllowed status.CauseType = "audience_not_allowed" // 403
	CauseExchangeFailed     status.CauseType = "exchange_failed"      // 500
)

// Options configure the route. Config must hold at least one audience.
type Options struct {
	Config *Config

	PrivateKey   *rsa.PrivateKey
	KeyID        string
	PreviousKeys []jwks.Key

	Audit *auditlog.Recorder
	// Lookup and Naming read the person's session Secrets, whose valid-after
	// voids a token issued before the sign-in was ended (authn#260). Nil
	// Lookup compares nothing.
	Lookup kubeconfig.NameLookup
	Naming storage.Naming
	// Now is the clock of the checks; nil is time.Now. The token's own
	// iat/exp are stamped by plumbing's CreateToken from the real clock.
	Now func() time.Time

	// createToken signs the token; nil is jwtutil.CreateToken. A test seam for
	// the one failure the checks before it make unreachable.
	createToken func(jwtutil.CreateTokenOptions) (string, error)
}

// Route builds the exchange.
func Route(opts Options) (routes.Route, error) {
	if opts.Config == nil || len(opts.Config.Audiences) == 0 {
		return nil, errors.New("the audience exchange needs at least one audience")
	}
	if opts.PrivateKey == nil || opts.KeyID == "" {
		return nil, errors.New("the audience exchange needs the token signing key")
	}
	// The same rules as the file, for a Config built in code.
	seen := map[string]bool{}
	for _, a := range opts.Config.Audiences {
		if a.Audience == "" || IsReserved(a.Audience) || seen[a.Audience] ||
			a.TTL <= 0 || a.TTL > MaxDuration || a.StepUpMaxAge <= 0 || a.StepUpMaxAge > MaxDuration {
			return nil, fmt.Errorf("the audience exchange entry for %q is not valid", a.Audience)
		}
		seen[a.Audience] = true
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.createToken == nil {
		opts.createToken = jwtutil.CreateToken
	}
	keys := keySet{opts.KeyID: &opts.PrivateKey.PublicKey}
	for _, k := range opts.PreviousKeys {
		keys[k.KID] = k.Pub
	}
	return &route{opts: opts, keys: keys}, nil
}

type route struct {
	opts Options
	keys keySet
}

func (r *route) Name() string              { return "audience-exchange" }
func (r *route) Pattern() string           { return Path }
func (r *route) Method() string            { return http.MethodPost }
func (r *route) Handler() http.HandlerFunc { return r.handle }

// keySet resolves authn's own verification keys by kid.
type keySet map[string]*rsa.PublicKey

func (k keySet) PublicKey(kid string) (*rsa.PublicKey, error) {
	if pub, ok := k[kid]; ok {
		return pub, nil
	}
	return nil, fmt.Errorf("no authn key with kid %q", kid)
}

func refusal(cause status.CauseType, msg string) status.CauseError {
	return status.CauseError{Code: http.StatusForbidden, Cause: cause, Err: errors.New(msg)}
}

// handle checks, in this order, each refusal its own cause:
//  1. bearer missing: token_missing (401)
//  2. token not authn's, unexpired, or without a username: token_invalid (401)
//  3. body malformed or audience empty: invalid_request (400)
//  4. the token carries any aud: stepup_missing (403)
//  5. not a person's step-up token, or its auth_time is in the future: stepup_missing (403)
//  6. audience reserved or not in the allow-list: audience_not_allowed (403)
//  7. auth_time older than that audience's stepUpMaxAge: stepup_stale (403)
//  8. internal failure: exchange_failed (500)
//
// The audience check (6) comes after 4 and 5 so that only a person holding a
// step-up token learns which audiences are allowed, and before 7 because the
// maximum age is the entry's own.
func (r *route) handle(wri http.ResponseWriter, req *http.Request) {
	log := zerolog.Ctx(req.Context())
	fail := func(err error) {
		status.LogFailure(*log, err).Msg("audience exchange refused")
		encode.Failure(wri, status.FromError(err))
	}

	bearer, ok := serviceaccount.BearerToken(req)
	if !ok {
		wri.Header().Set("WWW-Authenticate", `Bearer realm="krateo"`)
		fail(status.CauseError{Code: http.StatusUnauthorized, Cause: CauseTokenMissing,
			Err: errors.New("the step-up token must be sent as Authorization: Bearer")})
		return
	}
	claims, err := jwtutil.ValidateClaimsWithKeySource(r.keys, bearer)
	if err != nil || claims.ExpiresAt == nil || claims.Username == "" {
		fail(status.CauseError{Code: http.StatusUnauthorized, Cause: CauseTokenInvalid,
			Err: errors.New("the token isn't a valid, unexpired authn token")})
		// After the answer: no one is established, and nothing of the token is read.
		r.opts.Audit.RefusedSubjectToken(req, auditlog.ActionTokenExchange, err)
		return
	}
	now := r.opts.Now()

	// From here the requester is verified: one audit record per exchange.
	rec := auditlog.ExchangeRecord{Requester: claims.Username, Roles: claims.Groups}
	deny := func(cause status.CauseType, msg string) {
		rec.Outcome, rec.Cause = audit.OutcomeDenied, string(cause)
		r.opts.Audit.Exchange(req, rec)
		fail(refusal(cause, msg))
	}

	aud, err := readAudience(req)
	if err != nil {
		rec.Outcome, rec.Cause = audit.OutcomeDenied, string(CauseInvalidRequest)
		r.opts.Audit.Exchange(req, rec)
		fail(err)
		return
	}
	rec.Audience = aud

	// Only a person's own session or step-up token qualifies: not one already
	// addressed to someone (any aud), not a delegated one (act).
	if len(claims.Audience) > 0 {
		deny(CauseStepUpMissing, "only a person's own step-up token can be exchanged")
		return
	}
	if !slices.Contains(claims.Groups, userinfo.StepUpGroup(StepUpLevel)) || claims.AuthTime == nil ||
		claims.Principal != jwtutil.PrincipalHuman || claims.Act != nil {
		deny(CauseStepUpMissing, "a fresh step-up sign-in is required")
		return
	}
	// An auth_time ahead of this clock is no evidence of a sign-in: refuse it
	// here rather than let the age check pass it as a negative age.
	if claims.AuthTime.Time.After(now.Add(authTimeLeeway)) {
		deny(CauseStepUpMissing, "the step-up sign-in time is in the future")
		return
	}

	// authn#260: a token issued before the person's sign-in was ended counts for
	// nothing, and neither does one when the person's Secrets can't be read.
	if r.opts.Lookup != nil {
		var iat time.Time
		if claims.IssuedAt != nil {
			iat = claims.IssuedAt.Time
		}
		if err := kubeconfig.CheckTokenEnded(req.Context(), r.opts.Lookup, r.opts.Naming, claims.Username, iat); err != nil {
			rec.Outcome, rec.Cause = audit.OutcomeDenied, "session_ended"
			if status.FromError(err).Code != http.StatusUnauthorized {
				rec.Outcome, rec.Cause = audit.OutcomeFailure, ""
			}
			r.opts.Audit.Exchange(req, rec)
			fail(err)
			return
		}
	}

	entry, allowed := r.opts.Config.Lookup(aud)
	if !allowed || IsReserved(aud) {
		deny(CauseAudienceNotAllowed, "the audience is not one this exchange issues for")
		return
	}
	if age := now.Sub(claims.AuthTime.Time); age > entry.StepUpMaxAge {
		deny(CauseStepUpStale, fmt.Sprintf("the step-up sign-in is older than the %s allowed: sign in again", entry.StepUpMaxAge))
		return
	}

	// The token never outlives the one it was exchanged from. A token that
	// expired between the check and now is no longer a valid one: token_invalid.
	ttl := min(entry.TTL, claims.ExpiresAt.Sub(now))
	if ttl <= 0 {
		fail(status.CauseError{Code: http.StatusUnauthorized, Cause: CauseTokenInvalid,
			Err: errors.New("the token isn't a valid, unexpired authn token")})
		return
	}
	tok, err := r.opts.createToken(jwtutil.CreateTokenOptions{
		Username:   claims.Username,
		Groups:     claims.Groups,
		Duration:   ttl,
		KeyID:      r.opts.KeyID,
		PrivateKey: r.opts.PrivateKey,
		Principal:  jwtutil.PrincipalHuman,
		Audience:   []string{aud},
		AuthTime:   claims.AuthTime.Time,

		AuthenticationMethods: claims.AuthenticationMethods.Methods(),
	})
	if err != nil {
		rec.Outcome = audit.OutcomeFailure
		r.opts.Audit.Exchange(req, rec)
		err := status.FailedPrivately(CauseExchangeFailed, errors.New("the audience exchange failed"), err)
		status.LogFailure(*log, err).Msg("audience exchange failed")
		encode.Failure(wri, status.FromError(err))
		return
	}

	rec.Outcome = audit.OutcomeSuccess
	r.opts.Audit.Exchange(req, rec)
	// Nobody is named: the audit record, joined by session.id, names them.
	log.Info().Str("outcome", "issued").Str("audience", aud).
		Time("expires", now.Add(ttl).UTC()).Msg("audience token issued")
	writeIssued(wri, tok, ttl)
}

// readAudience reads the one parameter, audience, from a form or a JSON body.
func readAudience(req *http.Request) (string, error) {
	bad := func(msg string) error {
		return status.BadRequest(CauseInvalidRequest, errors.New(msg))
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, req.Body, maxBody))
	if err != nil {
		return "", bad("the request body is unreadable or too large")
	}
	var aud string
	if mt, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type")); mt == "application/json" {
		var in struct {
			Audience string `json:"audience"`
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return "", bad(`the body must be JSON: {"audience": "<audience>"}`)
		}
		aud = in.Audience
	} else {
		f, err := url.ParseQuery(string(body))
		if err != nil || len(f["audience"]) != 1 || len(f) != 1 {
			return "", bad("the form takes exactly one parameter, audience")
		}
		aud = f["audience"][0]
	}
	if aud == "" {
		return "", bad("audience is empty")
	}
	return aud, nil
}

// response is RFC 8693's token exchange response (section 2.2.1).
type response struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
}

func writeIssued(wri http.ResponseWriter, token string, ttl time.Duration) {
	wri.Header().Set("Content-Type", "application/json")
	wri.Header().Set("Cache-Control", "no-store")
	wri.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(wri).Encode(response{
		AccessToken:     token,
		IssuedTokenType: "urn:ietf:params:oauth:token-type:jwt",
		TokenType:       "Bearer",
		ExpiresIn:       int64(ttl / time.Second),
	})
}
