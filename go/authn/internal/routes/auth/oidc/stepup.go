package oidc

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"k8s.io/client-go/rest"
)

// StepUpPath is the step-up login (#49). It takes the same input as
// /oidc/login, from an authorization request that asked for a higher
// assurance level (acr_values). If the ID token proves that level, and the
// authentication is recent, it issues a short-lived credential carrying the
// group krateo:loa:2. The user's session credential is never touched.
const StepUpPath = "/oidc/stepup"

// StepUpLevel is the level of assurance a step-up login grants.
const StepUpLevel = 2

const (
	DefaultStepUpMaxAge = 5 * time.Minute
	DefaultStepUpTTL    = 15 * time.Minute
	// MinStepUpTTL is the Kubernetes CSR API's minimum expirationSeconds.
	MinStepUpTTL = 10 * time.Minute
)

// Step-up causes, in the same contract as the login causes (docs/api.md).
const (
	// Refusals (403).
	CauseStepUpNotEnabled      status.CauseType = "StepUpNotEnabled"
	CauseInsufficientAssurance status.CauseType = "InsufficientAssurance"
	CauseStaleAuthentication   status.CauseType = "StaleAuthentication"
	// CauseSecondFactorRequired: the OIDCConfig has spec.secondFactor and the
	// step-up's ID token reached the level without a value that proves a second
	// factor (authn#255). The person confirms once more.
	CauseSecondFactorRequired = status.CauseSecondFactorRequired

	// Failures of authn or its configuration (500).
	CauseStepUpMisconfigured status.CauseType = "StepUpMisconfigured"
	CauseIssuanceFailed                       = status.CauseIssuanceFailed
)

type stepUpConfig struct {
	acrValues []string
	maxAge    time.Duration
	// sendMaxAge is whether the step-up request carries max_age. It never
	// loosens checkStepUp, which always checks auth_time against maxAge.
	sendMaxAge bool
	ttl        time.Duration
}

// resolveStepUp applies the defaults to an OIDCConfig's spec.stepUp. nil
// means step-up is not enabled.
func resolveStepUp(spec *oidcv1alpha1.OIDCStepUp) *stepUpConfig {
	if spec == nil {
		return nil
	}
	cfg := &stepUpConfig{acrValues: spec.AcrValues, maxAge: DefaultStepUpMaxAge, sendMaxAge: spec.IsSendMaxAge(), ttl: DefaultStepUpTTL}
	if spec.MaxAge != nil {
		cfg.maxAge = spec.MaxAge.Duration
	}
	if spec.TTL != nil {
		cfg.ttl = spec.TTL.Duration
	}
	return cfg
}

// validate refuses a spec.stepUp that can never grant a step-up correctly.
// An acr value must be non-empty (an empty one would match an ID token with
// no acr) and contain no whitespace (acr_values is space-separated).
func (cfg *stepUpConfig) validate() error {
	if len(cfg.acrValues) == 0 || cfg.maxAge <= 0 || cfg.ttl < MinStepUpTTL {
		return status.Failed(CauseStepUpMisconfigured, fmt.Errorf(
			"spec.stepUp needs acrValues, a positive maxAge and a ttl of at least %s (got %d acrValues, maxAge %s, ttl %s)",
			MinStepUpTTL, len(cfg.acrValues), cfg.maxAge, cfg.ttl))
	}
	for _, v := range cfg.acrValues {
		if v == "" || strings.ContainsFunc(v, unicode.IsSpace) {
			return status.Failed(CauseStepUpMisconfigured, fmt.Errorf(
				"spec.stepUp.acrValues has %q: an acr value must be non-empty and contain no whitespace", v))
		}
	}
	return nil
}

// authTimeSkew is how far ahead of authn's clock an ID token's auth_time may
// be: the leeway plumbing's CreateToken allows between a token's auth_time and
// its iat, for clock skew between the identity provider and authn.
const authTimeSkew = 5 * time.Second

// checkStepUp decides whether a validated ID token proves a step-up:
// - step-up is enabled for the provider;
// - its acr is one of the configured values;
// - it authenticated within maxAge.
//
// Its refusals are of a verified identity, so each carries its Refusal and is
// recorded denied (authn#132); a misconfigured spec.stepUp is authn's failure.
func checkStepUp(cfg *stepUpConfig, tok idToken, now time.Time) error {
	if cfg == nil {
		return kubeconfig.Refused(kubeconfig.RefusalStepUpNotEnabled,
			status.Refused(CauseStepUpNotEnabled, errors.New("step-up is not enabled for this OIDCConfig (spec.stepUp)")))
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if !slices.Contains(cfg.acrValues, tok.acr) {
		return kubeconfig.Refused(kubeconfig.RefusalInsufficientAssurance,
			status.Refused(CauseInsufficientAssurance, fmt.Errorf("ID token acr %q is not one of %q", tok.acr, cfg.acrValues)))
	}
	if tok.authTime.IsZero() {
		return kubeconfig.Refused(kubeconfig.RefusalStaleAuthentication,
			status.Refused(CauseStaleAuthentication, errors.New("ID token has no auth_time, so the authentication's age is unknown")))
	}
	// The token signed from it may not state an authentication more than the
	// leeway after its own issue time (plumbing's CreateToken refuses one):
	// refuse here, before a credential is issued, with a reason.
	if ahead := tok.authTime.Sub(now); ahead > authTimeSkew {
		return kubeconfig.Refused(kubeconfig.RefusalStaleAuthentication,
			status.Refused(CauseStaleAuthentication, fmt.Errorf("ID token auth_time is %s in the future, more than the %s of clock skew allowed", ahead.Truncate(time.Second), authTimeSkew)))
	}
	if age := now.Sub(tok.authTime); age > cfg.maxAge {
		return kubeconfig.Refused(kubeconfig.RefusalStaleAuthentication,
			status.Refused(CauseStaleAuthentication, fmt.Errorf("authenticated %s ago, more than the %s step-up allows", age.Truncate(time.Second), cfg.maxAge)))
	}
	// The level says which step was reached, not what was given in it: where
	// the OIDCConfig reads the provider's methods (spec.secondFactor), the
	// token must also hold a value that proves a second factor, for everybody
	// and not only for listed groups (authn#255). Without the block, step-up
	// is as it was; with stepUp: Record the proof is recorded, not required.
	if tok.proof.Stated() && !tok.proof.Proven() && !tok.proof.StepUpOnlyRecords() {
		return kubeconfig.Refused(kubeconfig.RefusalInsufficientAssurance,
			status.Refused(CauseSecondFactorRequired, errors.New("the ID token reached the level without a value that proves a second factor (spec.secondFactor)")))
	}
	return nil
}

// isStepUpCheck reports whether err is checkStepUp's own answer, which is
// logged as "step-up refused" whatever its level, as before the check moved
// into issuance.
func isStepUpCheck(err error) bool {
	var ce status.CauseError
	if !errors.As(err, &ce) {
		return false
	}
	switch ce.Cause {
	case CauseStepUpNotEnabled, CauseInsufficientAssurance, CauseStaleAuthentication, CauseStepUpMisconfigured, CauseSecondFactorRequired:
		return true
	}
	return false
}

// admitStepUp is checkStepUp as a GenerateStepUp admission check, so a step-up
// the ID token doesn't prove is refused inside issuance and recorded with the
// step-up Secret it would have written, like the guard's refusals (authn#132).
func admitStepUp(cfg *stepUpConfig, tok idToken, now time.Time) kubeconfig.IssueOption {
	return kubeconfig.Admit(func(userinfo.Info) error { return checkStepUp(cfg, tok, now) })
}

// The /strategies extensions that tell the portal how to ask for a step-up
// with an OIDCConfig. They're set only when spec.stepUp is set and valid.
const (
	// ExtStepUpAuthCodeURL is the complete step-up authorization request:
	// the entry's authCodeURL with acr_values and, unless spec.stepUp.sendMaxAge
	// is false, max_age set. The portal redirects to it as is.
	ExtStepUpAuthCodeURL = "stepUpAuthCodeURL"
	// ExtStepUpPath is where to POST the authorization code: /oidc/stepup.
	ExtStepUpPath = "stepUpPath"
	// ExtStepUpAcrValues is the authorization request's acr_values: the
	// configured acr values, space-separated.
	ExtStepUpAcrValues = "stepUpAcrValues"
	// ExtStepUpMaxAge is the authorization request's max_age, in seconds.
	// It makes the IdP re-authenticate a user whose last authentication is
	// older than authn accepts, instead of authn refusing it as
	// StaleAuthentication. Omitted when spec.stepUp.sendMaxAge is false.
	ExtStepUpMaxAge = "stepUpMaxAge"
)

// StepUpExtensions returns the /strategies extensions for an OIDCConfig's
// spec.stepUp, given the entry's login authCodeURL: nil when step-up isn't
// enabled, an error when it's misconfigured (a step-up would answer
// StepUpMisconfigured) or authCodeURL can't be parsed.
func StepUpExtensions(spec *oidcv1alpha1.OIDCStepUp, authCodeURL string) (map[string]string, error) {
	cfg := resolveStepUp(spec)
	if cfg == nil {
		return nil, nil
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	acrValues := strings.Join(cfg.acrValues, " ")
	maxAge := strconv.FormatInt(int64(cfg.maxAge/time.Second), 10)

	u, err := url.Parse(authCodeURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("authCodeURL %q is not an absolute URL: %v", authCodeURL, err)
	}
	q := u.Query()
	q.Set("acr_values", acrValues)
	if cfg.sendMaxAge {
		q.Set("max_age", maxAge)
	} else {
		// The login URL may carry its own max_age; the step-up asks for none.
		q.Del("max_age")
	}
	u.RawQuery = q.Encode()

	ext := map[string]string{
		ExtStepUpAuthCodeURL: u.String(),
		ExtStepUpPath:        StepUpPath,
		ExtStepUpAcrValues:   acrValues,
	}
	if cfg.sendMaxAge {
		ext[ExtStepUpMaxAge] = maxAge
	}
	return ext, nil
}

// ExtSecondFactorAuthCodeURL is the authorization request that asks the
// provider for the higher level in the person's existing session, so only the
// second factor is asked of someone who just signed in with a password
// (authn#255): the sign-in address with the step-up's acr_values and no
// max_age. The portal redirects to it as it does for an ordinary sign-in, and
// sends the code to /oidc/login. It is offered where both spec.secondFactor
// and spec.stepUp are set, and is what a 403 SecondFactorRequired points to.
const ExtSecondFactorAuthCodeURL = "secondFactorAuthCodeURL"

// SecondFactorExtensions returns the /strategies extension for an OIDCConfig
// with spec.secondFactor and spec.stepUp: nil when either is unset, an error
// when the step-up is misconfigured or authCodeURL can't be parsed.
func SecondFactorExtensions(sf *oidcv1alpha1.OIDCSecondFactor, spec *oidcv1alpha1.OIDCStepUp, authCodeURL string) (map[string]string, error) {
	cfg := resolveStepUp(spec)
	if sf == nil || cfg == nil {
		return nil, nil
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	u, err := url.Parse(authCodeURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("authCodeURL %q is not an absolute URL: %v", authCodeURL, err)
	}
	q := u.Query()
	q.Set("acr_values", strings.Join(cfg.acrValues, " "))
	// No max_age: the person is in a session whose password they gave a moment
	// ago, and only the factor is wanted.
	q.Del("max_age")
	u.RawQuery = q.Encode()
	return map[string]string{ExtSecondFactorAuthCodeURL: u.String()}, nil
}

type StepUpOptions struct {
	KubeconfigGenerator kubeconfig.Generator
	// Audit records each verified identity\'s credential write (AUDIT-4). Nil records nothing.
	Audit         *auditlog.Recorder
	JwtPrivateKey *rsa.PrivateKey
	JwtKeyID      string
	// AccountHash puts "account_hash" into the token (accountHash).
	AccountHash bool
}

func StepUp(ctx context.Context, rc *rest.Config, opts StepUpOptions) routes.Route {
	return &stepUpRoute{
		rc: rc, ctx: ctx,
		gen:           opts.KubeconfigGenerator,
		audit:         opts.Audit,
		jwtPrivateKey: opts.JwtPrivateKey,
		jwtKeyID:      opts.JwtKeyID,
		accountHash:   opts.AccountHash,
	}
}

var _ routes.Route = (*stepUpRoute)(nil)

type stepUpRoute struct {
	rc            *rest.Config
	ctx           context.Context
	gen           kubeconfig.Generator
	audit         *auditlog.Recorder
	jwtPrivateKey *rsa.PrivateKey
	jwtKeyID      string
	accountHash   bool
}

func (r *stepUpRoute) Name() string    { return "oidc.stepup" }
func (r *stepUpRoute) Pattern() string { return StepUpPath }
func (r *stepUpRoute) Method() string  { return http.MethodPost }

func (r *stepUpRoute) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		// When the request arrived, before the person's groups are read: a sign-in
		// that is ended after it gets no token (authn#260).
		arrived := time.Now()
		log := zerolog.Ctx(req.Context()).With().
			Str("namespace", os.Getenv(util.NamespaceEnvVar)).
			Logger()

		cfg, tok, nfo, ok := authenticate(wri, req, r.ctx, r.rc, log, r.audit, auditlog.ActionStepUp)
		if !ok {
			return
		}

		// The step-up check runs inside issuance (admitStepUp), so every
		// refusal of this verified identity is recorded. It runs last: the
		// identity is refused for its groups (system:, krateo:, then the
		// provider's allowedGroups) before its assurance is evaluated (authn#133
		// review). ttl is read only once the check has admitted it, when
		// spec.stepUp is set.
		var ttl time.Duration
		if cfg.StepUp != nil {
			ttl = cfg.StepUp.ttl
		}
		up := userinfo.NewStepUpUser(nfo, StepUpLevel)
		issued, err := r.gen.GenerateStepUp(storage.StrategyOIDC, up, ttl, kubeconfig.ArrivedAt(arrived), kubeconfig.AnswerTo(req.Context()),
			admitGroups(cfg, nfo), admitStepUp(cfg.StepUp, tok, time.Now()), kubeconfig.WithSecondFactorProof(tok.proof), kubeconfig.Logger(log))
		// After the token is signed (encode.Extras.Audit): it can take a while.
		record := func(err error) {
			r.audit.Issuance(req, auditlog.ActionStepUp, up, jwtutil.PrincipalHuman, issued, err, signInAt(cfg, tok))
		}
		notAfter := issued.NotAfter
		if err != nil {
			record(err)
			err = status.IssueFailure("step-up credential", err)
			msg := "step-up credential creation failure"
			if isStepUpCheck(err) {
				msg = "step-up refused"
			}
			status.LogFailure(log, err).Str("name", req.URL.Query().Get("name")).Msg(msg)
			encode.Refusal(wri, err)
			return
		}

		// The token carries krateo:loa:2 in its groups, which is how snowplow
		// selects the step-up credential. It lives no longer than that
		// credential. No kubeconfig is returned: the private key stays in the
		// Secret.
		err = encode.Success(wri, nil, &encode.Extras{
			UserInfo:      up,
			JwtDuration:   cfg.StepUp.ttl,
			JwtPrivateKey: r.jwtPrivateKey,
			JwtKeyID:      r.jwtKeyID,
			CertNotAfter:  notAfter,
			Principal:     jwtutil.PrincipalHuman,
			Audit:         func() { record(nil) },
			Record:        issued.Record,
			// The verified ID token's auth_time (checkStepUp refused a step-up
			// without one), never the request time or iat.
			AuthTime: tok.authTime,

			AuthenticationMethods: tok.proof.Methods(),
			AccountHash:           accountHash(r.accountHash, up),
		})
		if err != nil {
			// Success has already answered with IssuanceFailed.
			log.Err(err).Msg("step-up access token creation failure")
			return
		}
		granted := log.Info().Str("name", req.URL.Query().Get("name")).Time("notAfter", notAfter)
		if tok.proof.Stated() {
			// The mapping's own method names, never what the provider sent.
			granted = granted.Bool("secondFactorProven", tok.proof.Proven()).Strs("methods", tok.proof.Methods())
		}
		granted.Msg("step-up granted")
	}
}
