package oidc

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/codeexchange"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/shortid"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/krateo-platformops/plumbing/kubeutil"
	"github.com/rs/zerolog"
	"k8s.io/client-go/rest"
)

const (
	Path = "/oidc/login"

	authCodeKey = "X-Auth-Code"
	// codeVerifierKey carries the PKCE code_verifier (RFC 7636) of the
	// authorization request whose code is in X-Auth-Code. Optional.
	codeVerifierKey = "X-Code-Verifier"
)

type LoginOptions struct {
	KubeconfigGenerator kubeconfig.Generator
	// Audit records each verified identity\'s credential write (AUDIT-4). Nil records nothing.
	Audit         *auditlog.Recorder
	JwtDuration   time.Duration
	JwtPrivateKey *rsa.PrivateKey
	JwtKeyID      string
	// ReturnKubeconfig puts the kubeconfig into the answer (encode.Extras).
	ReturnKubeconfig bool
	// AccountHash puts "account_hash" into the token (accountHash).
	AccountHash bool
}

func Login(ctx context.Context, rc *rest.Config, opts LoginOptions) routes.Route {
	return &loginRoute{
		rc: rc, ctx: ctx,
		gen:              opts.KubeconfigGenerator,
		audit:            opts.Audit,
		jwtDuration:      opts.JwtDuration,
		jwtPrivateKey:    opts.JwtPrivateKey,
		jwtKeyID:         opts.JwtKeyID,
		returnKubeconfig: opts.ReturnKubeconfig,
		accountHash:      opts.AccountHash,
	}
}

var _ routes.Route = (*loginRoute)(nil)

type loginRoute struct {
	rc               *rest.Config
	gen              kubeconfig.Generator
	audit            *auditlog.Recorder
	ctx              context.Context
	jwtDuration      time.Duration
	jwtPrivateKey    *rsa.PrivateKey
	jwtKeyID         string
	returnKubeconfig bool
	accountHash      bool
}

func (r *loginRoute) Name() string {
	return "oidc.login"
}

func (r *loginRoute) Pattern() string {
	return Path
}

func (r *loginRoute) Method() string {
	return http.MethodGet
}

func (r *loginRoute) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		// When the request arrived, before the person's groups are read: a sign-in
		// that is ended after it gets no token (authn#260).
		arrived := time.Now()
		log := zerolog.Ctx(req.Context()).With().
			Str("namespace", os.Getenv(util.NamespaceEnvVar)).
			Logger()

		cfg, tok, nfo, ok := authenticate(wri, req, r.ctx, r.rc, log, r.audit, auditlog.LoginAction(storage.StrategyOIDC))
		if !ok {
			return
		}

		log.Debug().Msg("generating secret from oidc idtoken")
		// allowedGroups are checked on the groups the provider asserted, before
		// authn marks the person's sign-in (userinfo.HumanGroup).
		admit := admitGroups(cfg, nfo)
		nfo = userinfo.NewHumanUser(nfo)
		issued, err := r.gen.Generate(storage.StrategyOIDC, nfo, admit, kubeconfig.ArrivedAt(arrived), kubeconfig.AnswerTo(req.Context()), kubeconfig.WithSecondFactorProof(tok.proof), kubeconfig.Logger(log))
		// After the token is signed (encode.Extras.Audit): it can take a while.
		record := func() {
			r.audit.Issuance(req, auditlog.LoginAction(storage.StrategyOIDC), nfo, jwtutil.PrincipalHuman, issued, err, signInAt(cfg, tok))
		}
		if err != nil {
			record()
			err = status.IssueFailure("clientconfig", err)
			status.LogFailure(log, err).Msg("kubeconfig creation failure")
			encode.Refusal(wri, err)
			return
		}

		if err := encode.Success(wri, issued.Kubeconfig, &encode.Extras{
			UserInfo:         nfo,
			Strategy:         &encode.Strategy{Kind: string(storage.StrategyOIDC), Name: req.URL.Query().Get("name")},
			JwtDuration:      r.jwtDuration,
			JwtPrivateKey:    r.jwtPrivateKey,
			JwtKeyID:         r.jwtKeyID,
			ReturnKubeconfig: r.returnKubeconfig,
			CertNotAfter:     issued.NotAfter,
			PreviousLogin:    issued.Secret.PreviousLogin,
			Principal:        jwtutil.PrincipalHuman,
			Audit:            record,
			Record:           issued.Record,
			AuthTime:         signInAuthTime(tok.authTime, time.Now()),

			AuthenticationMethods: tok.proof.Methods(),
			AccountHash:           accountHash(r.accountHash, nfo),
		}); err != nil {
			// Success has already answered with IssuanceFailed.
			log.Err(err).Msg("access token creation failure")
		}
	}
}

// signInAt is what the record of a sign-in or a step-up shares with the provider's own.
func signInAt(cfg *oidcConfig, tok idToken) auditlog.ProviderSignIn {
	return auditlog.ProviderSignIn{ClientID: cfg.ClientID, SessionID: tok.sessionID}
}

// accountHash is which account signed in, as a hash: of the verified ID token's iss
// and sub, the two parts of the identity's stored claim (validate). "" when the
// setting is off or there is no such hash; the token then doesn't say, and the
// sign-in goes on.
func accountHash(on bool, nfo userinfo.Info) jwtutil.AccountHash {
	if !on {
		return ""
	}
	who := nfo.GetSubject()
	return jwtutil.NewAccountHash(who.Issuer, who.ID)
}

// signInAuthTime is the auth_time an ordinary sign-in's token states: the
// provider's, or none when the provider sent none that can be used. One more
// than the leeway ahead of authn's clock is left out, since no token may state it
// (jwtutil.CreateToken): a provider's clock must not keep people from signing in.
// The step-up, which depends on it, refuses such a token instead (checkStepUp).
func signInAuthTime(at, now time.Time) time.Time {
	if at.Unix() <= 0 || at.Sub(now) > authTimeSkew {
		return time.Time{}
	}
	return at
}

// authenticate runs the part of an OIDC login that /oidc/login and
// /oidc/stepup share: resolve the OIDCConfig, exchange the code, validate the
// ID token, enrich it through the RESTAction, and build the identity. On
// failure it has already written the response, and ok is false.
func authenticate(wri http.ResponseWriter, req *http.Request, base context.Context, rc *rest.Config, log zerolog.Logger, rec *auditlog.Recorder, action string) (cfg *oidcConfig, tok idToken, nfo userinfo.Info, ok bool) {
	name := req.URL.Query().Get("name")
	if len(name) == 0 {
		err := status.BadRequest(status.CauseMissingConfigName, errors.New("OIDCConfig 'name' must be specified"))
		status.LogFailure(log, err).Msg("empty 'name' parameter in query string")
		encode.Failure(wri, status.FromError(err))
		return nil, tok, nil, false
	}
	code := req.Header.Get(authCodeKey)
	if len(code) == 0 {
		err := status.BadRequest(status.CauseMissingAuthorizationCode, fmt.Errorf("the %s header must carry the authorization code", authCodeKey))
		status.LogFailure(log, err).Str("name", name).Msg("empty authorization code")
		encode.Failure(wri, status.FromError(err))
		return nil, tok, nil, false
	}

	// Bridge the inbound request span (req.Context()) with the long-lived
	// values (accessToken/username/snowplowURL) carried by base so the
	// outbound OIDC-discovery / token / userinfo / snowplow hops are both
	// traced and authenticated. With tracing OFF this just returns
	// req.Context() with the same values copied — behaviourally identical.
	callCtx := restaction.MergeRequestContext(req.Context(), base)

	cfg, err := getConfig(callCtx, rc, name)
	if err != nil {
		status.LogFailure(log, err).Str("name", name).Msg("unable to fetch oidc configuration")
		encode.Failure(wri, status.FromError(err))
		return nil, tok, nil, false
	}

	log.Debug().Str("name", name).Msg("starting oidc login")
	tok, err = doLogin(callCtx, code, req.Header.Get(codeVerifierKey), cfg)
	if err != nil {
		// A public client's login without a PKCE verifier is a 400, a
		// rejected code or ID token a 403, each with its cause; anything else
		// is authn's (or its IdP's) failure, a 500.
		status.LogFailure(log, err).Str("name", name).Msg("unable to complete login")
		encode.Failure(wri, status.FromError(err))
		// After the answer: a refused code or ID token, no one identified (authn#254).
		rec.RefusedBy(req, action, err)
		return nil, tok, nil, false
	}

	log.Debug().Str("name", name).Msg("resolving restaction")
	if cfg.RESTActionRef != nil {
		ref := cfg.RESTActionRef
		additionalFieldstoReplace, err := restaction.Resolve(callCtx, ref, tok.bearerToken)
		if err != nil {
			err = restaction.Failed(err)
			status.LogFailure(log, err).Str("name", name).Str("restaction", ref.Namespace+"/"+ref.Name).Msg("unable to resolve restaction")
			encode.Failure(wri, status.FromError(err))
			return nil, tok, nil, false
		}
		log.Debug().Str("name", name).Msg("updating oidc idtoken")
		// The answer's values are the user's identity: only its keys are logged.
		log.Debug().Str("name", name).Strs("fields", restaction.Keys(additionalFieldstoReplace)).Msg("values to replace")
		tok, err = updateConfig(tok, additionalFieldstoReplace)
		if err != nil {
			err = restaction.IdentityInvalid(fmt.Errorf("the RESTAction's answer is unusable: %w", err))
			status.LogFailure(log, err).Str("name", name).Msg("unable to parse updated idtoken from restaction")
			encode.Failure(wri, status.FromError(err))
			return nil, tok, nil, false
		}
	}

	// spec.onlyAllowedGroups: the identity gets only the admitted groups, taken
	// from the final ones, before any other check looks at them.
	if cfg.OnlyAllowedGroups {
		var left int
		tok.groups, left = kubeconfig.KeepAllowedGroups(cfg.AllowedGroups, tok.groups)
		log.Info().Str("name", name).Int("groupsLeftOut", left).Msg("issuing only the admitted groups")
	}

	log.Debug().Str("name", name).Msg("validating idtoken")
	nfo = validate(tok)

	return cfg, tok, nfo, true
}

// CauseGroupNotAllowed refuses a user the OIDCConfig's allowedGroups don't
// admit (403).
const CauseGroupNotAllowed status.CauseType = "GroupNotAllowed"

// Causes of a failed OIDC login besides the ID token's (idtoken.go), step-up's
// (stepup.go) and allowedGroups': the values of details.causes[0].reason
// (docs/api.md). They are added, never renamed.
const (
	// Refusals of the caller.
	CauseOIDCConfigNotFound status.CauseType = "OIDCConfigNotFound" // 404
	// CauseMissingCodeVerifier: the X-Code-Verifier header is missing or
	// empty (400). Every OIDC login needs it, public client or confidential.
	CauseMissingCodeVerifier       status.CauseType = "MissingCodeVerifier"
	CauseAuthorizationCodeRejected                  = codeexchange.CauseAuthorizationCodeRejected

	// Failures of authn or its IdP (500).
	CauseOIDCConfigLookupFailed    status.CauseType = "OIDCConfigLookupFailed"
	CauseOIDCConfigInvalid         status.CauseType = "OIDCConfigInvalid"
	CauseOIDCDiscoveryFailed       status.CauseType = "OIDCDiscoveryFailed"
	CauseClientSecretLookupFailed  status.CauseType = "ClientSecretLookupFailed"
	CauseTokenExchangeFailed                        = codeexchange.CauseTokenExchangeFailed
	CauseUserInfoFailed            status.CauseType = "UserInfoFailed"
	CauseRESTActionFailed                           = restaction.CauseRESTActionFailed
	CauseRESTActionIdentityInvalid                  = restaction.CauseRESTActionIdentityInvalid
)

// checkAllowedGroups admits nfo when allowed is empty, or when nfo holds at
// least one allowed group. nfo's groups are final: reserved groups are
// already stripped, so krateo:loa:* can never admit anyone.
func checkAllowedGroups(allowed []string, nfo userinfo.Info) error {
	if len(allowed) == 0 {
		return nil
	}
	for _, g := range nfo.GetGroups() {
		if slices.Contains(allowed, g) {
			return nil
		}
	}
	return kubeconfig.Refused(kubeconfig.RefusalGroupNotAllowed,
		status.Refused(CauseGroupNotAllowed, errors.New("the user is in none of the groups this OIDCConfig admits")))
}

// admitGroups is cfg's allowedGroups as a Generate admission check. It checks
// nfo, the identity before any step-up group is added, so a krateo:loa group
// can never admit anyone.
func admitGroups(cfg *oidcConfig, nfo userinfo.Info) kubeconfig.IssueOption {
	return kubeconfig.Admit(func(userinfo.Info) error { return checkAllowedGroups(cfg.AllowedGroups, nfo) })
}

func validate(idToken idToken) userinfo.Info {
	exts := userinfo.Extensions{}
	exts.Add("name", idToken.name)
	exts.Add("avatarUrl", idToken.avatarURL)
	exts.Add("email", idToken.email)

	uid, _ := shortid.Generate()
	nfo := userinfo.NewDefaultUser(kubeutil.MakeDNS1123Compatible(idToken.preferredUsername), uid, idToken.groups, exts)
	nfo.Subject = userinfo.Subject{Issuer: idToken.issuer, ID: idToken.subject}
	return nfo
}
