package oauth

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/codeexchange"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/outbound"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/shortid"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/krateo-platformops/plumbing/kubeutil"
	"github.com/rs/zerolog"
	"golang.org/x/oauth2"
	"k8s.io/client-go/rest"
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
	}
}

const (
	Path        = "/oauth/login"
	authCodeKey = "X-Auth-Code"
	// codeVerifierKey carries the PKCE code_verifier (RFC 7636) of the
	// authorization request whose code is in X-Auth-Code. Optional, as on
	// /oidc/login: the client that added the code_challenge sends it.
	codeVerifierKey = "X-Code-Verifier"
)

var _ routes.Route = (*loginRoute)(nil)

// Causes of a failed OAuth login: the values of details.causes[0].reason
// (docs/api.md). They are added, never renamed.
const (
	// Refusals of the caller.
	CauseOAuthConfigNotFound       status.CauseType = "OAuthConfigNotFound" // 404
	CauseAuthorizationCodeRejected                  = codeexchange.CauseAuthorizationCodeRejected

	// Failures of authn or its IdP (500).
	CauseOAuthConfigLookupFailed   status.CauseType = "OAuthConfigLookupFailed"
	CauseClientSecretLookupFailed  status.CauseType = "ClientSecretLookupFailed"
	CauseTokenExchangeFailed                        = codeexchange.CauseTokenExchangeFailed
	CauseRESTActionFailed                           = restaction.CauseRESTActionFailed
	CauseRESTActionIdentityInvalid                  = restaction.CauseRESTActionIdentityInvalid
	CauseIssuanceFailed                             = status.CauseIssuanceFailed
)

type loginRoute struct {
	rc               *rest.Config
	gen              kubeconfig.Generator
	audit            *auditlog.Recorder
	ctx              context.Context
	jwtDuration      time.Duration
	jwtPrivateKey    *rsa.PrivateKey
	jwtKeyID         string
	returnKubeconfig bool
}

func (r *loginRoute) Name() string {
	return "oauth.login"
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

		name := req.URL.Query().Get("name")
		if len(name) == 0 {
			err := status.BadRequest(status.CauseMissingConfigName, errors.New("OAuthConfig 'name' must be specified"))
			status.LogFailure(log, err).Msg("empty 'name' parameter in query string")
			encode.Failure(wri, status.FromError(err))
			return
		}

		code := req.Header.Get(authCodeKey)
		if len(code) == 0 {
			err := status.BadRequest(status.CauseMissingAuthorizationCode, fmt.Errorf("the %s header must carry the authorization code", authCodeKey))
			status.LogFailure(log, err).Str("name", name).Msg("empty authorization code")
			encode.Failure(wri, status.FromError(err))
			return
		}

		oc, restactionRef, err := getConfig(r.rc, name)
		if err != nil {
			status.LogFailure(log, err).Str("name", name).Msg("unable to fetch oauth2 configuration")
			encode.Failure(wri, status.FromError(err))
			return
		}

		// Bridge the inbound request span (req.Context()) with the long-lived
		// values (accessToken/username/snowplowURL) carried by r.ctx so the
		// outbound snowplow hop is both traced and authenticated. With tracing
		// OFF this is behaviourally identical to using req.Context().
		callCtx := restaction.MergeRequestContext(req.Context(), r.ctx)

		// use code to get token. Use the request-scoped context (not a fresh
		// Background) so the token-exchange hop is traced and cancelled with the
		// inbound request; inject the instrumented HTTP client when tracing is on.
		exchangeCtx := context.WithValue(callCtx, oauth2.HTTPClient, outbound.Client())
		var exchangeOpts []oauth2.AuthCodeOption
		if verifier := req.Header.Get(codeVerifierKey); verifier != "" {
			exchangeOpts = append(exchangeOpts, oauth2.VerifierOption(verifier))
		}
		tok, err := oc.Exchange(exchangeCtx, code, exchangeOpts...)
		if err != nil {
			err = classifyExchange(err)
			status.LogFailure(log, err).Str("name", name).Msg("unable to exchange the authorization code")
			encode.Failure(wri, status.FromError(err))
			r.audit.RefusedBy(req, auditlog.LoginAction(storage.StrategyOAuth), err)
			return
		}

		userinfo := userInfo{}
		log.Debug().Str("name", name).Msg("resolving restaction")
		if restactionRef != nil {
			// RFC 6749 §7.1: the token type is case-insensitive.
			if !strings.EqualFold(tok.TokenType, "bearer") {
				err := codeexchange.Failed(fmt.Errorf("oauth2 token is not type bearer: %s", tok.TokenType))
				status.LogFailure(log, err).Str("name", name).Msg("error while resolving restaction")
				encode.Failure(wri, status.FromError(err))
				return
			}
			ref := restactionRef
			additionalFieldstoReplace, err := restaction.Resolve(callCtx, ref, tok.AccessToken)
			if err != nil {
				// Not resolved: snowplow answered an error, or nothing answered.
				err = restaction.Failed(err)
				status.LogFailure(log, err).Str("name", name).Str("restaction", ref.Namespace+"/"+ref.Name).Msg("unable to resolve restaction")
				encode.Failure(wri, status.FromError(err))
				return
			}
			// Resolved, but an answer without a name or a subject identifies no
			// one: for an administrator to fix, not for a retry.
			var invalid error
			if v, ok := additionalFieldstoReplace["name"].(string); !ok || v == "" {
				invalid = errors.New("the RESTAction's answer has no name")
			} else if v, ok := additionalFieldstoReplace["subject"].(string); !ok || v == "" {
				// Without the provider's stable id, authn can't tell this
				// user from another who takes the same login later.
				invalid = errors.New(`the RESTAction's answer has no subject (the provider's stable user id, e.g. "subject": (.userInfo.id|tostring))`)
			}
			if invalid != nil {
				err = restaction.IdentityInvalid(invalid)
				status.LogFailure(log, err).Str("name", name).Str("restaction", ref.Namespace+"/"+ref.Name).Msg("the RESTAction's answer identifies no one")
				encode.Failure(wri, status.FromError(err))
				return
			}
			// The answer's values are the user's identity: only its keys are logged.
			log.Debug().Str("name", name).Strs("fields", restaction.Keys(additionalFieldstoReplace)).Msg("values to replace")
			userinfo, err = updateConfig(userinfo, additionalFieldstoReplace)
			if err != nil {
				err = restaction.IdentityInvalid(fmt.Errorf("the RESTAction's answer is unusable: %w", err))
				status.LogFailure(log, err).Str("name", name).Msg("unable to parse updated config from restaction")
				encode.Failure(wri, status.FromError(err))
				return
			}
		}

		if restactionRef == nil {
			// Only a RESTAction can say who signed in: an OAuthConfig
			// without one identifies no one.
			err := restaction.IdentityInvalid(errors.New("the OAuthConfig has no restActionRef, so authn can't identify the user"))
			status.LogFailure(log, err).Str("name", name).Msg("unable to identify the user")
			encode.Failure(wri, status.FromError(err))
			return
		}

		user := r.validate(name, userinfo)
		log.Info().Str("name", name).Int("groups", len(user.GetGroups())).
			Msg("user info successfully fetched")

		issued, err := r.gen.Generate(storage.StrategyOAuth, user, kubeconfig.Logger(log), kubeconfig.ArrivedAt(arrived), kubeconfig.AnswerTo(req.Context()))
		// After the token is signed (encode.Extras.Audit): it can take a while.
		record := func() {
			r.audit.Issuance(req, auditlog.LoginAction(storage.StrategyOAuth), user, jwtutil.PrincipalHuman, issued, err, auditlog.ProviderSignIn{ClientID: oc.ClientID})
		}
		if err != nil {
			record()
			err = status.IssueFailure("clientconfig", err)
			status.LogFailure(log, err).Msg("kubeconfig creation failure")
			encode.Refusal(wri, err)
			return
		}

		if err := encode.Success(wri, issued.Kubeconfig, &encode.Extras{
			UserInfo:         user,
			Strategy:         &encode.Strategy{Kind: string(storage.StrategyOAuth), Name: name},
			JwtDuration:      r.jwtDuration,
			JwtPrivateKey:    r.jwtPrivateKey,
			JwtKeyID:         r.jwtKeyID,
			ReturnKubeconfig: r.returnKubeconfig,
			CertNotAfter:     issued.NotAfter,
			PreviousLogin:    issued.Secret.PreviousLogin,
			Principal:        jwtutil.PrincipalHuman,
			Audit:            record,
			Record:           issued.Record,
		}); err != nil {
			// Success has already answered with IssuanceFailed.
			log.Err(err).Msg("access token creation failure")
		}
	}
}

func (r *loginRoute) validate(config string, user userInfo) userinfo.Info {
	exts := userinfo.Extensions{}
	exts.Add("name", user.name)
	exts.Add("email", user.email)
	exts.Add("avatarUrl", user.avatarURL)

	uid, _ := shortid.Generate()
	nfo := userinfo.NewDefaultUser(kubeutil.MakeDNS1123Compatible(user.preferredUsername), uid, user.groups, exts)
	nfo.Subject = userinfo.Subject{Issuer: config, ID: user.subject}
	// A person's sign-in: authn marks it (userinfo.HumanGroup), after the
	// RESTAction's groups were stripped of it.
	return userinfo.NewHumanUser(nfo)
}

// classifyExchange gives a failed code exchange its cause: the token
// endpoint's error answer is a refusal of the code or a failure
// (codeexchange.Refusal); no answer at all is a failure.
func classifyExchange(err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.Response != nil {
		return codeexchange.Refusal(re.Response.StatusCode, re.ErrorCode, err)
	}
	return codeexchange.Failed(err)
}
