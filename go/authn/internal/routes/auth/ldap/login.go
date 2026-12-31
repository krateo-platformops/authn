package ldap

import (
	"crypto/rsa"
	"errors"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"net/http"
	"os"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/decode"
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

func Login(rc *rest.Config, opts LoginOptions) routes.Route {
	return &loginRoute{
		rc:               rc,
		gen:              opts.KubeconfigGenerator,
		audit:            opts.Audit,
		jwtDuration:      opts.JwtDuration,
		jwtPrivateKey:    opts.JwtPrivateKey,
		jwtKeyID:         opts.JwtKeyID,
		returnKubeconfig: opts.ReturnKubeconfig,
	}
}

const (
	Path = "/ldap/login"
)

var (
	_                     routes.Route = (*loginRoute)(nil)
	errNotFound                        = errors.New("no users found")
	errTooManyEntries                  = errors.New("too many entries found")
	errInvalidCredentials              = errors.New("invalid credentials")
)

// Causes of a failed LDAP login: the values of details.causes[0].reason
// (docs/api.md). They are added, never renamed.
const (
	// Refusals of the caller.
	CauseLDAPConfigNotFound status.CauseType = "LDAPConfigNotFound" // 404
	CauseAmbiguousUser      status.CauseType = "AmbiguousUser"      // 300
	CauseInvalidCredentials status.CauseType = "InvalidCredentials" // 403: unknown user or refused bind, answered alike

	// Failures of authn (500).
	CauseLDAPConfigLookupFailed status.CauseType = "LDAPConfigLookupFailed"
	CauseLDAPConfigInvalid      status.CauseType = "LDAPConfigInvalid"
	CauseLDAPUnavailable        status.CauseType = "LDAPUnavailable"
	CauseLDAPBindFailed         status.CauseType = "LDAPBindFailed"
	CauseLDAPSearchFailed       status.CauseType = "LDAPSearchFailed"
	CauseIssuanceFailed                          = status.CauseIssuanceFailed
)

type loginRoute struct {
	rc               *rest.Config
	gen              kubeconfig.Generator
	audit            *auditlog.Recorder
	jwtDuration      time.Duration
	jwtPrivateKey    *rsa.PrivateKey
	jwtKeyID         string
	returnKubeconfig bool
}

func (r *loginRoute) Name() string {
	return "ldap.login"
}

func (r *loginRoute) Pattern() string {
	return Path
}

func (r *loginRoute) Method() string {
	return http.MethodPost
}

//	curl -X POST "http://localhost:8080/ldap/login?name=forumsys" \
//	  -H 'Content-Type: application/json' \
//	  -d '{"username":"euler","password":"my_password"}'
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
			err := status.BadRequest(status.CauseMissingConfigName, errors.New("LDAPConfig 'name' must be specified"))
			status.LogFailure(log, err).Msg("empty 'name' parameter in query string")
			encode.Failure(wri, status.FromError(err))
			return
		}

		var lo loginInfo
		err := decode.JSONBody(wri, req, &lo)
		if err != nil && !decode.IsEmptyBodyError(err) {
			err = status.BadRequest(status.CauseInvalidRequestBody, err)
			status.LogFailure(log, err).Msg("invalid request body")
			encode.Failure(wri, status.FromError(err))
			return
		}

		cfg, err := getConfig(r.rc, name)
		if err != nil {
			status.LogFailure(log, err).Str("name", name).Msg("unable to fetch ldap configuration")
			encode.Failure(wri, status.FromError(err))
			return
		}

		nfo, err := doLogin(lo.Username, lo.Password, cfg)
		if err != nil {
			status.LogFailure(log, err).Str("name", name).
				Str("dialURL", cfg.dialURL).
				Msg("login with ldap server failed")
			encode.Failure(wri, status.FromError(err))
			// After the answer, and only what authn established (authn#254).
			r.audit.RefusedBy(req, auditlog.LoginAction(storage.StrategyLDAP), err)
			return
		}

		// A person's sign-in: authn marks it (userinfo.HumanGroup).
		nfo = userinfo.NewHumanUser(nfo)
		issued, err := r.gen.Generate(storage.StrategyLDAP, nfo, kubeconfig.Logger(log), kubeconfig.ArrivedAt(arrived), kubeconfig.AnswerTo(req.Context()))
		// After the token is signed (encode.Extras.Audit): it can take a while.
		record := func() {
			r.audit.Issuance(req, auditlog.LoginAction(storage.StrategyLDAP), nfo, jwtutil.PrincipalHuman, issued, err)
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
			Strategy:         &encode.Strategy{Kind: string(storage.StrategyLDAP), Name: name},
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

type loginInfo struct {
	Username string `json:"username"`
	Password string `json:"password"`
}
