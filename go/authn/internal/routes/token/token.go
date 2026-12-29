// Package token implements POST /token: the OAuth 2.0 token endpoint (RFC 6749
// §3.2) for the client credentials grant (§4.4), so a script or CI job outside
// the cluster gets the same platform token a login issues. The clients are
// declared configuration (clients.go). A client authenticates with
// client_secret_basic, client_secret_post or private_key_jwt (RFC 7523, the
// assertion code /delegate/token uses), and the token is issued and signed as
// a ServiceAccount login's is: the identity's <username>-clientconfig
// credential is minted first, and the JWT carries its username, groups,
// principal and expiry.
package token

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	kubesecrets "github.com/krateo-platformops/authn/internal/helpers/kube/secrets"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/delegate"
	"github.com/krateo-platformops/authn/internal/shortid"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"k8s.io/client-go/rest"
)

const (
	// Path is the token endpoint.
	Path = "/token"

	// GrantType is RFC 6749 §4.4's grant.
	GrantType = "client_credentials"

	// SubjectIssuer is the issuer of the subject a client credentials
	// identity is recorded under, next to its client_id. A ServiceAccount
	// login records its namespace there, so this must be a string no
	// namespace name can be: a DNS-1123 label holds no colon. Were it a
	// valid name, a ServiceAccount of that namespace named like a client_id
	// would have the identical claim.
	SubjectIssuer = "krateo:oauth-client"

	// unknownShards is how many rate-limit buckets the client_ids no client
	// declares share, so that a caller inventing names can't grow the
	// limiter without bound.
	unknownShards = 64

	maxBody = 16 << 10
)

// The authentication methods a client may use, by the name RFC 7591 and the
// discovery document give them.
const (
	MethodBasic = "client_secret_basic"
	MethodPost  = "client_secret_post"
	MethodJWT   = "private_key_jwt"
)

// Methods are the client authentication methods the endpoint implements.
func Methods() []string { return []string{MethodBasic, MethodPost, MethodJWT} }

// RFC 6749 §5.2's error codes, the ones this endpoint answers.
const (
	errInvalidRequest       = "invalid_request"
	errInvalidClient        = "invalid_client"
	errUnsupportedGrantType = "unsupported_grant_type"
	errInvalidScope         = "invalid_scope"
	errUnauthorizedClient   = "unauthorized_client"
	errTemporarilyUnavail   = "temporarily_unavailable"
	errServerError          = "server_error"
)

// Options configures the endpoint.
type Options struct {
	RestConfig *rest.Config
	Clients    []Client
	// BaseURL is where this installation is served. The one audience a
	// client assertion may be addressed to is its token endpoint,
	// BaseURL+Path: an assertion meant for another installation's endpoint
	// (or any other string, such as the constant token issuer every
	// installation shares) is refused. Empty accepts no assertion.
	BaseURL string

	// DecoySecret is read for a client that doesn't exist, or has no
	// credential of the kind presented, so that a refusal costs the Secret
	// read a known client's does. Nil skips the read.
	DecoySecret *core.SecretKeySelector

	// RatePerMinute and Burst bound the requests of one client_id before
	// it is authenticated (a token bucket); zero is the delegation
	// default.
	RatePerMinute int
	Burst         int
	// Now is the limiter's clock; nil is time.Now.
	Now func() time.Time

	Generator  kubeconfig.Generator
	Audit      *auditlog.Recorder
	PrivateKey *rsa.PrivateKey
	KeyID      string
}

// Route returns POST /token.
func Route(opts Options) routes.Route {
	r := &route{opts: opts, clients: map[string]*Client{},
		rate: delegate.NewKeyLimiter(opts.RatePerMinute, opts.Burst, opts.Now)}
	for i := range opts.Clients {
		r.clients[opts.Clients[i].ClientID] = &opts.Clients[i]
	}
	return r
}

var _ routes.Route = (*route)(nil)

type route struct {
	opts    Options
	clients map[string]*Client
	jtis    delegate.JTIs
	rate    *delegate.KeyLimiter
}

func (r *route) Name() string    { return "token" }
func (r *route) Pattern() string { return Path }
func (r *route) Method() string  { return http.MethodPost }

// secretMatches reports whether the presented client secret is the one whose
// SHA-256 digest is stored, in time that depends on neither: both are digests
// of one length, compared with subtle.ConstantTimeCompare. A variable, so a
// test can replace it.
var secretMatches = func(presented string, storedDigest []byte) bool {
	sum := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(sum[:], storedDigest) == 1
}

// noDigest is what an unknown client's secret is compared with, so a refusal
// costs the comparison a known client's does.
var noDigest = make([]byte, sha256.Size)

// refusal is a failed request: what the caller is told, and why, for the log.
type refusal struct {
	httpCode int
	code     string
	desc     string
	why      error
	retry    time.Duration
}

func (e *refusal) Error() string { return e.code + ": " + e.desc }

func invalidRequest(desc string) *refusal {
	return &refusal{http.StatusBadRequest, errInvalidRequest, desc, nil, 0}
}

// invalidClient is the one answer for every way client authentication fails:
// an unknown client, a wrong secret, a bad assertion. why is for the log.
func invalidClient(why error) *refusal {
	return &refusal{http.StatusUnauthorized, errInvalidClient, "client authentication failed", why, 0}
}

func serverError(why error) *refusal {
	return &refusal{http.StatusInternalServerError, errServerError, "the token could not be issued", why, 0}
}

func (r *route) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context())
		client, rf := r.authenticate(req)
		if rf != nil {
			if rf.why != nil {
				// The reason names no client and no secret.
				log.Warn().Int("code", rf.httpCode).Str("oauth_error", rf.code).Err(rf.why).Msg("token request refused")
			}
			write(wri, rf)
			return
		}
		body, rf := r.issue(req, client)
		if rf != nil {
			log.Error().Int("code", rf.httpCode).Str("oauth_error", rf.code).Err(rf.why).Msg("token issuance failed")
			write(wri, rf)
			return
		}
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		wri.Header().Set("Pragma", "no-cache")
		wri.WriteHeader(http.StatusOK)
		_, _ = wri.Write(body)
	}
}

// write answers with RFC 6749 §5.2's error response.
func write(wri http.ResponseWriter, rf *refusal) {
	wri.Header().Set("Content-Type", "application/json")
	wri.Header().Set("Cache-Control", "no-store")
	wri.Header().Set("Pragma", "no-cache")
	if rf.httpCode == http.StatusUnauthorized {
		wri.Header().Set("WWW-Authenticate", `Basic realm="krateo", charset="UTF-8"`)
	}
	if rf.retry > 0 {
		wri.Header().Set("Retry-After", strconv.Itoa(int((rf.retry+time.Second-1)/time.Second)))
	}
	wri.WriteHeader(rf.httpCode)
	_ = json.NewEncoder(wri).Encode(map[string]string{"error": rf.code, "error_description": rf.desc})
}

// Unavailable answers err, a failure that may pass, in RFC 6749's format, for
// what refuses a request before this route sees it.
func Unavailable(wri http.ResponseWriter, err status.CauseError) {
	write(wri, &refusal{err.Code, errTemporarilyUnavail, err.Error(), nil, err.RetryAfter})
}

// authenticate reads the request and authenticates its client by exactly one
// method (RFC 6749 §2.3).
func (r *route) authenticate(req *http.Request) (*Client, *refusal) {
	if mt, _, err := mime.ParseMediaType(req.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, invalidRequest("the body must be application/x-www-form-urlencoded")
	}
	req.Body = http.MaxBytesReader(nil, req.Body, maxBody)
	if err := req.ParseForm(); err != nil {
		return nil, invalidRequest("the body is not a valid form")
	}
	// Only the body: a secret is never taken from the URL.
	form := req.PostForm
	for k, v := range form {
		if len(v) > 1 {
			return nil, invalidRequest("parameter " + k + " is repeated")
		}
	}

	switch g := form.Get("grant_type"); {
	case !form.Has("grant_type") || g == "":
		return nil, invalidRequest("grant_type is required")
	case g != GrantType:
		return nil, &refusal{http.StatusBadRequest, errUnsupportedGrantType, "only the client_credentials grant is supported", nil, 0}
	}
	if form.Get("scope") != "" {
		return nil, &refusal{http.StatusBadRequest, errInvalidScope, "this endpoint takes no scope", nil, 0}
	}

	authz := req.Header.Get("Authorization")
	hasBasic, hasPost, hasJWT := authz != "", form.Has("client_secret"), form.Has("client_assertion") || form.Has("client_assertion_type")
	n := 0
	for _, b := range []bool{hasBasic, hasPost, hasJWT} {
		if b {
			n++
		}
	}
	switch {
	case n > 1:
		return nil, invalidRequest("authenticate with one method only")
	case n == 0:
		return nil, invalidClient(errors.New("no client authentication"))
	case hasJWT:
		return r.byAssertion(req, form)
	case hasBasic:
		scheme, _, _ := strings.Cut(authz, " ")
		if !strings.EqualFold(scheme, "Basic") {
			return nil, invalidRequest("the Authorization header must be Basic")
		}
		id, secret, ok := req.BasicAuth()
		if !ok {
			return nil, invalidClient(errors.New("malformed Basic credentials"))
		}
		// RFC 6749 §2.3.1: both are form-urlencoded before they are encoded
		// for Basic.
		id, err1 := url.QueryUnescape(id)
		secret, err2 := url.QueryUnescape(secret)
		if err1 != nil || err2 != nil {
			return nil, invalidClient(errors.New("malformed Basic credentials"))
		}
		if ids := form["client_id"]; len(ids) == 1 && ids[0] != id {
			return nil, invalidRequest("client_id disagrees with the Authorization header")
		}
		return r.bySecret(req, id, secret)
	default:
		return r.bySecret(req, form.Get("client_id"), form.Get("client_secret"))
	}
}

// limit takes one token of the client_id's pre-authentication budget. It runs
// before anything costly (a Secret read, a certificate signing request), for
// every request, whether the client exists or not: a client_id nobody declares
// shares one of a fixed set of buckets, so the bound holds without the
// limiter growing with what a caller invents.
func (r *route) limit(id string) *refusal {
	key := "c:" + id
	if r.clients[id] == nil {
		h := fnv.New32a()
		_, _ = h.Write([]byte(id))
		key = "u:" + strconv.Itoa(int(h.Sum32()%unknownShards))
	}
	ok, wait := r.rate.Allow(key)
	if ok {
		return nil
	}
	return &refusal{http.StatusTooManyRequests, errTemporarilyUnavail, "too many requests", errors.New("client rate limited"), wait}
}

// decoy reads the decoy Secret and drops it, so a refusal of a client that
// doesn't exist costs what a known client's Secret read does. A failed read is
// no matter: the request is refused either way.
func (r *route) decoy(ctx context.Context) {
	if r.opts.DecoySecret != nil {
		_, _ = kubesecrets.Get(ctx, r.opts.RestConfig, r.opts.DecoySecret)
	}
}

// readFailure is why a client's Secret couldn't be used, for the log: the
// apiserver's reason, never its message, which names the Secret.
func readFailure(what string, err error) error {
	if reason := apierrors.ReasonForError(err); reason != "" {
		return fmt.Errorf("%s: the apiserver answered %s", what, reason)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// bySecret checks the client secret against the digest in the client's Secret.
// Every way it can fail is the same refusal, whether the client exists, has a
// Secret, or the Secret holds a digest: the real cause only reaches the log.
func (r *route) bySecret(req *http.Request, id, secret string) (*Client, *refusal) {
	if rf := r.limit(id); rf != nil {
		return nil, rf
	}
	c := r.clients[id]
	if c == nil || c.SecretRef == nil {
		r.decoy(req.Context())
		_ = secretMatches(secret, noDigest)
		return nil, invalidClient(errors.New("unknown client, or one with no secret"))
	}
	sec, err := kubesecrets.Get(req.Context(), r.opts.RestConfig, c.SecretRef)
	if err != nil {
		_ = secretMatches(secret, noDigest)
		return nil, invalidClient(readFailure("reading the client's Secret", err))
	}
	digest, err := hex.DecodeString(strings.TrimSpace(string(sec.Data[c.SecretRef.Key])))
	if err != nil || len(digest) != sha256.Size {
		_ = secretMatches(secret, noDigest)
		return nil, invalidClient(errors.New("the client's Secret doesn't hold a hex SHA-256 digest under its key"))
	}
	// An empty secret never authenticates, whatever digest is stored (the
	// digest of "" is a digest like any other).
	if !secretMatches(secret, digest) || secret == "" {
		return nil, invalidClient(errors.New("wrong client secret"))
	}
	return c, nil
}

// byAssertion checks a client assertion (RFC 7523) with the delegate package's
// verification, against the certificate the client registers. As bySecret, it
// refuses every failure alike.
func (r *route) byAssertion(req *http.Request, form url.Values) (*Client, *refusal) {
	if form.Get("client_assertion_type") != delegate.ClientAssertionType || !form.Has("client_assertion") {
		return nil, invalidClient(fmt.Errorf("one client_assertion of type %s is required", delegate.ClientAssertionType))
	}
	assertion := form.Get("client_assertion")
	id, err := delegate.UnverifiedIssuer(assertion)
	if err != nil {
		return nil, invalidClient(err)
	}
	if ids := form["client_id"]; len(ids) == 1 && ids[0] != id {
		return nil, invalidClient(errors.New("client_id isn't iss"))
	}
	if rf := r.limit(id); rf != nil {
		return nil, rf
	}
	c := r.clients[id]
	if c == nil || c.CertificateRef == nil {
		r.decoy(req.Context())
		return nil, invalidClient(errors.New("unknown client, or one registering no certificate"))
	}
	key, err := delegate.RegisteredKey(req.Context(), r.opts.RestConfig, c.CertificateRef.Namespace, c.CertificateRef.Name)
	if err != nil {
		return nil, invalidClient(readFailure("reading the client's certificate", err))
	}
	// Only this installation's own token endpoint: otherwise the assertion is
	// replayable at any installation that registers the same client_id and
	// certificate.
	var auds []string
	if r.opts.BaseURL != "" {
		auds = []string{r.opts.BaseURL + Path}
	}
	if err := delegate.VerifyAssertion(assertion, id, auds, key, &r.jtis, nowFunc()); err != nil {
		return nil, invalidClient(err)
	}
	return c, nil
}

// issue mints the identity's credential and signs its token, as a
// ServiceAccount login does, and returns RFC 6749 §5.1's response body.
func (r *route) issue(req *http.Request, c *Client) ([]byte, *refusal) {
	log := zerolog.Ctx(req.Context())
	exts := userinfo.Extensions{}
	exts.Add("name", c.DisplayName)
	uid, _ := shortid.Generate()
	nfo := userinfo.NewDefaultUser(c.Username, uid, c.Groups, exts)
	nfo.Subject = userinfo.Subject{Issuer: SubjectIssuer, ID: c.ClientID}

	issued, err := r.opts.Generator.Generate(storage.StrategyServiceAccount, nfo,
		kubeconfig.AsPrincipal(c.Principal), kubeconfig.Logger(*log), kubeconfig.AnswerTo(req.Context()))
	r.opts.Audit.Issuance(req, auditlog.LoginAction(storage.StrategyServiceAccount), nfo, jwtutil.Principal(c.Principal), issued, err)
	if err != nil {
		if st := status.FromError(err); st.Code == http.StatusForbidden {
			return nil, &refusal{http.StatusForbidden, errUnauthorizedClient, "the identity's credential was refused", err, 0}
		}
		err = fmt.Errorf("minting the credential: %w", err)
		if timeout, ok := status.AsSignerTimeout(err); ok {
			// The cause has no place in RFC 6749's answer: the code, the text and
			// Retry-After say it.
			return nil, &refusal{timeout.Code, errTemporarilyUnavail, timeout.Error(), err, timeout.RetryAfter}
		}
		return nil, serverError(err)
	}

	// A token never outlives the credential issued with it.
	dur := encode.TokenDuration(c.TTL(), issued.NotAfter)
	if dur <= 0 {
		return nil, serverError(errors.New("the credential has already expired"))
	}
	tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{
		Username:   nfo.GetUserName(),
		Groups:     nfo.GetGroups(),
		Duration:   dur,
		KeyID:      r.opts.KeyID,
		PrivateKey: r.opts.PrivateKey,
		Principal:  jwtutil.Principal(c.Principal),
	})
	if err != nil {
		return nil, serverError(fmt.Errorf("signing the token: %w", err))
	}
	body, err := json.Marshal(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": int(dur.Seconds())})
	if err != nil {
		return nil, serverError(err)
	}
	return append(body, '\n'), nil
}
