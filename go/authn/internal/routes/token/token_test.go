package token

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/apis/core"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// The client secret used throughout. Fake by design; the gitleaks:allow
// markers tell the secret scanner so.
const (
	goodSecret = "s3cr3t-0f-the-ci-client-7d1e" // gitleaks:allow
	badSecret  = "not-the-secret"
)

const baseURL = "https://authn.example.test"

// api is a fake apiserver holding Secrets, read by name in krateo-system.
type api struct {
	mu      sync.Mutex
	secrets map[string]map[string][]byte
	gets    map[string]int // reads by Secret name
}

// reads is how many times the Secret was read.
func (a *api) reads(name string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.gets[name]
}

// total is how many Secret reads the apiserver served.
func (a *api) total() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, v := range a.gets {
		n += v
	}
	return n
}

func (a *api) set(name string, data map[string][]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.secrets[name] = data
}

// gen is a Generator that records what it was asked to issue.
type gen struct {
	// real, when set, is the generator that decides (the reserved-prefix test).
	real     kubeconfig.Generator
	mu       sync.Mutex
	calls    int
	strategy storage.Strategy
	user     userinfo.Info
	opts     kubeconfig.IssueOptions
	notAfter time.Time
	err      error
}

func (g *gen) Generate(s storage.Strategy, u userinfo.Info, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	g.strategy, g.user, g.opts = s, u, kubeconfig.NewIssueOptions(opts...)
	if g.real != nil {
		return g.real.Generate(s, u, opts...)
	}
	if g.err != nil {
		return kubeconfig.Issued{}, g.err
	}
	return kubeconfig.Issued{NotAfter: g.notAfter}, nil
}
func (g *gen) GenerateStepUp(storage.Strategy, userinfo.Info, time.Duration, ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	panic("not used")
}
func (g *gen) GenerateDelegated(storage.Strategy, userinfo.Info, string, string, time.Duration, ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	panic("not used")
}

func (g *gen) CheckDelegated(storage.Strategy, userinfo.Info, string, ...kubeconfig.IssueOption) error {
	panic("not used")
}

type rig struct {
	t       *testing.T
	api     *api
	gen     *gen
	key     *rsa.PrivateKey
	handler http.Handler
	logs    *bytes.Buffer
	client  Client
}

func digest(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return []byte(hex.EncodeToString(sum[:]))
}

func newRig(t *testing.T, mutate ...func(*Client)) *rig {
	t.Helper()
	return newRigWith(t, nil, mutate...)
}

// newRigWith is newRig with the endpoint's options adjusted first.
func newRigWith(t *testing.T, options func(*Options), mutate ...func(*Client)) *rig {
	t.Helper()
	a := &api{secrets: map[string]map[string][]byte{}, gets: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		name, ok := strings.CutPrefix(r.URL.Path, "/api/v1/namespaces/krateo-system/secrets/")
		data, held := a.secrets[name]
		a.gets[name]++
		if !ok || !held {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
			return
		}
		enc := map[string]string{}
		for k, v := range data {
			enc[k] = base64.StdEncoding.EncodeToString(v)
		}
		out, _ := json.Marshal(map[string]any{"kind": "Secret", "apiVersion": "v1", "metadata": map[string]any{"name": name}, "data": enc})
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	a.set("ci-client", map[string][]byte{DefaultSecretKey: digest(goodSecret)})
	a.set("decoy", map[string][]byte{"password": []byte("decoy")})

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	g := &gen{notAfter: time.Now().Add(24 * time.Hour)}

	c := Client{
		ClientID: "ci-pipeline", Username: "ci-pipeline", Groups: []string{"ci", "deployers"},
		Principal: "agent", MaxTokenTTL: "30m",
		SecretRef: &secretRef,
	}
	for _, m := range mutate {
		m(&c)
	}
	cfg, err := ParseConfig(mustJSON(Config{Clients: []Client{c}}))
	require.NoError(t, err)

	logs := &bytes.Buffer{}
	r := &rig{t: t, api: a, gen: g, key: key, logs: logs, client: cfg.Clients[0]}
	opts := Options{RestConfig: &rest.Config{Host: srv.URL}, Clients: cfg.Clients, BaseURL: baseURL,
		DecoySecret: &core.SecretKeySelector{Name: "decoy", Namespace: "krateo-system", Key: "password"},
		// Roomy, so only the tests of the limit meet it.
		RatePerMinute: 6000, Burst: 1000,
		Generator: g, PrivateKey: key, KeyID: "kid-1"}
	if options != nil {
		options(&opts)
	}
	r.handler = routes.Serve([]routes.Route{
		Route(opts),
		jwks.Endpoint(&key.PublicKey, "kid-1"),
	}, zerolog.New(logs))
	return r
}

var secretRef = coreSecretRef()

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// post sends a form to /token.
func (r *rig) post(form url.Values, header map[string]string) *httptest.ResponseRecorder {
	r.t.Helper()
	req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	return rec
}

func basicHeader(id, secret string) map[string]string {
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))}
}

func grant() url.Values { return url.Values{"grant_type": {"client_credentials"}} }

func oauthErr(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &e), rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	return e.Error
}

// verified is a token verified against the JWKS the server publishes, the way
// a validator (snowplow) does: the key of the header's kid.
func (r *rig) verified(token string) (*jwt.Token, jwt.MapClaims) {
	r.t.Helper()
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, jwks.Path, nil))
	var set struct {
		Keys []struct{ Kid, N, E string } `json:"keys"`
	}
	require.NoError(r.t, json.Unmarshal(rec.Body.Bytes(), &set))
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		for _, k := range set.Keys {
			if k.Kid == t.Header["kid"] {
				n, _ := base64.RawURLEncoding.DecodeString(k.N)
				e, _ := base64.RawURLEncoding.DecodeString(k.E)
				return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
			}
		}
		return nil, fmt.Errorf("no key %v", t.Header["kid"])
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("krateo.io"))
	require.NoError(r.t, err)
	return tok, claims
}

type tokenBody struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// The token verifies against the JWKS, carries the declared username, groups
// and principal, and expires with the client's maxTokenTTL, whichever way the
// client authenticated.
//
// okf-feature: oauth-clients
func TestTokenIssuance(t *testing.T) {
	post := grant()
	post.Set("client_id", "ci-pipeline")
	post.Set("client_secret", goodSecret)
	for name, send := range map[string]func(*rig) *httptest.ResponseRecorder{
		"client_secret_basic": func(r *rig) *httptest.ResponseRecorder {
			return r.post(grant(), basicHeader("ci-pipeline", goodSecret))
		},
		"client_secret_post": func(r *rig) *httptest.ResponseRecorder { return r.post(post, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			rec := send(r)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

			var body tokenBody
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			assert.Equal(t, "Bearer", body.TokenType)
			assert.Equal(t, 1800, body.ExpiresIn)

			tok, claims := r.verified(body.AccessToken)
			assert.Equal(t, "RS256", tok.Method.Alg())
			assert.Equal(t, "kid-1", tok.Header["kid"])
			assert.Equal(t, "krateo.io", claims["iss"])
			assert.Equal(t, "ci-pipeline", claims["sub"])
			assert.Equal(t, "ci-pipeline", claims["username"])
			assert.Equal(t, []any{"ci", "deployers"}, claims["groups"])
			assert.Equal(t, "agent", claims["principal"])
			assert.NotContains(t, claims, "account_hash", "nobody signed in")
			exp, _ := claims["exp"].(float64)
			iat, _ := claims["iat"].(float64)
			assert.InDelta(t, 1800, exp-iat, 2)

			// The identity's credential was minted first, as a ServiceAccount
			// login's is, so snowplow finds <username>-clientconfig.
			assert.Equal(t, 1, r.gen.calls)
			assert.Equal(t, storage.StrategyServiceAccount, r.gen.strategy)
			assert.Equal(t, "ci-pipeline", r.gen.user.GetUserName())
			assert.Equal(t, []string{"ci", "deployers"}, r.gen.user.GetGroups())
			assert.Equal(t, "agent", r.gen.opts.Principal)
			assert.Equal(t, userinfo.Subject{Issuer: SubjectIssuer, ID: "ci-pipeline"}, r.gen.user.GetSubject())
			assert.NotContains(t, r.logs.String(), goodSecret)
		})
	}
}

// A token never outlives the certificate issued with it.
func TestTokenIsClampedToTheCertificate(t *testing.T) {
	r := newRig(t)
	r.gen.notAfter = time.Now().Add(5 * time.Minute)
	rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	require.Equal(t, http.StatusOK, rec.Code)
	var body tokenBody
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.InDelta(t, 300, body.ExpiresIn, 2)
}

// A credential that is already expired leaves no life for a token: the route
// refuses it itself, with a 500 and no token (authn#215).
func TestNoTokenForAnExpiredCertificate(t *testing.T) {
	r := newRig(t)
	r.gen.notAfter = time.Now().Add(-time.Minute)
	rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "access_token")
}

// A reserved group can't be declared, so a client's token never carries one.
//
// okf-feature: oauth-clients
func TestReservedGroupsAreRefusedAtLoad(t *testing.T) {
	for _, g := range []string{"krateo:principal:human", "krateo:loa:2"} {
		_, err := ParseConfig([]byte(`{"clients":[{"clientId":"c","username":"c","secretRef":{"name":"s","namespace":"n"},"groups":["` + g + `"]}]}`))
		require.Error(t, err, g)
		assert.Contains(t, err.Error(), "reserved")
	}
}

func TestConfigValidation(t *testing.T) {
	ok := `"clientId":"c","username":"c","secretRef":{"name":"s","namespace":"n"}`
	for name, doc := range map[string]string{
		"unknown field":      `{"clients":[{` + ok + `,"secrt":"x"}]}`,
		"no credential":      `{"clients":[{"clientId":"c","username":"c"}]}`,
		"colon in client id": `{"clients":[{"clientId":"a:b","username":"c","secretRef":{"name":"s","namespace":"n"}}]}`,
		"bad username":       `{"clients":[{"clientId":"c","username":"Not A Name","secretRef":{"name":"s","namespace":"n"}}]}`,
		"duplicate id":       `{"clients":[{` + ok + `},{` + ok + `}]}`,
		"duplicate username": `{"clients":[{` + ok + `},{"clientId":"d","username":"c","secretRef":{"name":"s","namespace":"n"}}]}`,
		"bad principal":      `{"clients":[{` + ok + `,"principal":"human"}]}`,
		"bad ttl":            `{"clients":[{` + ok + `,"maxTokenTTL":"-1h"}]}`,
		"secretRef no ns":    `{"clients":[{"clientId":"c","username":"c","secretRef":{"name":"s"}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig([]byte(doc))
			assert.Error(t, err)
		})
	}
	cfg, err := ParseConfig([]byte(`{"clients":[{` + ok + `}]}`))
	require.NoError(t, err)
	assert.Equal(t, DefaultSecretKey, cfg.Clients[0].SecretRef.Key)
	assert.Equal(t, DefaultMaxTokenTTL, cfg.Clients[0].TTL())
	assert.Equal(t, "service", cfg.Clients[0].Principal)
}

// A wrong secret is invalid_client, 401, with WWW-Authenticate; nothing is
// issued; and the answer says nothing about the client or the secret.
//
// okf-feature: oauth-clients
func TestWrongSecretIsInvalidClient(t *testing.T) {
	post := grant()
	post.Set("client_id", "ci-pipeline")
	post.Set("client_secret", badSecret)
	for name, send := range map[string]func(*rig) *httptest.ResponseRecorder{
		"basic": func(r *rig) *httptest.ResponseRecorder { return r.post(grant(), basicHeader("ci-pipeline", badSecret)) },
		"post":  func(r *rig) *httptest.ResponseRecorder { return r.post(post, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			rec := send(r)
			assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			assert.Equal(t, "invalid_client", oauthErr(t, rec))
			assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Basic")
			assert.Zero(t, r.gen.calls, "nothing is issued")
			assert.NotContains(t, rec.Body.String(), "ci-pipeline")
			assert.NotContains(t, r.logs.String(), badSecret)
			assert.NotContains(t, r.logs.String(), goodSecret)
		})
	}
}

// A client's Secret is named by the administrator's chart values, not by a
// sign-in object: it may be in a namespace other than authn's own.
func TestAClientSecretMayBeInAnotherNamespace(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "authn-system")
	r := newRig(t) // its Secrets are in krateo-system
	rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, 1, r.api.reads("ci-client"))
}

// An unknown client is refused exactly as a known one with a wrong secret.
//
// okf-feature: oauth-clients
func TestUnknownClientIsInvalidClient(t *testing.T) {
	r := newRig(t)
	known := r.post(grant(), basicHeader("ci-pipeline", badSecret))
	unknown := r.post(grant(), basicHeader("nobody", goodSecret))
	assert.Equal(t, http.StatusUnauthorized, unknown.Code)
	assert.Equal(t, "invalid_client", oauthErr(t, unknown))
	assert.Equal(t, known.Body.String(), unknown.Body.String(), "the two answers differ in nothing")
	assert.Equal(t, known.Header().Get("WWW-Authenticate"), unknown.Header().Get("WWW-Authenticate"))
	assert.Zero(t, r.gen.calls)
}

// No client authentication at all is invalid_client as well.
func TestNoAuthenticationIsInvalidClient(t *testing.T) {
	rec := newRig(t).post(grant(), nil)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "invalid_client", oauthErr(t, rec))
	assert.NotEmpty(t, rec.Header().Get("WWW-Authenticate"))
}

// A grant other than client_credentials is a 400, whoever asks.
func TestWrongGrantIsRefused(t *testing.T) {
	r := newRig(t)
	for grantType, want := range map[string]string{
		"password":           "unsupported_grant_type",
		"authorization_code": "unsupported_grant_type",
		"urn:ietf:params:oauth:grant-type:token-exchange": "unsupported_grant_type",
		"": "invalid_request",
	} {
		form := url.Values{}
		if grantType != "" {
			form.Set("grant_type", grantType)
		}
		rec := r.post(form, basicHeader("ci-pipeline", goodSecret))
		assert.Equal(t, http.StatusBadRequest, rec.Code, grantType)
		assert.Equal(t, want, oauthErr(t, rec), grantType)
	}
	assert.Zero(t, r.gen.calls)

	// A scope is refused too: none is defined.
	form := grant()
	form.Set("scope", "admin")
	rec := r.post(form, basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "invalid_scope", oauthErr(t, rec))
}

// The secret works in the Authorization header alone, or in the body alone;
// both at once, or in the URL, are refused (RFC 6749 section 2.3).
func TestSecretOnlyInBasicOrOnlyInPost(t *testing.T) {
	r := newRig(t)

	onlyBasic := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusOK, onlyBasic.Code, "basic alone")

	post := grant()
	post.Set("client_id", "ci-pipeline")
	post.Set("client_secret", goodSecret)
	onlyPost := r.post(post, nil)
	assert.Equal(t, http.StatusOK, onlyPost.Code, "post alone")

	both := r.post(post, basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusBadRequest, both.Code, "both")
	assert.Equal(t, "invalid_request", oauthErr(t, both))

	// A secret in the query string is never read.
	req := httptest.NewRequest(http.MethodPost, Path+"?client_id=ci-pipeline&client_secret="+goodSecret, strings.NewReader(grant().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code, "query string")

	// A client_id in the body that disagrees with the header.
	mixed := grant()
	mixed.Set("client_id", "someone-else")
	assert.Equal(t, http.StatusBadRequest, r.post(mixed, basicHeader("ci-pipeline", goodSecret)).Code)

	// A repeated parameter, a body that isn't a form, a GET.
	rep := url.Values{"grant_type": {"client_credentials", "client_credentials"}}
	assert.Equal(t, http.StatusBadRequest, r.post(rep, basicHeader("ci-pipeline", goodSecret)).Code)
	req = httptest.NewRequest(http.MethodPost, Path, strings.NewReader(`{"grant_type":"client_credentials"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	rec = httptest.NewRecorder()
	r.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
}

// A client that declares no secret can't use one, and an empty secret never
// authenticates.
func TestSecretlessClientAndEmptySecret(t *testing.T) {
	r := newRig(t)
	assert.Equal(t, http.StatusUnauthorized, r.post(grant(), basicHeader("ci-pipeline", "")).Code)

	only := newRig(t, func(c *Client) { c.SecretRef = nil; c.CertificateRef = &certRef })
	assert.Equal(t, http.StatusUnauthorized, only.post(grant(), basicHeader("ci-pipeline", goodSecret)).Code)
}

// A Secret authn can't read, or that holds no digest, is refused exactly as an
// unknown client is (401 invalid_client, the same body): a 500 for a known
// client and a 401 for an unknown one would tell a caller which client_ids
// exist. The real cause reaches the log, without the apiserver's text, which
// names the Secret.
func TestUnreadableSecretIsRefusedLikeAnUnknownClient(t *testing.T) {
	r := newRig(t)
	unknown := r.post(grant(), basicHeader("nobody", goodSecret))

	r.api.set("ci-client", map[string][]byte{DefaultSecretKey: []byte("not hex")})
	rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "invalid_client", oauthErr(t, rec))
	assert.Equal(t, unknown.Body.String(), rec.Body.String())
	assert.Contains(t, r.logs.String(), "hex SHA-256 digest")
	assert.NotContains(t, r.logs.String(), goodSecret)

	r.logs.Reset()
	r.api.mu.Lock()
	delete(r.api.secrets, "ci-client")
	r.api.mu.Unlock()
	rec = r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, unknown.Body.String(), rec.Body.String())
	assert.Equal(t, unknown.Header().Get("WWW-Authenticate"), rec.Header().Get("WWW-Authenticate"))
	assert.Contains(t, r.logs.String(), "NotFound", "the log says why")
	assert.NotContains(t, r.logs.String(), "ci-client", "the apiserver's message names the Secret: the log must not")
}

// A rotated secret needs no restart: the Secret is read on every request.
//
// okf-feature: oauth-clients
func TestRotationNeedsNoRestart(t *testing.T) {
	r := newRig(t)
	require.Equal(t, http.StatusOK, r.post(grant(), basicHeader("ci-pipeline", goodSecret)).Code)
	r.api.set("ci-client", map[string][]byte{DefaultSecretKey: digest("the-new-secret")})
	assert.Equal(t, http.StatusUnauthorized, r.post(grant(), basicHeader("ci-pipeline", goodSecret)).Code)
	assert.Equal(t, http.StatusOK, r.post(grant(), basicHeader("ci-pipeline", "the-new-secret")).Code)
}

// A credential a policy refuses is 403 unauthorized_client (RFC 6749 section 5.2); any other failure of the
// generator is 500 server_error.
func TestGeneratorFailures(t *testing.T) {
	r := newRig(t)
	r.gen.err = fmt.Errorf("the apiserver is down")
	rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "server_error", oauthErr(t, rec))

	r.gen.err = status.PolicyRefused("", fmt.Errorf("denied by policy"))
	rec = r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "unauthorized_client", oauthErr(t, rec))
}

// private_key_jwt (RFC 7523), through the verification /delegate/token uses.
//
// okf-feature: oauth-clients
func TestPrivateKeyJWT(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	r := newRig(t, func(c *Client) { c.CertificateRef = &certRef; c.SecretRef = nil })
	r.api.set("ci-cert", map[string][]byte{"tls.crt": certPEM(t, key)})

	assertion := func(mod func(*jwt.RegisteredClaims), signWith *rsa.PrivateKey) url.Values {
		now := time.Now()
		c := jwt.RegisteredClaims{Issuer: "ci-pipeline", Subject: "ci-pipeline", Audience: jwt.ClaimStrings{baseURL + Path},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), IssuedAt: jwt.NewNumericDate(now), ID: fmt.Sprint(now.UnixNano())}
		if mod != nil {
			mod(&c)
		}
		s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, c).SignedString(signWith)
		require.NoError(t, err)
		f := grant()
		f.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		f.Set("client_assertion", s)
		return f
	}

	rec := r.post(assertion(nil, key), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body tokenBody
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	_, claims := r.verified(body.AccessToken)
	assert.Equal(t, "ci-pipeline", claims["username"])

	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, form := range map[string]url.Values{
		"signed with another key": assertion(nil, other),
		"another audience":        assertion(func(c *jwt.RegisteredClaims) { c.Audience = jwt.ClaimStrings{"https://elsewhere"} }, key),
		// The audience set is exactly this installation's token endpoint: the
		// constant issuer is the same in every installation, so an assertion
		// addressed to it replays across them, and so does the bare base URL.
		"the constant issuer":  assertion(func(c *jwt.RegisteredClaims) { c.Audience = jwt.ClaimStrings{"krateo.io"} }, key),
		"the base URL":         assertion(func(c *jwt.RegisteredClaims) { c.Audience = jwt.ClaimStrings{baseURL} }, key),
		"another installation": assertion(func(c *jwt.RegisteredClaims) { c.Audience = jwt.ClaimStrings{"https://other.example.test/token"} }, key),
		"no audience":          assertion(func(c *jwt.RegisteredClaims) { c.Audience = nil }, key),
		"client_id isn't iss": func() url.Values {
			f := assertion(nil, key)
			f.Set("client_id", "someone-else")
			return f
		}(),
		"expired":        assertion(func(c *jwt.RegisteredClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour)) }, key),
		"too long-lived": assertion(func(c *jwt.RegisteredClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour)) }, key),
		"no jti":         assertion(func(c *jwt.RegisteredClaims) { c.ID = "" }, key),
		"unknown client": assertion(func(c *jwt.RegisteredClaims) { c.Issuer, c.Subject = "nobody", "nobody" }, key),
	} {
		rec := r.post(form, nil)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, name)
		assert.Equal(t, "invalid_client", oauthErr(t, rec), name)
	}

	// An assertion is used once.
	used := assertion(nil, key)
	assert.Equal(t, http.StatusOK, r.post(used, nil).Code)
	assert.Equal(t, http.StatusUnauthorized, r.post(used, nil).Code, "replay")

	// One method per request.
	both := assertion(nil, key)
	assert.Equal(t, http.StatusBadRequest, r.post(both, basicHeader("ci-pipeline", goodSecret)).Code)
}

var certRef = coreObjectRef("ci-cert")

func certPEM(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ci-pipeline"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Nothing a request carries or the Secret holds reaches the log or an answer.
func TestNoSecretIsLogged(t *testing.T) {
	r := newRig(t)
	for _, secret := range []string{goodSecret, badSecret} {
		rec := r.post(grant(), basicHeader("ci-pipeline", secret))
		assert.NotContains(t, rec.Body.String(), secret)
		assert.NotContains(t, rec.Body.String(), string(digest(goodSecret)))
	}
	assert.NotContains(t, r.logs.String(), goodSecret)
	assert.NotContains(t, r.logs.String(), badSecret)
	assert.NotContains(t, r.logs.String(), string(digest(goodSecret)))
	assert.NotContains(t, r.logs.String(), "ci-pipeline", "no log line names the client or its identity")
}
