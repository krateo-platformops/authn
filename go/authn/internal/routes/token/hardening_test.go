package token

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"k8s.io/apimachinery/pkg/util/validation"
)

// answer is what a caller sees of a refusal.
type answer struct {
	code   int
	body   string
	header string
}

func answerOf(rec *httptest.ResponseRecorder) answer {
	return answer{rec.Code, rec.Body.String(), rec.Header().Get("WWW-Authenticate") + "|" + rec.Header().Get("Content-Type") + "|" + rec.Header().Get("Cache-Control")}
}

func (r *rig) assertionFor(id string, signWith *rsa.PrivateKey) url.Values {
	r.t.Helper()
	now := time.Now()
	s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{Issuer: id, Subject: id,
		Audience:  jwt.ClaimStrings{baseURL + Path},
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), IssuedAt: jwt.NewNumericDate(now), ID: fmt.Sprint(now.UnixNano())}).SignedString(signWith)
	require.NoError(r.t, err)
	f := grant()
	f.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	f.Set("client_assertion", s)
	return f
}

// Whatever is wrong with the client, the caller gets one answer, and the
// apiserver is asked the same number of times: a client that exists must not
// be told apart by the status (a 500 for a missing Secret), the body, or the
// cost of the refusal (a Secret read the unknown client doesn't cost).
//
// okf-feature: oauth-clients
func TestRefusalsAreIndistinguishable(t *testing.T) {
	// The Secret-based client.
	r := newRig(t)
	type probe struct {
		name  string
		setup func()
		id    string
		pass  string
	}
	missing := func() {
		r.api.mu.Lock()
		delete(r.api.secrets, "ci-client")
		r.api.mu.Unlock()
	}
	var base answer
	for i, p := range []probe{
		{"unknown client", func() {}, "nobody", goodSecret},
		{"wrong secret", func() {}, "ci-pipeline", badSecret},
		{"empty secret", func() {}, "ci-pipeline", ""},
		{"digest isn't hex", func() { r.api.set("ci-client", map[string][]byte{DefaultSecretKey: []byte("not hex")}) }, "ci-pipeline", goodSecret},
		{"the Secret is missing", missing, "ci-pipeline", goodSecret},
	} {
		p.setup()
		before, decoyBefore := r.api.total(), r.api.reads("decoy")
		rec := r.post(grant(), basicHeader(p.id, p.pass))
		got := answerOf(rec)
		if i == 0 {
			base = got
			assert.Equal(t, http.StatusUnauthorized, got.code)
		}
		assert.Equal(t, base, got, p.name)
		assert.Equal(t, before+1, r.api.total(), "%s: exactly one Secret read (the client's, or the decoy)", p.name)
		if p.id == "nobody" {
			assert.Equal(t, decoyBefore+1, r.api.reads("decoy"), "an unknown client reads the decoy")
		}
	}
	assert.Zero(t, r.gen.calls)

	// The assertion-based client.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	c := newRig(t, func(c *Client) { c.CertificateRef = &certRef; c.SecretRef = nil })
	c.api.set("ci-cert", map[string][]byte{"tls.crt": certPEM(t, key)})
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	var want answer
	for i, p := range []struct {
		name  string
		setup func()
		id    string
		key   *rsa.PrivateKey
	}{
		{"unknown client", func() {}, "nobody", key},
		{"wrong key", func() {}, "ci-pipeline", other},
		{"certificate isn't PEM", func() { c.api.set("ci-cert", map[string][]byte{"tls.crt": []byte("junk")}) }, "ci-pipeline", key},
		{"certificate Secret missing", func() {
			c.api.mu.Lock()
			delete(c.api.secrets, "ci-cert")
			c.api.mu.Unlock()
		}, "ci-pipeline", key},
	} {
		p.setup()
		before, decoyBefore := c.api.total(), c.api.reads("decoy")
		got := answerOf(c.post(c.assertionFor(p.id, p.key), nil))
		if i == 0 {
			want = got
			assert.Equal(t, http.StatusUnauthorized, got.code)
		}
		assert.Equal(t, want, got, p.name)
		assert.Equal(t, before+1, c.api.total(), "%s: exactly one Secret read", p.name)
		if p.id == "nobody" {
			assert.Equal(t, decoyBefore+1, c.api.reads("decoy"))
		}
	}
	assert.Zero(t, c.gen.calls)

	// A client that registers no certificate, asked for one, is refused like
	// an unknown one, and costs the decoy read.
	s := newRig(t)
	before, decoyBefore := s.api.total(), s.api.reads("decoy")
	rec := s.post(s.assertionFor("ci-pipeline", key), nil)
	assert.Equal(t, want, answerOf(rec))
	assert.Equal(t, before+1, s.api.total())
	assert.Equal(t, decoyBefore+1, s.api.reads("decoy"))
}

// Before a client is authenticated, its requests are limited: past the burst a
// request is a 429 and costs the apiserver nothing, and the limit is per
// client_id, the same whether the client exists or not. A refill lets it
// through again.
//
// okf-feature: oauth-clients
func TestRequestsAreLimitedBeforeAuthentication(t *testing.T) {
	now := time.Now()
	r := newRigWith(t, func(o *Options) {
		o.RatePerMinute, o.Burst = 6, 3
		o.Now = func() time.Time { return now }
	})
	before := r.api.total()
	for i := 0; i < 3; i++ {
		assert.Equal(t, http.StatusUnauthorized, r.post(grant(), basicHeader("ci-pipeline", badSecret)).Code, "within the burst")
	}
	assert.Equal(t, before+3, r.api.total())

	rec := r.post(grant(), basicHeader("ci-pipeline", badSecret))
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "temporarily_unavailable", oauthErr(t, rec))
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
	assert.Equal(t, before+3, r.api.total(), "a limited request reads no Secret")

	// The right secret is limited too: a flood can't be spent minting.
	assert.Equal(t, http.StatusTooManyRequests, r.post(grant(), basicHeader("ci-pipeline", goodSecret)).Code)
	assert.Zero(t, r.gen.calls)

	// Per client_id: another client_id has its own budget...
	assert.Equal(t, http.StatusUnauthorized, r.post(grant(), basicHeader("someone-else", badSecret)).Code)

	// ...and an unknown client_id is limited as a known one is, with the same answer.
	var last *httptest.ResponseRecorder
	for i := 0; i < 5; i++ {
		last = r.post(grant(), basicHeader("nobody", badSecret))
	}
	assert.Equal(t, http.StatusTooManyRequests, last.Code)
	assert.Equal(t, rec.Body.String(), last.Body.String())

	// The assertion path is limited by the assertion's iss.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	for i := 0; i < 5; i++ {
		last = r.post(r.assertionFor("ci-pipeline", key), nil)
	}
	assert.Equal(t, http.StatusTooManyRequests, last.Code)

	// A minute later (6 a minute), the budget is back.
	now = now.Add(time.Minute)
	assert.Equal(t, http.StatusOK, r.post(grant(), basicHeader("ci-pipeline", goodSecret)).Code)
}

// An authenticated client can't mint without bound either: the budget counts
// every request, so a client holding the right secret is limited.
func TestMintingIsLimited(t *testing.T) {
	now := time.Now()
	r := newRigWith(t, func(o *Options) {
		o.RatePerMinute, o.Burst = 1, 2
		o.Now = func() time.Time { return now }
	})
	for i := 0; i < 2; i++ {
		require.Equal(t, http.StatusOK, r.post(grant(), basicHeader("ci-pipeline", goodSecret)).Code)
	}
	assert.Equal(t, http.StatusTooManyRequests, r.post(grant(), basicHeader("ci-pipeline", goodSecret)).Code)
	assert.Equal(t, 2, r.gen.calls, "no third credential was minted")
}

// A claim from a client can't be a ServiceAccount's. A ServiceAccount login
// records its namespace as the issuer of the subject, so the client's issuer
// must be something no namespace is called: a namespace name is a DNS-1123
// label, which has no colon.
func TestSubjectIssuerIsNoNamespaceName(t *testing.T) {
	assert.NotEmpty(t, validation.IsDNS1123Label(SubjectIssuer), "%q is a valid namespace name", SubjectIssuer)
	assert.NotEqual(t,
		storage.EncodeClaim(storage.StrategyServiceAccount, SubjectIssuer, "ci-pipeline"),
		storage.EncodeClaim(storage.StrategyServiceAccount, "oauth-client", "ci-pipeline"))

	r := newRig(t)
	require.Equal(t, http.StatusOK, r.post(grant(), basicHeader("ci-pipeline", goodSecret)).Code)
	got := r.gen.user.GetSubject()
	assert.NotEmpty(t, validation.IsDNS1123Label(got.Issuer), "the issuer of the claim issued is no namespace name")
}

// A group Kubernetes reserves is refused when the file loads, so the pod fails
// at start, not each request as a 403.
func TestSystemGroupsAreRefusedAtLoad(t *testing.T) {
	for _, g := range []string{"system:masters", "system:authenticated", "system:serviceaccounts:kube-system", "system:"} {
		_, err := ParseConfig([]byte(`{"clients":[{"clientId":"c","username":"c","secretRef":{"name":"s","namespace":"n"},"groups":["` + g + `"]}]}`))
		require.Error(t, err, g)
		assert.Contains(t, err.Error(), "system:", g)
	}
	// Control: a platform group (not authn's own) and a name that only starts
	// like system: are fine.
	_, err := ParseConfig([]byte(`{"clients":[{"clientId":"c","username":"c","secretRef":{"name":"s","namespace":"n"},"groups":["krateo:ops","systemx","my:system:g"]}]}`))
	assert.NoError(t, err)
}

// An empty client secret never authenticates, even where the stored digest is
// the digest of the empty string.
func TestEmptySecretNeverAuthenticates(t *testing.T) {
	r := newRig(t)
	r.api.set("ci-client", map[string][]byte{DefaultSecretKey: digest("")})
	assert.Equal(t, http.StatusUnauthorized, r.post(grant(), basicHeader("ci-pipeline", "")).Code)
	post := grant()
	post.Set("client_id", "ci-pipeline")
	post.Set("client_secret", "")
	assert.Equal(t, http.StatusUnauthorized, r.post(post, nil).Code)
	assert.Zero(t, r.gen.calls)
}

// The token endpoint with no public URL has no audience to hold an assertion
// to, so it takes none.
func TestNoBaseURLAcceptsNoAssertion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	r := newRigWith(t, func(o *Options) { o.BaseURL = "" }, func(c *Client) { c.CertificateRef = &certRef; c.SecretRef = nil })
	r.api.set("ci-cert", map[string][]byte{"tls.crt": certPEM(t, key)})
	assert.Equal(t, http.StatusUnauthorized, r.post(r.assertionFor("ci-pipeline", key), nil).Code)
}

// A refusal logs its cause under one key, and no log line carries the
// apiserver's text, which names the Secret.
func TestLogLinesHaveOneErrorKey(t *testing.T) {
	r := newRig(t)
	r.post(grant(), basicHeader("ci-pipeline", badSecret))
	r.gen.err = fmt.Errorf("the apiserver is down")
	r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	lines := strings.Split(strings.TrimSpace(r.logs.String()), "\n")
	require.Len(t, lines, 2)
	for _, l := range lines {
		assert.LessOrEqual(t, strings.Count(l, `"error":`), 1, l)
		assert.Contains(t, l, `"oauth_error":`)
	}
}

// Every issuance is audited, whatever the outcome: success, a refusal by the
// credential guard (denied) and a failure to mint. Without the call the
// records are missing and nothing else fails.
func TestIssuanceIsAudited(t *testing.T) {
	action := auditlog.LoginAction(storage.StrategyServiceAccount)
	for name, tc := range map[string]struct {
		setup   func(*rig)
		code    int
		outcome string
	}{
		"success": {func(*rig) {}, http.StatusOK, audit.OutcomeSuccess},
		"denied": {func(r *rig) {
			r.gen.real = realgen.New(t, "krateo:incident-analysis:")
		}, http.StatusForbidden, audit.OutcomeDenied},
		"failure": {func(r *rig) { r.gen.err = fmt.Errorf("the apiserver is down") }, http.StatusInternalServerError, audit.OutcomeFailure},
	} {
		t.Run(name, func(t *testing.T) {
			ar, rec := auditlogtest.New(t)
			groups := []string{"ci"}
			if name == "denied" {
				groups = []string{"krateo:incident-analysis:tenant-a"}
			}
			r := newRigWith(t, func(o *Options) { o.Audit = ar }, func(c *Client) { c.Groups = groups })
			tc.setup(r)
			resp := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
			require.Equal(t, tc.code, resp.Code, resp.Body.String())

			// The rig's fake generator reports no Secret write, so the record's
			// shape isn't asserted here (auditlog's own tests do that): that it
			// is written once, for this action and outcome, is.
			var found []sdklog.Record
			for _, rc := range rec.Records() {
				if auditlogtest.String(rc, "krateo.action") == action {
					found = append(found, rc)
				}
			}
			require.Len(t, found, 1, "one audit record of %s", action)
			assert.Equal(t, tc.outcome, auditlogtest.String(found[0], "krateo.audit.outcome"))
		})
	}

	// A refused client is no verified identity: nothing is recorded.
	ar, rec := auditlogtest.New(t)
	r := newRigWith(t, func(o *Options) { o.Audit = ar })
	assert.Equal(t, http.StatusUnauthorized, r.post(grant(), basicHeader("ci-pipeline", badSecret)).Code)
	assert.Empty(t, rec.Records())
}
