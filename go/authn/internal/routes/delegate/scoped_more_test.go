package delegate

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const twoPolicies = `{"reservedPrefixes":["krateo:incident-analysis:","krateo:cost-review:"],"policies":[
 {"name":"incident-analysis","callers":{"usernames":["kagent"]},"audience":"krateo-incident-analysis",
  "groupPrefix":"krateo:incident-analysis:","namespaces":["tenant-.*"],"ttl":"30m"},
 {"name":"cost-review","callers":{"usernames":["somebody-else"]},"audience":"krateo-cost-review",
  "groupPrefix":"krateo:cost-review:","namespaces":["tenant-a","finance"],"ttl":"5m"}]}`

// Two policies side by side through the real route: each issues only its own
// prefix, audience, username and ttl; a caller of one can't use the other;
// each one's namespace list is its own.
func TestTwoPoliciesSideBySide(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(""))
	gen := &fakeGenerator{}
	h, _ := k.scopedRoute(t, rc, twoPolicies, clusterWith("tenant-a", "finance"), gen)

	out, nfo := issued(t, k, exchange(h, "sa", scopedForm("incident-analysis", "tenant-a")))
	assert.Equal(t, []string{"krateo:incident-analysis:tenant-a", userinfo.DelegatedGroup}, nfo.Groups)
	assert.Equal(t, "krateo:delegated:incident-analysis:tenant-a", nfo.Username)
	assert.Equal(t, []string{"krateo-incident-analysis"}, audOf(t, out.AccessToken))
	assert.InDelta(t, (30 * time.Minute).Seconds(), out.ExpiresIn, 2)

	// kagent is not a caller of cost-review: the same answer as no such policy.
	rec := exchange(h, "sa", scopedForm("cost-review", "tenant-a"))
	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "PolicyNotAllowed", cause(t, rec))
	assert.Equal(t, exchange(h, "sa", scopedForm("no-such", "tenant-a")).Body.String(), rec.Body.String())

	// Its own namespace list: finance is cost-review's, not incident-analysis's.
	rec = exchange(h, "sa", scopedForm("incident-analysis", "finance"))
	assert.Equal(t, "NamespaceNotAllowed", cause(t, rec))

	// And the other policy, for its own caller, issues its own identity.
	rc2, _ := apiserver(t, strings.Replace(mapping(""), `"kagent"`, `"somebody-else"`, 1))
	h2, _ := k.scopedRoute(t, rc2, twoPolicies, clusterWith("tenant-a", "finance"), gen)
	out, nfo = issued(t, k, exchange(h2, "sa", scopedForm("cost-review", "finance", "ttl", "2m")))
	assert.Equal(t, []string{"krateo:cost-review:finance", userinfo.DelegatedGroup}, nfo.Groups)
	assert.Equal(t, []string{"krateo-cost-review"}, audOf(t, out.AccessToken))
	assert.InDelta(t, (2 * time.Minute).Seconds(), out.ExpiresIn, 2)
	assert.Equal(t, "TTLExceedsPolicy", cause(t, exchange(h2, "sa", scopedForm("cost-review", "finance", "ttl", "6m"))), "its own max ttl")
	assert.Equal(t, "PolicyNotAllowed", cause(t, exchange(h2, "sa", scopedForm("incident-analysis", "tenant-a"))), "somebody-else is no caller of incident-analysis")
}

// The client-assertion path (/delegate/token, RFC 7523): a caller that signs an
// assertion gets a scoped token as one authenticated by a ServiceAccount token
// does; the control, a caller the policy doesn't name, is refused.
func TestScopedOverClientAssertion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		caller string
		code   int
	}{
		{"a caller the policy names", "gateway", http.StatusOK},
		{"control: a caller it doesn't", "other", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			api, rc := newClientAPI(t)
			api.mapping, api.secrets["gateway-client"] = gatewayMapping("", "gateway-client"), validCert(t, key)
			g := &gateway{keys: newKeys(t), key: key, api: api}
			audit, records := auditlogtest.New(t)
			doc := strings.Replace(scopedPolicies, `"kagent"`, `"`+tc.caller+`"`, 1)
			r := Route(rc, Options{PrivateKey: g.keys.current, KeyID: "current", Lookup: everyoneSignedIn{},
				Generator: &fakeGenerator{}, Audit: audit, ClientAssertions: true,
				Policies: policies(t, doc), Namespaces: clusterWith("tenant-a")})
			require.Equal(t, AssertionPath, r.Pattern())
			h := auditlog.Middleware(r.Handler())

			f := scopedForm("incident-analysis", "tenant-a")
			f.Set("client_id", "gateway")
			f.Set("client_assertion_type", ClientAssertionType)
			f.Set("client_assertion", g.assertion(t, nil))
			rec := exchange(h, "", f) // no bearer: the assertion authenticates
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusOK {
				out, nfo := issued(t, g.keys, rec)
				assert.Equal(t, []string{"krateo:incident-analysis:tenant-a", userinfo.DelegatedGroup}, nfo.Groups)
				assert.Equal(t, "gateway", nfo.Act.Sub)
				assert.Equal(t, []string{"krateo-incident-analysis"}, audOf(t, out.AccessToken))
			} else {
				assert.Equal(t, "PolicyNotAllowed", cause(t, rec))
			}
			rs := delegateRecords(records)
			require.Len(t, rs, 1)
			assert.Equal(t, "gateway", auditlogtest.String(rs[0], "user.name"))
		})
	}
}

// Two callers asking for the same policy and namespace get distinct
// credentials: the Secret is named from the actor too, so the second never
// overwrites the first, and each is the stored credential of its own token.
func TestTwoCallersNeverShareOrOverwriteACredential(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	k := newKeys(t)
	api, storeRC := newSecretsAPI(t)
	signer, _ := configtest.FakeSigner(t)
	gen := kubeconfig.NewGenerator(storeRC, kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"),
		kubeconfig.Log(zerolog.Nop()), kubeconfig.Lookup(everyoneSignedIn{}), kubeconfig.CertDuration(time.Hour),
		kubeconfig.Storage(storage.Default(storeRC)), kubeconfig.CSRClient(signer),
		kubeconfig.ReservedGroupPrefixes("krateo:incident-analysis:"))
	doc := strings.Replace(scopedPolicies, `["kagent"]`, `["kagent","kagent-two"]`, 1)

	ask := func(caller string) (string, string) {
		rc, _ := apiserver(t, strings.Replace(mapping(""), `"kagent"`, `"`+caller+`"`, 1))
		h, _ := k.scopedRoute(t, rc, doc, clusterWith("tenant-a"), gen)
		_, nfo := issued(t, k, exchange(h, "sa", scopedForm("incident-analysis", "tenant-a")))
		require.Equal(t, caller, nfo.Act.Sub)
		name := endpoints.DelegatedSecretName(nfo.Username, nfo.Act.Sub, nfo.Groups)
		sec, ok := api.read(name)
		require.True(t, ok)
		require.Equal(t, endpoints.DelegatedCredentialHeld,
			endpoints.CheckDelegatedCredential(sec, nfo.Username, nfo.Act.Sub, nfo.Groups, time.Now()))
		return name, string(sec.Data[storage.ClientCertLabel])
	}
	n1, crt1 := ask("kagent")
	n2, crt2 := ask("kagent-two")
	assert.NotEqual(t, n1, n2, "one Secret per caller")
	assert.NotEqual(t, crt1, crt2, "a certificate of its own")
	assert.Len(t, api.stored, 2)

	// The first caller's credential still holds after the second's was written.
	sec, ok := api.read(n1)
	require.True(t, ok)
	assert.Equal(t, crt1, string(sec.Data[storage.ClientCertLabel]), "not overwritten")
	// The second caller can't read as valid the first's under its own name.
	sec1, _ := api.read(n1)
	assert.NotEqual(t, endpoints.DelegatedCredentialHeld,
		endpoints.CheckDelegatedCredential(sec1, "krateo:delegated:incident-analysis:tenant-a", "kagent-two", []string{"krateo:incident-analysis:tenant-a"}, time.Now()))
}
