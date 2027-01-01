package delegate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"k8s.io/client-go/rest"
)

const scopedPolicies = `{"reservedPrefixes":["krateo:incident-analysis:"],"policies":[{
	"name":"incident-analysis",
	"callers":{"usernames":["kagent"]},
	"audience":"krateo-incident-analysis",
	"groupPrefix":"krateo:incident-analysis:",
	"namespaces":["tenant-.*","shared"],
	"ttl":"30m"}]}`

func policies(t *testing.T, doc string) *PolicyConfig {
	t.Helper()
	cfg, err := ParsePolicies([]byte(doc))
	require.NoError(t, err)
	return cfg
}

// namespaces is a NamespaceChecker holding fixed namespaces, counting asks.
type namespaces struct {
	mu     sync.Mutex
	active map[string]bool // name -> active; absent: no such namespace
	err    error
	asked  []string
}

func (n *namespaces) Active(_ context.Context, name string) (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked = append(n.asked, name)
	return n.active[name], n.err
}

func clusterWith(names ...string) *namespaces {
	n := &namespaces{active: map[string]bool{}}
	for _, name := range names {
		n.active[name] = true
	}
	return n
}

func scopedForm(policy, namespace string, kv ...string) url.Values {
	f := url.Values{"grant_type": {GrantType}, "policy": {policy}, "namespace": {namespace}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return f
}

// scopedRoute is the route as main serves it with policies declared, over a
// fake generator that records what it is asked to issue.
func (k keys) scopedRoute(t *testing.T, rc *rest.Config, doc string, ns NamespaceChecker, gen kubeconfig.Generator) (http.Handler, *audittest.Recorder) {
	t.Helper()
	audit, records := auditlogtest.New(t)
	h := auditlog.Middleware(Route(rc, Options{
		PrivateKey: k.current, KeyID: "current", Audit: audit, Lookup: everyoneSignedIn{},
		Generator: gen, Policies: policies(t, doc), Namespaces: ns,
	}).Handler())
	return h, records
}

// audOf is the aud claim of a token, read from its payload.
func audOf(t *testing.T, tok string) []string {
	t.Helper()
	parts := strings.Split(tok, ".")
	require.Len(t, parts, 3)
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var c struct {
		Aud []string `json:"aud"`
	}
	require.NoError(t, json.Unmarshal(b, &c))
	return c.Aud
}

// delegateRecords are the /delegate records among those written.
func delegateRecords(records *audittest.Recorder) []sdklog.Record {
	var out []sdklog.Record
	for _, r := range records.Records() {
		if auditlogtest.String(r, "krateo.action") == auditlog.ActionDelegate {
			out = append(out, r)
		}
	}
	return out
}

// The grant: the caller named by the policy gets the identity of tenant-a, and
// only that: one group, a username no real user has, itself as actor, nothing
// of its own mapping's groups (krateo:agents), a lifetime of at most the
// policy's. The credential is minted for exactly that, as a scoped
// delegation.
//
// okf-feature: namespace-delegation
func TestScopedGrant(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping("")) // the mapping opts into no delegation: the policy is what allows
	gen := &fakeGenerator{}
	h, records := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), gen)

	rec := exchange(h, "projected-sa-token", scopedForm("incident-analysis", "tenant-a"))
	out, nfo := issued(t, k, rec)

	assert.Equal(t, TokenTypeJWT, out.IssuedTokenType)
	assert.InDelta(t, (30 * time.Minute).Seconds(), out.ExpiresIn, 2, "the policy's ttl")
	assert.Equal(t, "krateo:delegated:incident-analysis:tenant-a", nfo.Username)
	assert.Equal(t, []string{"krateo:incident-analysis:tenant-a", userinfo.DelegatedGroup}, nfo.Groups, "one group, none of the caller's, and authn's delegated marker once")
	assert.Equal(t, &jwtutil.Actor{Sub: "kagent", Principal: jwtutil.PrincipalService}, nfo.Act, "the caller is the actor")
	assert.Equal(t, jwtutil.PrincipalService, nfo.Principal)
	assert.Equal(t, []string{"krateo-incident-analysis"}, audOf(t, out.AccessToken), "the policy's audience, which the request can't choose")

	call, n := gen.only()
	require.Equal(t, 1, n)
	assert.Equal(t, nfo.Username, call.username)
	assert.Equal(t, nfo.Groups, call.groups, "the certificate's groups are the token's")
	assert.Equal(t, "kagent", call.actor)
	assert.Equal(t, storage.StrategyServiceAccount, call.strategy, "never a person's sign-in")
	assert.Empty(t, call.claim)
	assert.Equal(t, "krateo:incident-analysis:tenant-a", call.opts.ScopedGroup)

	// Audited: who asked, for which policy and namespace, and that it was granted.
	r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
	assert.Equal(t, "success", auditlogtest.String(r, "krateo.audit.outcome"))
	assert.Equal(t, "kagent", auditlogtest.String(r, "user.name"))
	assert.Equal(t, "krateo:delegated:incident-analysis:tenant-a", auditlogtest.String(r, "krateo.audit.on_behalf_of.user.name"))
}

// A caller is named by its mapping's name, and a shorter ttl than the
// policy's is honoured. The caller's own spec.groups name nothing.
//
// okf-feature: namespace-delegation
func TestScopedCallersAndTTL(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(""))
	byName := `{"reservedPrefixes":["krateo:p:"],"policies":[{"name":"p","callers":{"usernames":["kagent"]},"audience":"acme-p","groupPrefix":"krateo:p:","namespaces":["tenant-a"]}]}`
	h, _ := k.scopedRoute(t, rc, byName, clusterWith("tenant-a"), &fakeGenerator{})
	out, nfo := issued(t, k, exchange(h, "sa", scopedForm("p", "tenant-a", "ttl", "2m")))
	assert.Equal(t, []string{"krateo:p:tenant-a", userinfo.DelegatedGroup}, nfo.Groups)
	assert.InDelta(t, (2 * time.Minute).Seconds(), out.ExpiresIn, 2)

	// With no ttl, the policy's default (10m) applies (this policy sets none).
	out, _ = issued(t, k, exchange(h, "sa", scopedForm("p", "tenant-a")))
	assert.InDelta(t, DefaultPolicyTTL.Seconds(), out.ExpiresIn, 2)
}

// The token never outlives its credential: a signer that grants less, or a
// stored certificate that is kept, bounds it.
func TestScopedTokenIsBoundedByItsCredential(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(""))
	h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{grant: 3 * time.Minute})
	out, _ := issued(t, k, exchange(h, "sa", scopedForm("incident-analysis", "tenant-a")))
	assert.InDelta(t, (3 * time.Minute).Seconds(), out.ExpiresIn, 2)
}

// A signer that grants a credential no life left, an already expired one, gets
// no token for it: IssuanceFailed from the route's own check, recorded as a
// failure, with the credential's write recorded too (authn#215).
func TestScopedNoTokenForACredentialWithNoLife(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(""))
	h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{grant: -time.Minute})
	rec := exchange(h, "sa", scopedForm("incident-analysis", "tenant-a"))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "IssuanceFailed")
	assert.NotContains(t, rec.Body.String(), "access_token")
}

// Every refusal is 403 with its own cause, mints nothing, and is recorded as a
// denied record of the caller, for the policy and namespace it asked.
//
// okf-feature: namespace-delegation
func TestScopedRefusals(t *testing.T) {
	k := newKeys(t)
	for _, tc := range []struct {
		name   string
		doc    string
		form   url.Values
		ns     *namespaces
		cause  string
		reason string
		asked  int // namespace lookups made
	}{
		{name: "the caller isn't in the policy (planted control)", form: scopedForm("incident-analysis", "tenant-a"), ns: clusterWith("tenant-a"),
			doc: strings.Replace(scopedPolicies, `"kagent"`, `"somebody-else"`, 1), cause: "PolicyNotAllowed", reason: "delegation_not_allowed"},
		{name: "no such policy", form: scopedForm("nope", "tenant-a"), ns: clusterWith("tenant-a"),
			cause: "PolicyNotAllowed", reason: "delegation_not_allowed"},
		{name: "no policy is declared at all", form: scopedForm("incident-analysis", "tenant-a"), ns: clusterWith("tenant-a"),
			doc: `{"policies":[]}`, cause: "PolicyNotAllowed", reason: "delegation_not_allowed"},
		{name: "the namespace isn't allowed", form: scopedForm("incident-analysis", "kube-system"), ns: clusterWith("kube-system"),
			cause: "NamespaceNotAllowed", reason: "namespace_not_allowed"},
		{name: "a pattern matches the whole name, not a part of it", form: scopedForm("incident-analysis", "xtenant-a"), ns: clusterWith("xtenant-a"),
			cause: "NamespaceNotAllowed", reason: "namespace_not_allowed"},
		{name: "the namespace doesn't exist", form: scopedForm("incident-analysis", "tenant-gone"), ns: clusterWith("tenant-a"),
			cause: "NamespaceNotAllowed", reason: "namespace_unavailable", asked: 1},
		{name: "the namespace is being deleted", form: scopedForm("incident-analysis", "tenant-a"), ns: &namespaces{active: map[string]bool{"tenant-a": false}},
			cause: "NamespaceNotAllowed", reason: "namespace_unavailable", asked: 1},
		{name: "the ttl exceeds the policy's", form: scopedForm("incident-analysis", "tenant-a", "ttl", "31m"), ns: clusterWith("tenant-a"),
			cause: "TTLExceedsPolicy", reason: "ttl_exceeds_policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.doc == "" {
				tc.doc = scopedPolicies
			}
			rc, _ := apiserver(t, mapping(""))
			gen := &fakeGenerator{}
			h, records := k.scopedRoute(t, rc, tc.doc, tc.ns, gen)
			rec := exchange(h, "sa", tc.form)

			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Equal(t, tc.cause, cause(t, rec))
			assert.NotContains(t, rec.Body.String(), `"access_token":`)
			assert.Empty(t, gen.calls, "no credential was minted")
			assert.Len(t, tc.ns.asked, tc.asked, "the namespace is looked up only for a caller and a namespace the policy allows")

			r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
			assert.Equal(t, "denied", auditlogtest.String(r, "krateo.audit.outcome"))
			assert.Equal(t, tc.reason, auditlogtest.String(r, "krateo.audit.denial_reason"))
			assert.Equal(t, "kagent", auditlogtest.String(r, "user.name"), "the record names the caller")
			assert.Equal(t, userinfo.ScopedUsername(tc.form.Get("policy"), tc.form.Get("namespace")),
				auditlogtest.String(r, "krateo.audit.on_behalf_of.user.name"), "and the policy and the namespace it asked for")
		})
	}
}

// Not knowing whether a namespace exists is the answer for a caller a policy
// doesn't name: the cluster is never asked on its behalf.
func TestScopedDoesNotRevealNamespacesToOthers(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(""))
	ns := clusterWith("tenant-a")
	h, _ := k.scopedRoute(t, rc, strings.Replace(scopedPolicies, `"kagent"`, `"other"`, 1), ns, &fakeGenerator{})
	for _, name := range []string{"tenant-a", "tenant-missing", "kube-system"} {
		rec := exchange(h, "sa", scopedForm("incident-analysis", name))
		require.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "PolicyNotAllowed", cause(t, rec), name+": the same answer whether it exists or not")
	}
	assert.Empty(t, ns.asked)
}

// A request that can't be read is refused before the actor is authenticated.
func TestScopedMalformedRequests(t *testing.T) {
	k := newKeys(t)
	for name, f := range map[string]url.Values{
		"no namespace":         {"grant_type": {GrantType}, "policy": {"incident-analysis"}},
		"no policy":            {"grant_type": {GrantType}, "namespace": {"tenant-a"}},
		"a subject token too":  scopedForm("incident-analysis", "tenant-a", "subject_token", "x", "subject_token_type", TokenTypeJWT),
		"an audience":          scopedForm("incident-analysis", "tenant-a", "audience", "agentiko"),
		"a repeated namespace": {"grant_type": {GrantType}, "policy": {"incident-analysis"}, "namespace": {"tenant-a", "tenant-b"}},
		"not a namespace name": scopedForm("incident-analysis", "Tenant_A"),
		"not a policy name":    scopedForm("Incident Analysis", "tenant-a"),
		"a negative ttl":       scopedForm("incident-analysis", "tenant-a", "ttl", "-1m"),
		"a ttl that isn't one": scopedForm("incident-analysis", "tenant-a", "ttl", "soon"),
		"another grant type":   scopedForm("incident-analysis", "tenant-a", "grant_type", "client_credentials"),
	} {
		t.Run(name, func(t *testing.T) {
			rc, calls := apiserver(t, mapping(""))
			gen := &fakeGenerator{}
			h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), gen)
			rec := exchange(h, "sa", f)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Zero(t, calls.Load())
			assert.Empty(t, gen.calls)
		})
	}

	// With no bearer, as for any exchange: 401.
	rc, _ := apiserver(t, mapping(""))
	h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{})
	assert.Equal(t, http.StatusUnauthorized, exchange(h, "", scopedForm("incident-analysis", "tenant-a")).Code)
}

// authn's own failures are 500 and recorded as failures, never as a grant or a
// refusal of the caller: the namespace lookup, the generator.
func TestScopedFailures(t *testing.T) {
	k := newKeys(t)
	for name, tc := range map[string]struct {
		ns  *namespaces
		gen *fakeGenerator
	}{
		"the namespace lookup fails":     {ns: &namespaces{err: errors.New("boom")}, gen: &fakeGenerator{}},
		"the credential can't be minted": {ns: clusterWith("tenant-a"), gen: &fakeGenerator{err: status.Failed(status.CauseIssuanceFailed, errors.New("csr failed"))}},
	} {
		t.Run(name, func(t *testing.T) {
			rc, _ := apiserver(t, mapping(""))
			h, records := k.scopedRoute(t, rc, scopedPolicies, tc.ns, tc.gen)
			rec := exchange(h, "sa", scopedForm("incident-analysis", "tenant-a"))
			require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.Equal(t, "IssuanceFailed", cause(t, rec))
			assert.NotContains(t, rec.Body.String(), `"access_token":`)
			var outcomes []string
			for _, r := range delegateRecords(records) {
				outcomes = append(outcomes, auditlogtest.String(r, "krateo.audit.outcome"))
			}
			assert.Contains(t, outcomes, "failure")
			assert.NotContains(t, outcomes, "success")
		})
	}

	t.Run("the generator refuses the identity", func(t *testing.T) {
		rc, _ := apiserver(t, mapping(""))
		refused := kubeconfig.Refused(kubeconfig.RefusalPlatformGroup, status.Refused(status.CauseReservedGroupNotAllowed, errors.New("reserved")))
		h, records := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{err: refused})
		rec := exchange(h, "sa", scopedForm("incident-analysis", "tenant-a"))
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "ReservedGroupNotAllowed", cause(t, rec))
		r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
		assert.Equal(t, "denied", auditlogtest.String(r, "krateo.audit.outcome"))
		assert.Equal(t, "platform_group", auditlogtest.String(r, "krateo.audit.denial_reason"))
	})
}

// The log line of a grant carries the policy, the namespace and the expiry,
// and names no caller: the audit record does, and session.id joins them.
func TestScopedLogsPolicyNamespaceAndExpiryButNoCaller(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(""))
	h := Route(rc, Options{PrivateKey: k.current, KeyID: "current", Lookup: everyoneSignedIn{}, Generator: &fakeGenerator{},
		Policies: policies(t, scopedPolicies), Namespaces: clusterWith("tenant-a")}).Handler()

	req, logs := logtest.Request(httptest.NewRequest(http.MethodPost, Path, strings.NewReader(scopedForm("incident-analysis", "tenant-a").Encode())))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer sa")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	line := logs.String()
	for _, want := range []string{`"policy":"incident-analysis"`, `"namespace":"tenant-a"`, `"expires":`, `"outcome":"granted"`} {
		assert.Contains(t, line, want)
	}
	assert.NotContains(t, line, "kagent", "no caller in the log")
	assert.NotContains(t, line, "access_token")
}

// A request without a policy is the exchange it always was, whether or not
// policies are declared: a person's token still needs the mapping's opt-in.
//
// okf-feature: namespace-delegation
func TestOrdinaryExchangeIsUnchangedByPolicies(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{})
	_, nfo := issued(t, k, exchange(h, "sa", form(token(t, k.current, "current", time.Hour, nil))))
	assert.Equal(t, "alice", nfo.Username)
	assert.Equal(t, []string{"devs", userinfo.DelegatedGroup}, nfo.Groups)

	rc, _ = apiserver(t, mapping(""))
	h, _ = k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{})
	rec := exchange(h, "sa", form(token(t, k.current, "current", time.Hour, nil)))
	assert.Equal(t, http.StatusForbidden, rec.Code, "a policy is not an opt-in to delegate for people")
	assert.Equal(t, "DelegationNotAllowed", cause(t, rec))
}

// With the real generator, signer and store: the token and the stored
// credential agree by the very check snowplow serves the Secret by, and the
// scoped token, offered as a subject to an ordinary exchange, is refused: the
// identity can't be passed on, however it is asked.
func TestScopedTokenIsTheStoredCredentialAndCantBeExchanged(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	api, storeRC := newSecretsAPI(t)
	signer, _ := configtest.FakeSigner(t)
	gen := kubeconfig.NewGenerator(storeRC, kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"),
		kubeconfig.Log(zerolog.Nop()), kubeconfig.Lookup(everyoneSignedIn{}), kubeconfig.CertDuration(time.Hour),
		kubeconfig.Storage(storage.Default(storeRC)), kubeconfig.CSRClient(signer),
		kubeconfig.ReservedGroupPrefixes("krateo:incident-analysis:"))
	h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), gen)

	out, nfo := issued(t, k, exchange(h, "sa", scopedForm("incident-analysis", "tenant-a")))
	sec, ok := api.read(endpoints.DelegatedSecretName(nfo.Username, nfo.Act.Sub, nfo.Groups))
	require.True(t, ok, "the credential is stored under the token's identity, actor and groups")
	assert.Equal(t, endpoints.DelegatedCredentialHeld,
		endpoints.CheckDelegatedCredential(sec, nfo.Username, nfo.Act.Sub, nfo.Groups, time.Now()))
	assert.Equal(t, []string{"krateo:incident-analysis:tenant-a", userinfo.DelegatedGroup}, nfo.Groups)

	rec := exchange(h, "sa", form(out.AccessToken))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	// The token's own audience stops it first (a mapping must list it in
	// spec.delegation.subjectAudiences); the reserved prefix is the second wall,
	// proven per path in reserved_prefix_test.go.
	assert.Equal(t, "SubjectAudienceNotAllowed", cause(t, rec))
	assert.Len(t, api.stored, 1, "nothing else was stored")
}

// F7: only a policy makes a scoped request. An ordinary exchange that also
// sends a ttl or a namespace is answered exactly as it is without them.
func TestOrdinaryExchangeIgnoresTTLAndNamespace(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{})
	subject := token(t, k.current, "current", time.Hour, nil)
	for name, extra := range map[string][]string{
		"a ttl":                 {"ttl", "5m"},
		"a namespace":           {"namespace", "tenant-a"},
		"a ttl and a namespace": {"ttl", "5m", "namespace", "kube-system"},
	} {
		f := form(subject)
		for i := 0; i+1 < len(extra); i += 2 {
			f.Set(extra[i], extra[i+1])
		}
		out, nfo := issued(t, k, exchange(h, "sa", f))
		assert.Equal(t, "alice", nfo.Username, name)
		assert.Equal(t, []string{"devs", userinfo.DelegatedGroup}, nfo.Groups, name)
		assert.Empty(t, audOf(t, out.AccessToken), name)
	}
	// Control: with a policy named, the same extras are a scoped request.
	f := form(subject)
	f.Set("policy", "incident-analysis")
	assert.Equal(t, http.StatusBadRequest, exchange(h, "sa", f).Code, "a policy makes it scoped: a subject token is then refused")
}

// The request can't choose the audience: the policy's is the only one.
func TestScopedAudienceIsThePolicysAlone(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(""))
	h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{})
	rec := exchange(h, "sa", scopedForm("incident-analysis", "tenant-a", "audience", "krateo-other"))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.NotContains(t, rec.Body.String(), "access_token")
}

// A caller can't tell a namespace its policy doesn't allow from one that
// doesn't exist or is being deleted: the answer is the same, byte for byte.
// Only the audit record and the log can tell.
func TestScopedNamespaceRefusalsAreIdenticalToTheCaller(t *testing.T) {
	k := newKeys(t)
	ask := func(ns NamespaceChecker, namespace string) (*httptest.ResponseRecorder, *audittest.Recorder) {
		rc, _ := apiserver(t, mapping(""))
		h, records := k.scopedRoute(t, rc, scopedPolicies, ns, &fakeGenerator{})
		return exchange(h, "sa", scopedForm("incident-analysis", namespace)), records
	}
	// The policy allows tenant-.*; the cluster has tenant-a only (tenant-dying is terminating).
	cl := &namespaces{active: map[string]bool{"tenant-a": true, "tenant-dying": false, "kube-system": true}}
	notAllowed, recA := ask(cl, "kube-system")
	missing, recB := ask(cl, "tenant-gone")
	dying, _ := ask(cl, "tenant-dying")

	require.Equal(t, http.StatusForbidden, notAllowed.Code)
	assert.Equal(t, "NamespaceNotAllowed", cause(t, notAllowed))
	assert.Equal(t, notAllowed.Code, missing.Code)
	assert.Equal(t, notAllowed.Code, dying.Code)
	assert.Equal(t, notAllowed.Body.Bytes(), missing.Body.Bytes(), "identical bytes: allowed-by-policy-but-missing vs not allowed")
	assert.Equal(t, notAllowed.Body.Bytes(), dying.Body.Bytes(), "identical bytes: terminating")
	assert.Equal(t, notAllowed.Header(), missing.Header())
	assert.NotContains(t, notAllowed.Body.String(), "kube-system", "the answer names no namespace")
	assert.NotContains(t, notAllowed.Body.String(), "tenant-gone")

	// Each is audited as denied, with its own reason: the record tells them
	// apart, the caller's answer doesn't.
	for r, reason := range map[*audittest.Recorder]string{recA: "namespace_not_allowed", recB: "namespace_unavailable"} {
		rec := auditlogtest.OnlyAction(t, r, auditlog.ActionDelegate)
		assert.Equal(t, "denied", auditlogtest.String(rec, "krateo.audit.outcome"))
		assert.Equal(t, reason, auditlogtest.String(rec, "krateo.audit.denial_reason"))
	}
}

// F6: a caller's scoped requests are rate limited; the limit is per caller and
// answers 429 with Retry-After, minting nothing.
//
// okf-feature: namespace-delegation
func TestScopedRateLimit(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(""))
	doc := strings.Replace(scopedPolicies, `{"reservedPrefixes"`, `{"rateLimit":{"perMinute":1,"burst":2},"reservedPrefixes"`, 1)
	gen := &fakeGenerator{}
	h, records := k.scopedRoute(t, rc, doc, clusterWith("tenant-a"), gen)
	for i := 0; i < 2; i++ {
		require.Equal(t, http.StatusOK, exchange(h, "sa", scopedForm("incident-analysis", "tenant-a")).Code, "within the burst")
	}
	rec := exchange(h, "sa", scopedForm("incident-analysis", "tenant-a"))
	require.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
	assert.Equal(t, "RateLimited", cause(t, rec))
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
	assert.Len(t, gen.calls, 2, "the refused request minted nothing")
	last := delegateRecords(records)
	assert.Equal(t, "denied", auditlogtest.String(last[len(last)-1], "krateo.audit.outcome"))

	// The default is 30 a minute, a burst of 10.
	cfg := policies(t, scopedPolicies)
	assert.Equal(t, RateLimit{PerMinute: 30, Burst: 10}, cfg.RateLimit)

	// The bucket refills.
	now := time.Unix(1000, 0)
	l := newLimiter(RateLimit{PerMinute: 60, Burst: 1}, func() time.Time { return now })
	ok, _ := l.allow("a")
	assert.True(t, ok)
	ok, wait := l.allow("a")
	assert.False(t, ok)
	assert.InDelta(t, time.Second.Seconds(), wait.Seconds(), 0.01)
	ok, _ = l.allow("b")
	assert.True(t, ok, "another caller has its own bucket")
	now = now.Add(time.Second)
	ok, _ = l.allow("a")
	assert.True(t, ok)
}
