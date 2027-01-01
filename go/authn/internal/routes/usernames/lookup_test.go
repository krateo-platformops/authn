package usernames

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const mayLookUp = `,"usernameLookup":{"allowed":true}`

// Every answer of POST /usernames/lookup and its record. No record and no
// refusal names a username.
//
// okf-feature: username-checks
func TestLookup(t *testing.T) {
	const asked = `{"identity":{"strategy":"oidc","issuer":"kc","subject":"me"}}`
	claim := storage.EncodeClaim(storage.StrategyOIDC, "kc", "me")
	named := func(username, claim string) *corev1.Secret {
		ann := map[string]string{storage.UsernameAnnotation: username, storage.StrategyAnnotation: "oidc"}
		if claim != "" {
			ann[storage.ClaimAnnotation] = claim
		}
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: username + "-clientconfig", Namespace: "krateo-system", Annotations: ann}}
	}
	alice, bob, old := named("alice", claim), named("bob", storage.EncodeClaim(storage.StrategyOIDC, "kc", "you")), named("old", "")

	for _, tc := range []struct {
		name, spec, body string
		secs             []runtime.Object
		broken           bool
		unknown          bool // authn signs nobody in from the issuer
		undecided        bool // whether it does can't be told
		code             int
		answer           string // the whole body of a 200, else its cause
		outcome, reason  string
		found            int64
	}{
		{name: "one", spec: mayLookUp, body: asked, secs: []runtime.Object{alice, bob}, code: 200,
			answer: `{"usernames":[{"username":"alice","signedIn":true}],"complete":true}`, outcome: audit.OutcomeSuccess, found: 1},
		{name: "none", spec: mayLookUp, body: asked, secs: []runtime.Object{bob}, code: 200,
			answer: `{"usernames":[],"complete":true}`, outcome: audit.OutcomeSuccess},
		{name: "none, and one that says nobody's", spec: mayLookUp, body: asked, secs: []runtime.Object{bob, old}, code: 200,
			answer: `{"usernames":[],"complete":false,"unassigned":["old"]}`, outcome: audit.OutcomeSuccess},
		{name: "an issuer no config has any more, with a name", spec: mayLookUp, body: asked, secs: []runtime.Object{alice}, unknown: true, code: 200,
			answer: `{"usernames":[{"username":"alice","signedIn":true}],"complete":true}`, outcome: audit.OutcomeSuccess, found: 1},
		{name: "an issuer no config has, and no name", spec: mayLookUp, body: asked, secs: []runtime.Object{bob, old}, unknown: true, code: 400,
			answer: "IssuerUnknown", outcome: audit.OutcomeDenied, reason: audit.DenialReasonInvalidRequest},
		{name: "no name, and the issuers can't be read", spec: mayLookUp, body: asked, undecided: true, code: 503, answer: "UsernameLookupFailed", outcome: audit.OutcomeFailure},
		{name: "the Secrets can't be read", spec: mayLookUp, body: asked, broken: true, code: 503, answer: "UsernameLookupFailed", outcome: audit.OutcomeFailure},
		{name: "not opted in", spec: `,"displayName":"x"`, body: asked, code: 403, answer: "UsernameLookupNotAllowed", outcome: audit.OutcomeDenied, reason: "username_lookup_not_allowed"},
		{name: "opted in to the check only", spec: optedIn, body: asked, code: 403, answer: "UsernameLookupNotAllowed", outcome: audit.OutcomeDenied, reason: string(auditlog.LookupNotAllowed)},
		{name: "opted out", spec: `,"usernameLookup":{"allowed":false}`, body: asked, code: 403, answer: "UsernameLookupNotAllowed", outcome: audit.OutcomeDenied, reason: string(auditlog.LookupNotAllowed)},
		{name: "not JSON", spec: mayLookUp, body: `me`, code: 400, answer: "InvalidRequestBody", outcome: audit.OutcomeDenied, reason: audit.DenialReasonInvalidRequest},
		{name: "no identity", spec: mayLookUp, body: `{}`, code: 400, answer: "InvalidRequestBody", outcome: audit.OutcomeDenied, reason: audit.DenialReasonInvalidRequest},
		{name: "no subject", spec: mayLookUp, body: `{"identity":{"strategy":"oidc","issuer":"kc"}}`, code: 400, answer: "InvalidRequestBody", outcome: audit.OutcomeDenied, reason: audit.DenialReasonInvalidRequest},
		{name: "an unknown strategy", spec: mayLookUp, body: `{"identity":{"strategy":"saml","issuer":"kc","subject":"me"}}`, code: 400, answer: "InvalidRequestBody", outcome: audit.OutcomeDenied, reason: audit.DenialReasonInvalidRequest},
		{name: "a strategy with no identity source", spec: mayLookUp, body: `{"identity":{"strategy":"basic","issuer":"ns","subject":"me"}}`, code: 400, answer: "InvalidRequestBody", outcome: audit.OutcomeDenied, reason: audit.DenialReasonInvalidRequest},
		{name: "too long", spec: mayLookUp, body: `{"identity":{"strategy":"oidc","issuer":"kc","subject":"` + strings.Repeat("a", maxBody) + `"}}`, code: 400, answer: "InvalidRequestBody", outcome: audit.OutcomeDenied, reason: audit.DenialReasonInvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := apiserver(t, review(caller), mappings(tc.spec))
			cli := fake.NewClientset(tc.secs...)
			if tc.broken {
				cli.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, assert.AnError })
			}
			ar, rec := auditlogtest.New(t)
			h := LookupRoute(rc, LookupOptions{Audience: "authn", Client: cli, Audit: ar,
				Configured: func(_ context.Context, strategy storage.Strategy, issuer string) (bool, error) {
					assert.Equal(t, storage.StrategyOIDC, strategy)
					assert.Equal(t, "kc", issuer)
					if tc.undecided {
						return false, assert.AnError
					}
					return !tc.unknown, nil
				}}).Handler()
			req := httptest.NewRequest(http.MethodPost, LookupPath, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer t")
			resp := httptest.NewRecorder()
			auditlog.Middleware(h).ServeHTTP(resp, req)

			require.Equal(t, tc.code, resp.Code, resp.Body.String())
			if tc.code == 200 {
				assert.JSONEq(t, tc.answer, resp.Body.String())
				assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
			} else {
				assert.Contains(t, resp.Body.String(), `"`+tc.answer+`"`)
				if tc.answer == "UsernameLookupNotAllowed" || tc.answer == "InvalidRequestBody" {
					assert.Empty(t, cli.Actions(), "a refused request reads nothing")
				}
			}
			assert.Equal(t, tc.code == 503, resp.Header().Get("Retry-After") != "")

			r := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, r)
			assert.Equal(t, auditlog.ActionUsernameLookup, auditlogtest.String(r, "krateo.action"))
			assert.Equal(t, tc.outcome, auditlogtest.String(r, audit.KeyOutcome))
			assert.Equal(t, tc.reason, auditlogtest.String(r, audit.KeyDenialReason))
			n, counted := auditlogtest.Int(r, audit.KeyLookupNamesFound)
			assert.Equal(t, tc.code == 200, counted)
			assert.Equal(t, tc.found, n)
			if tc.code == 200 {
				assert.Equal(t, claim, auditlogtest.String(r, audit.KeyLookupIdentityClaim))
			}
			for _, kv := range audittest.Attributes(r) {
				for _, u := range []string{"alice", "bob", "old"} {
					assert.NotEqual(t, u, kv.Value.AsString(), "%s names a username", kv.Key)
				}
			}
		})
	}
}
