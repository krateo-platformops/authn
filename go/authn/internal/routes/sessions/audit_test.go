package sessions

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// Every call of a verified caller writes one conformant record that says what
// happened; the person is named, and never as the one who did it.
func TestEveryCallIsRecorded(t *testing.T) {
	mine := storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-alice")
	for _, tc := range []struct {
		name, spec, path, body string
		blockedBefore, broken  bool
		code                   int
		outcome, reason        string
		affected, claim        string
		removed                int64 // -1: not on the record
	}{
		{name: "ended", spec: optedIn, path: EndPath, body: `{"username":"alice","block":true}`, code: 200, outcome: audit.OutcomeSuccess, affected: "alice", claim: mine, removed: 1},
		{name: "not allowed", path: EndPath, body: `{"username":"alice","block":true}`, code: 403, outcome: audit.OutcomeDenied, reason: audit.DenialReasonSessionEndNotAllowed, affected: "alice", removed: -1},
		{name: "not allowed, unreadable", path: EndPath, body: `{`, code: 403, outcome: audit.OutcomeDenied, reason: audit.DenialReasonSessionEndNotAllowed, removed: -1},
		{name: "no block said", spec: optedIn, path: EndPath, body: `{"username":"alice"}`, code: 400, outcome: audit.OutcomeDenied, reason: audit.DenialReasonInvalidRequest, affected: "alice", removed: -1},
		{name: "another identity", spec: optedIn, path: EndPath, body: `{"username":"alice","block":true,"claimant":{"strategy":"basic","issuer":"krateo-system","subject":"alice"}}`, code: 409, outcome: audit.OutcomeDenied, reason: audit.DenialReasonNameClaimed, affected: "alice", removed: -1},
		{name: "a write fails", spec: optedIn, path: EndPath, body: `{"username":"alice","block":true}`, broken: true, code: 503, outcome: audit.OutcomeFailure, affected: "alice", claim: mine, removed: 0},
		{name: "unblocked", spec: optedIn, path: UnblockPath, body: `{"username":"alice"}`, blockedBefore: true, code: 200, outcome: audit.OutcomeSuccess, affected: "alice", claim: mine, removed: -1},
		{name: "nothing to unblock", spec: optedIn, path: UnblockPath, body: `{"username":"alice"}`, code: 200, outcome: audit.OutcomeSuccess, affected: "alice", claim: mine, removed: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sec := secret("alice-clientconfig", "alice")
			if tc.blockedBefore {
				sec.Annotations[storage.BlockedAnnotation] = "2026-12-23T09:00:00Z"
			}
			c := fake.NewSimpleClientset(sec)
			if tc.broken {
				c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, assert.AnError })
			}
			ar, rec := auditlogtest.New(t)
			opts := Options{Audience: "authn", Naming: storage.Naming{Exact: true}, Client: c, Namespace: "krateo-system", Audit: ar,
				People: &memStore{objs: map[string]*people.Person{}}}
			rc := apiserver(t, tc.spec)
			h := EndRoute(rc, opts).Handler()
			action := auditlog.ActionSessionEnd
			if tc.path == UnblockPath {
				h, action = UnblockRoute(rc, opts).Handler(), auditlog.ActionSessionUnblock
			}
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer sa-token")
			resp := httptest.NewRecorder()
			auditlog.Middleware(h).ServeHTTP(resp, req)
			require.Equal(t, tc.code, resp.Code, resp.Body.String())

			r := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, r)
			assert.Equal(t, action, auditlogtest.String(r, "krateo.action"))
			assert.Equal(t, tc.outcome, auditlogtest.String(r, audit.KeyOutcome))
			assert.Equal(t, tc.reason, auditlogtest.String(r, audit.KeyDenialReason))
			assert.Equal(t, "identity-lifecycle-controller", auditlogtest.String(r, "user.name"))
			assert.Equal(t, tc.affected, auditlogtest.String(r, audit.KeyAffectedUser))
			assert.Equal(t, tc.claim, auditlogtest.String(r, audit.KeyAffectedUserClaim))
			n, has := auditlogtest.Int(r, audit.KeySessionCredentialsRemoved)
			assert.Equal(t, tc.removed >= 0, has)
			if has {
				assert.Equal(t, tc.removed, n)
			}
		})
	}
}
