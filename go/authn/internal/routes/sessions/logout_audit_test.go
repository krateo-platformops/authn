package sessions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// Every decision about a verified token is one record whose actor is the token's
// holder and which names nobody else. A token that doesn't verify has none.
//
// okf-feature: sign-out
func TestLogoutRecords(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		token                      func(*jwtutil.CreateTokenOptions)
		bearer                     string
		again, broken              bool
		code                       int
		outcome, reason            string
		removed, remaining, status int64 // -1: not on the record
		noChange                   bool
	}{
		{name: "signed out", code: 200, outcome: audit.OutcomeSuccess, removed: 1, remaining: -1, status: 200},
		{name: "nothing left to end", again: true, code: 200, outcome: audit.OutcomeSuccess, removed: 0, remaining: -1, status: -1, noChange: true},
		{name: "a write fails", broken: true, code: 503, outcome: audit.OutcomeFailure, removed: 0, remaining: 1, status: 503},
		{name: "a service's token", token: func(o *jwtutil.CreateTokenOptions) { o.Principal = jwtutil.PrincipalService }, code: 403,
			outcome: audit.OutcomeDenied, reason: audit.DenialReasonSubjectNotAPerson, removed: -1, remaining: -1, status: -1},
		{name: "not a token", bearer: "x", code: 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLogoutCase(t, secret("alice-clientconfig", "alice"), secret("bob-clientconfig", "bob"))
			bearer := tc.bearer
			if bearer == "" {
				bearer = l.token(t, tc.token)
			}
			if tc.again {
				require.Equal(t, 200, l.call(t, t.Context(), bearer).Code)
			}
			if tc.broken {
				l.c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, assert.AnError })
			}
			ar, rec := auditlogtest.New(t)
			h := LogoutRoute(LogoutOptions{
				Options:   Options{Naming: storage.Naming{Exact: true}, Client: l.c, Namespace: "krateo-system", Audit: ar},
				PublicKey: &l.key.PublicKey, KeyID: "k1", wait: noWait,
			})
			req := httptest.NewRequest(http.MethodPost, LogoutPath, nil)
			req.Header.Set("Authorization", "Bearer "+bearer)
			resp := httptest.NewRecorder()
			auditlog.Middleware(h.Handler()).ServeHTTP(resp, req)
			require.Equal(t, tc.code, resp.Code, resp.Body.String())
			if tc.outcome == "" {
				assert.Empty(t, rec.Records())
				return
			}

			r := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, r)
			assert.Equal(t, auditlog.ActionLogout, auditlogtest.String(r, "krateo.action"))
			assert.Equal(t, tc.outcome, auditlogtest.String(r, audit.KeyOutcome))
			assert.Equal(t, tc.reason, auditlogtest.String(r, audit.KeyDenialReason))
			assert.Equal(t, "alice", auditlogtest.String(r, "user.name"))
			assert.Empty(t, auditlogtest.String(r, audit.KeyAffectedUser), "the person is the actor, not somebody affected")
			for key, want := range map[string]int64{
				audit.KeySessionCredentialsRemoved: tc.removed, audit.KeySessionCredentialsRemaining: tc.remaining, "http.response.status_code": tc.status,
			} {
				n, has := auditlogtest.Int(r, key)
				assert.Equal(t, want >= 0, has, key)
				if has {
					assert.Equal(t, want, n, key)
				}
			}
			assert.Equal(t, tc.outcome != audit.OutcomeDenied, hasKey(r, audit.KeySessionIssuedBefore), "from when nothing counts")
			assert.Equal(t, tc.noChange, hasKey(r, audit.KeyNoChange))
		})
	}
}

func noWait(context.Context, time.Duration) {}

func hasKey(r sdklog.Record, key string) bool { return slices.Contains(auditlogtest.Keys(r), key) }
