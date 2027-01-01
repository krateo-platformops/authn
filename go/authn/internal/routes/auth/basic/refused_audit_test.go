package basic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// canary is what a caller typed; it is in no record and no log line.
const canary = "zz-canary-typed-zz"

const userWithUID = `{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"User","metadata":{"name":"admin","namespace":"krateo-system","uid":"uid-admin"},
	"spec":{"displayName":"Admin","groups":["admins"],"passwordRef":{"name":"admin-password","namespace":"krateo-system","key":"password"}}}`

type refusedSetup struct {
	route   http.Handler
	records *audittest.Recorder
	rec     *auditlog.Recorder
	gen     *fakeGenerator
	log     *bytes.Buffer
}

func newRefused(t *testing.T, user string, withAudit bool) *refusedSetup {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	srv := fakeAPIServer(t, reply{code: 200, body: user}, reply{code: 200, body: secretWith("password", "s3cret")})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	s := &refusedSetup{gen: &fakeGenerator{}, log: &bytes.Buffer{}}
	opts := LoginOptions{KubeconfigGenerator: s.gen, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"}
	if withAudit {
		s.rec, s.records = auditlogtest.New(t)
		opts.Audit = s.rec
	}
	s.route = auditlog.Middleware(Login(&rest.Config{Host: srv.URL}, opts).Handler())
	return s
}

func (s *refusedSetup) do(username, password string) *httptest.ResponseRecorder {
	return s.doQuery("?d="+canary, username, password)
}

func (s *refusedSetup) doQuery(query, username, password string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, Path+query, nil)
	req.RemoteAddr = "10.0.0.9:51234"
	req = req.WithContext(zerolog.New(s.log).WithContext(req.Context()))
	req.SetBasicAuth(username, password)
	rec := httptest.NewRecorder()
	s.route.ServeHTTP(rec, req)
	s.rec.Wait()
	return rec
}

func noCanary(t *testing.T, s *refusedSetup, logToo bool) {
	t.Helper()
	if logToo {
		assert.NotContains(t, s.log.String(), canary, "the log")
	}
	for _, r := range s.records.Records() {
		assert.NotContains(t, fmt.Sprint(r.Body()), canary)
		for _, kv := range audittest.Attributes(r) {
			assert.NotContains(t, kv.Value.Emit(), canary, string(kv.Key))
		}
	}
}

// okf-feature: audit-records
func TestRefusedLoginRecords(t *testing.T) {
	for _, tc := range []struct {
		name, user, pass string
		reason, affected string
		known            bool
	}{
		{name: "no such user", user: canary, pass: canary, reason: "unknown_account"},
		{name: "a password typed as the name", user: "../" + canary, pass: "x", reason: "unknown_account"},
		{name: "wrong password", user: "admin", pass: canary, reason: "bad_credentials", affected: "admin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRefused(t, userWithUID, true)
			rec := s.do(tc.user, tc.pass)
			require.Equal(t, http.StatusForbidden, rec.Code)
			got := auditlogtest.Only(t, s.records)
			assert.Equal(t, "authn.login.basic", auditlogtest.String(got, "krateo.action"))
			assert.Equal(t, tc.reason, auditlogtest.String(got, audit.KeyDenialReason))
			assert.Equal(t, tc.affected, auditlogtest.String(got, audit.KeyAffectedUser))
			assert.Empty(t, auditlogtest.String(got, audit.KeyUserName), "no one is the caller")
			assert.Equal(t, "/basic/login", auditlogtest.String(got, audit.KeyRequestURI), "no query: d is the caller's")
			if tc.affected != "" {
				assert.Equal(t, "uid-admin", auditlogtest.String(got, audit.KeyAffectedUserUID))
			}
			noCanary(t, s, true)
			assert.Zero(t, s.gen.calls)
		})
	}
}

// The answer is the same with the audit on and off, and the same for an
// unknown user and a wrong password: the record changes nothing the caller sees.
func TestRefusedLoginAnswersDoNotChange(t *testing.T) {
	on, off := newRefused(t, userWithUID, true), newRefused(t, userWithUID, false)
	for _, who := range [][2]string{{"admin", "guess"}, {canary, "guess"}, {"../x", "guess"}} {
		a, b := on.do(who[0], who[1]), off.do(who[0], who[1])
		assert.Equal(t, b.Code, a.Code)
		assert.Equal(t, b.Header(), a.Header())
		assert.Equal(t, b.Body.String(), a.Body.String())
	}
	unknown, wrong := on.do(canary, "guess"), on.do("admin", "guess")
	assert.Equal(t, wrong.Code, unknown.Code)
	assert.Equal(t, wrong.Header(), unknown.Header())
	assert.Equal(t, wrong.Body.String(), unknown.Body.String())
}

func TestRefusedLoginDisabledAccountIsTheCallersOwn(t *testing.T) {
	disabled := strings.Replace(userWithUID, `"groups":["admins"]`, `"groups":["admins"],"disabled":true`, 1)
	s := newRefused(t, disabled, true)
	// A wrong password on a disabled account is an ordinary bad credential.
	require.Equal(t, http.StatusForbidden, s.do("admin", "guess").Code)
	got := auditlogtest.Only(t, s.records)
	assert.Equal(t, "bad_credentials", auditlogtest.String(got, audit.KeyDenialReason))
	s.records.Reset()

	rec := s.do("admin", "s3cret")
	require.Equal(t, http.StatusForbidden, rec.Code)
	got = auditlogtest.Only(t, s.records)
	assert.Equal(t, "account_disabled", auditlogtest.String(got, audit.KeyDenialReason))
	assert.Equal(t, "admin", auditlogtest.String(got, audit.KeyUserName))
	assert.Equal(t, "human", auditlogtest.String(got, audit.KeyActorClass))
	assert.Equal(t, []string{"password"}, auditlogtest.Strings(got, audit.KeyAuthenticationMethods))
	assert.Empty(t, auditlogtest.String(got, audit.KeyAffectedUser))
}

func TestRefusedLoginPolicyRefusal(t *testing.T) {
	for _, tc := range []struct{ name, declared, reason, code string }{
		{"declared code", "trial-expired", "policy_refused", "trial-expired"},
		{"no code", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRefused(t, userWithUID, true)
			s.gen.err = status.PolicyRefused(tc.declared, errors.New("creating the credential Secret: Forbidden (403) "+canary))
			s.gen.written.StatusCode = 0
			rec := s.doQuery("", "admin", "s3cret")
			require.Equal(t, http.StatusForbidden, rec.Code)
			got := auditlogtest.Only(t, s.records)
			assert.Equal(t, tc.reason, auditlogtest.String(got, audit.KeyDenialReason))
			assert.Equal(t, tc.code, auditlogtest.String(got, audit.KeyPolicyCode))
			assert.Equal(t, "admin", auditlogtest.String(got, audit.KeyUserName))
			assert.Equal(t, []string{"password"}, auditlogtest.Strings(got, audit.KeyAuthenticationMethods))
			// The generator's private text is in the log by design; the record has none of it.
			noCanary(t, s, false)
		})
	}
}

// A caller who has gone does not stop the record.
func TestRefusedLoginRecordedAfterDisconnect(t *testing.T) {
	s := newRefused(t, userWithUID, true)
	req := httptest.NewRequest(http.MethodGet, Path, nil)
	ctx, cancel := context.WithCancel(req.Context())
	cancel() // the caller has gone before the answer is even written
	req = req.WithContext(ctx)
	req.SetBasicAuth("admin", "guess")
	s.route.ServeHTTP(httptest.NewRecorder(), req)
	s.rec.Wait()
	auditlogtest.Only(t, s.records)
}

// Repeated wrong passwords: five records, then one summary, and a success
// has its own record.
func TestRefusedLoginFlood(t *testing.T) {
	s := newRefused(t, userWithUID, true)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	s.rec = s.rec.WithClock(func() time.Time { return now })
	srv := fakeAPIServer(t, reply{code: 200, body: userWithUID}, reply{code: 200, body: secretWith("password", "s3cret")})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	s.route = auditlog.Middleware(Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: s.gen, Audit: s.rec,
		JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"}).Handler())
	for i := 0; i < 9; i++ {
		require.Equal(t, http.StatusForbidden, s.do("admin", "guess").Code)
	}
	require.Equal(t, http.StatusOK, s.do("admin", "s3cret").Code)
	assert.Len(t, s.records.Records(), 6, "five refusals and the success")
	s.rec.FlushSummaries()
	recs := s.records.Records()
	require.Len(t, recs, 7)
	sum := recs[6]
	audittest.AssertConformant(t, audit.WriterRequest, sum)
	n, _ := auditlogtest.Int(sum, audit.KeyRepeatedCount)
	assert.Equal(t, int64(4), n)
	assert.Equal(t, "admin", auditlogtest.String(sum, audit.KeyAffectedUser))
}
