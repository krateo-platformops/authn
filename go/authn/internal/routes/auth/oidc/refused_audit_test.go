package oidc

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bytes"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// canary is what a caller sent: the authorization code and the PKCE verifier.
const canary = "zz-canary-sent-zz"

func idTokenAnswer(claims map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		payload, _ := json.Marshal(claims)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "a", IDToken: "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"})
	}
}

type refusedRun struct {
	rec     *httptest.ResponseRecorder
	records *audittest.Recorder
	log     string
}

// refusedOIDC runs one request, with the code and verifier given, through the
// real login (or step-up) route with the audit recorder.
func refusedOIDC(t *testing.T, rc *rest.Config, stepUp bool, query, code, verifier string, ctxCancelled bool) refusedRun {
	t.Helper()
	rec, records := auditlogtest.New(t)
	gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
	var h http.HandlerFunc
	path := Path
	if stepUp {
		h = StepUp(t.Context(), rc, StepUpOptions{KubeconfigGenerator: gen, Audit: rec, JwtPrivateKey: failureKey(t), JwtKeyID: "k"}).Handler()
		path = StepUpPath
	} else {
		h = Login(t.Context(), rc, LoginOptions{KubeconfigGenerator: gen, Audit: rec, JwtDuration: time.Hour, JwtPrivateKey: failureKey(t), JwtKeyID: "k"}).Handler()
	}
	var buf bytes.Buffer
	req := httptest.NewRequest(http.MethodGet, path+query, nil)
	req = req.WithContext(zerolog.New(&buf).WithContext(req.Context()))
	if code != "" {
		req.Header.Set("X-Auth-Code", code)
	}
	if verifier != "" {
		req.Header.Set("X-Code-Verifier", verifier)
	}
	out := httptest.NewRecorder()
	auditlog.Middleware(h).ServeHTTP(out, req)
	rec.Wait()
	return refusedRun{rec: out, records: records, log: buf.String()}
}

func (r refusedRun) noCanary(t *testing.T) {
	t.Helper()
	assert.NotContains(t, r.log, canary)
	assert.NotContains(t, r.rec.Body.String(), canary)
	for _, rec := range r.records.Records() {
		assert.NotContains(t, fmt.Sprint(rec.Body()), canary)
		for _, kv := range audittest.Attributes(rec) {
			assert.NotContains(t, kv.Value.Emit(), canary, string(kv.Key))
		}
	}
}

func TestRefusedSignInRecords(t *testing.T) {
	soon := float64(time.Now().Add(time.Hour).Unix())
	for _, tc := range []struct {
		name   string
		token  http.HandlerFunc
		reason string
	}{
		{"code refused", tokenAnswer(400, `{"error":"invalid_grant"}`), audit.DenialReasonCodeRejected},
		{"wrong issuer", idTokenAnswer(map[string]any{"iss": "https://evil.example", "aud": "portal", "exp": soon}), audit.DenialReasonIdTokenRejected},
		{"wrong audience", idTokenAnswer(map[string]any{"iss": testIssuer, "aud": "someone-else", "exp": soon}), audit.DenialReasonIdTokenRejected},
		{"expired", idTokenAnswer(map[string]any{"iss": testIssuer, "aud": "portal", "exp": float64(time.Now().Add(-time.Hour).Unix())}), audit.DenialReasonIdTokenRejected},
		{"no expiry", idTokenAnswer(map[string]any{"iss": testIssuer, "aud": "portal"}), audit.DenialReasonIdTokenRejected},
	} {
		for _, stepUp := range []bool{false, true} {
			action, extra := "authn.login.oidc", ""
			name := tc.name
			if stepUp {
				action, extra, name = "authn.stepup.oidc", `"stepUp":`+stepUpGold, name+"/stepup"
			}
			t.Run(name, func(t *testing.T) {
				rc, _ := failureEnv(t, extra, nil, tc.token)
				r := refusedOIDC(t, rc, stepUp, "?name=kc", canary, canary, false)
				require.Equal(t, http.StatusForbidden, r.rec.Code, r.rec.Body.String())
				got := auditlogtest.Only(t, r.records)
				assert.Equal(t, action, auditlogtest.String(got, "krateo.action"))
				assert.Equal(t, tc.reason, auditlogtest.String(got, audit.KeyDenialReason))
				assert.Empty(t, auditlogtest.String(got, audit.KeyUserName), "no one is the caller")
				assert.Empty(t, auditlogtest.String(got, audit.KeyAffectedUser), "no target")
				assert.Empty(t, auditlogtest.Strings(got, audit.KeyAuthenticationMethods))
				assert.Contains(t, auditlogtest.String(got, audit.KeyRequestURI), "?name=kc")
				r.noCanary(t)
			})
		}
	}
}

// Malformed requests, a config that is not there and the failures of authn or
// its provider are not refused sign-ins: nothing is written.
func TestNotRefusedSignIns(t *testing.T) {
	for _, tc := range []struct {
		name            string
		token           http.HandlerFunc
		api             http.HandlerFunc
		query, code, vf string
	}{
		{name: "no name", query: "", code: "c", vf: "v"},
		{name: "no code", query: "?name=kc", code: "", vf: "v"},
		{name: "no verifier", query: "?name=kc", code: "c", vf: ""},
		{name: "no such config", api: apiAnswer(404), query: "?name=kc", code: "c", vf: "v"},
		{name: "config lookup fails", api: apiAnswer(500), query: "?name=kc", code: "c", vf: "v"},
		{name: "token endpoint fails", token: tokenAnswer(502, "boom"), query: "?name=kc", code: "c", vf: "v"},
		{name: "client credentials refused", token: tokenAnswer(401, `{"error":"invalid_client"}`), query: "?name=kc", code: "c", vf: "v"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := tc.token
			if token == nil {
				token = tokenAnswer(500, "unused")
			}
			rc, _ := failureEnv(t, "", tc.api, token)
			r := refusedOIDC(t, rc, false, tc.query, tc.code, tc.vf, false)
			assert.GreaterOrEqual(t, r.rec.Code, 400)
			assert.Empty(t, r.records.Records())
		})
	}
}
