package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// privateProvider is an identity provider whose certificate no system root
// signs: its discovery document, token endpoint and UserInfo endpoint.
func privateProvider(t *testing.T) (srv *httptest.Server, ca string) {
	t.Helper()
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/discovery":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": testIssuer, "authorization_endpoint": srv.URL + "/auth",
				"token_endpoint": srv.URL + "/token", "userinfo_endpoint": srv.URL + "/userinfo"})
		case "/token":
			// No profile claim: the login has to ask UserInfo.
			claims, _ := json.Marshal(map[string]any{"iss": testIssuer, "sub": "idp-user-1", "aud": "c",
				"exp": time.Now().Add(time.Hour).Unix()})
			_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "a", IDToken: "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".s"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]string{"preferred_username": "alice"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

// configWithCA serves the OIDCConfig kc for the provider at url, with spec.tlsCA
// when withCA is set, and answers the CA's Secret with secretCode and ca.
func configWithCA(t *testing.T, url string, withCA bool, secretCode int, ca string) *rest.Config {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	tlsCA := ""
	if withCA {
		tlsCA = `,"tlsCA":{"name":"idp-ca","namespace":"krateo-system","key":"ca.crt"}`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasSuffix(r.URL.Path, "/secrets/idp-ca") {
			_, _ = fmt.Fprintf(w, `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig","metadata":{"name":"kc","namespace":"krateo-system"},
				"spec":{"discoveryURL":"%s/discovery","redirectURI":"https://portal.example/auth","clientID":"c"%s}}`, url, tlsCA)
			return
		}
		w.WriteHeader(secretCode)
		if secretCode != http.StatusOK {
			_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":%q,"code":%d}`,
				strings.ReplaceAll(http.StatusText(secretCode), " ", ""), secretCode)
			return
		}
		_, _ = fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"idp-ca","namespace":"krateo-system"},"data":{"ca.crt":%q}}`,
			base64.StdEncoding.EncodeToString([]byte(ca)))
	}))
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL}
}

// With spec.tlsCA every call of a login reaches a provider with a private CA:
// discovery, token and UserInfo.
//
// okf-feature: oidc-sign-in
func TestLoginAtAProviderWithAPrivateCA(t *testing.T) {
	srv, ca := privateProvider(t)
	cfg, err := getConfig(context.Background(), configWithCA(t, srv.URL, true, http.StatusOK, ca), "kc")
	require.NoError(t, err)
	id, err := doLogin(context.Background(), "code", testCodeVerifier, cfg)
	require.NoError(t, err)
	assert.Equal(t, "alice", id.preferredUsername)
}

// What is wrong with the CA is said, and it never falls back to the system
// roots. A missing Secret is not a missing OIDCConfig (404).
func TestGetConfigFailuresOfTheCA(t *testing.T) {
	srv, ca := privateProvider(t)
	noCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")}))
	for _, tc := range []struct {
		name   string
		withCA bool
		code   int
		ca     string
		cause  status.CauseType
	}{
		{"no tlsCA: the system roots don't verify it", false, http.StatusOK, ca, CauseOIDCDiscoveryFailed},
		{"not a certificate", true, http.StatusOK, "nope", CauseOIDCConfigInvalid},
		{"a PEM block that isn't one", true, http.StatusOK, noCert, CauseOIDCConfigInvalid},
		{"the Secret is missing", true, http.StatusNotFound, "", CauseOIDCConfigLookupFailed},
		{"the Secret can't be read", true, http.StatusForbidden, "", CauseOIDCConfigLookupFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := getConfig(context.Background(), configWithCA(t, srv.URL, tc.withCA, tc.code, tc.ca), "kc")
			require.Error(t, err)
			st := status.FromError(err)
			assert.Equal(t, http.StatusInternalServerError, int(st.Code))
			require.NotNil(t, st.Details)
			assert.Equal(t, tc.cause, st.Details.Causes[0].Type)
		})
	}
}
