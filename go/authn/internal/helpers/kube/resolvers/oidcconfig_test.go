package resolvers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const discoveredIssuer = "https://idp.example/realms/krateo"

func discoveryServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 discoveredIssuer,
			"authorization_endpoint": "https://idp.example/auth",
			"token_endpoint":         "https://idp.example/token",
			"userinfo_endpoint":      "https://idp.example/userinfo",
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestResolveOIDCConfigIssuer(t *testing.T) {
	disc := discoveryServer(t).URL

	cases := []struct {
		name       string
		spec       oidcv1alpha1.OIDCConfigSpec
		wantIssuer string
		wantToken  string
		conflict   bool
	}{
		{name: "issuer from discovery", spec: oidcv1alpha1.OIDCConfigSpec{DiscoveryURL: disc},
			wantIssuer: discoveredIssuer, wantToken: "https://idp.example/token"},
		{name: "spec.issuer equal to discovery", spec: oidcv1alpha1.OIDCConfigSpec{DiscoveryURL: disc, Issuer: discoveredIssuer},
			wantIssuer: discoveredIssuer, wantToken: "https://idp.example/token"},
		{name: "spec.issuer differs from discovery", conflict: true,
			spec: oidcv1alpha1.OIDCConfigSpec{DiscoveryURL: disc, Issuer: "https://other.example"}},
		{name: "explicit endpoints are kept, issuer still discovered",
			spec: oidcv1alpha1.OIDCConfigSpec{DiscoveryURL: disc, AuthorizationURL: "https://mine/auth",
				TokenURL: "https://mine/token", UserInfoURL: "https://mine/userinfo"},
			wantIssuer: discoveredIssuer, wantToken: "https://mine/token"},
		{name: "hand-configured with spec.issuer",
			spec:       oidcv1alpha1.OIDCConfigSpec{Issuer: "https://mine", AuthorizationURL: "https://mine/auth", TokenURL: "https://mine/token"},
			wantIssuer: "https://mine", wantToken: "https://mine/token"},
		{name: "hand-configured without issuer leaves it empty",
			spec:      oidcv1alpha1.OIDCConfigSpec{AuthorizationURL: "https://mine/auth", TokenURL: "https://mine/token"},
			wantToken: "https://mine/token"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &oidcv1alpha1.OIDCConfig{Spec: tc.spec}
			err := resolveOIDCConfig(context.Background(), nil, cfg)
			if tc.conflict {
				require.ErrorIs(t, err, ErrIssuerConflict)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantIssuer, cfg.Spec.Issuer)
			assert.Equal(t, tc.wantToken, cfg.Spec.TokenURL)
			assert.True(t, strings.Contains(cfg.Spec.AuthorizationURL, "response_type=code"), cfg.Spec.AuthorizationURL)
		})
	}
}

// state is printable on every call. It used to be 32 raw random bytes, so
// about 1 URL in 8 carried a NUL and Keycloak answered 400 to the login.
func TestAuthCodeURLState(t *testing.T) {
	cfg := &oidcv1alpha1.OIDCConfig{Spec: oidcv1alpha1.OIDCConfigSpec{
		AuthorizationURL: "https://idp.example/auth", ClientID: "portal", RedirectURI: "https://portal.example/auth",
	}}
	seen := map[string]bool{}
	for range 500 {
		raw := authCodeURL(cfg)
		u, err := url.Parse(raw)
		require.NoError(t, err)
		assert.NotContains(t, u.RawQuery, "%00")

		state := u.Query().Get("state")
		require.Len(t, state, 43, "32 bytes, base64url without padding")
		_, err = base64.RawURLEncoding.DecodeString(state)
		require.NoError(t, err)
		assert.Equal(t, state, url.QueryEscape(state), "state needs no escaping")
		assert.False(t, seen[state], "state repeats")
		seen[state] = true

		assert.Equal(t, "portal", u.Query().Get("client_id"))
		assert.Equal(t, "https://portal.example/auth", u.Query().Get("redirect_uri"))
	}
}

func TestAuthCodeURLScope(t *testing.T) {
	for additional, want := range map[string]string{
		"":                           "openid email profile",
		"groups":                     "openid email profile groups",
		"  groups   offline_access ": "openid email profile groups offline_access",
	} {
		cfg := &oidcv1alpha1.OIDCConfig{Spec: oidcv1alpha1.OIDCConfigSpec{
			AuthorizationURL: "https://idp.example/auth", ClientID: "portal", AdditionalScopes: additional,
		}}
		u, err := url.Parse(authCodeURL(cfg))
		require.NoError(t, err)
		assert.Equal(t, want, u.Query().Get("scope"), "additionalScopes %q", additional)
	}
}

// What verifying an access token takes (authn#155): the issuer by the
// login's rule, the discovered jwks_uri, and the config's allowedGroups. No
// discoveryURL, or no jwks_uri, means the keys are unknown; a spec.issuer
// the discovery contradicts is a conflict.
func TestTokenKeys(t *testing.T) {
	serve := func(t *testing.T, doc map[string]string) string {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(doc)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	full := map[string]string{"issuer": discoveredIssuer, "jwks_uri": "https://idp.example/certs"}
	cfg := func(discoveryURL, issuer string) *oidcv1alpha1.OIDCConfig {
		c := &oidcv1alpha1.OIDCConfig{}
		c.Spec.DiscoveryURL, c.Spec.Issuer, c.Spec.AllowedGroups = discoveryURL, issuer, []string{"tenants"}
		return c
	}

	discover := func(ctx context.Context, url string) (DiscoveryEndpointResponse, error) {
		return fetchDiscovery(ctx, nil, url)
	}
	got, err := tokenKeys(context.Background(), cfg(serve(t, full), ""), discover)
	require.NoError(t, err)
	assert.Equal(t, OIDCTokenKeys{Issuer: discoveredIssuer, JWKSURI: "https://idp.example/certs", AllowedGroups: []string{"tenants"}}, got)

	got, err = tokenKeys(context.Background(), cfg(serve(t, full), discoveredIssuer), discover)
	require.NoError(t, err, "a matching spec.issuer")
	assert.Equal(t, discoveredIssuer, got.Issuer)

	_, err = tokenKeys(context.Background(), cfg(serve(t, full), "https://other.example"), discover)
	assert.ErrorIs(t, err, ErrIssuerConflict)

	_, err = tokenKeys(context.Background(), cfg("", discoveredIssuer), discover)
	assert.ErrorIs(t, err, ErrNoJWKS, "no discoveryURL")

	_, err = tokenKeys(context.Background(), cfg(serve(t, map[string]string{"issuer": discoveredIssuer}), ""), discover)
	assert.ErrorIs(t, err, ErrNoJWKS, "no jwks_uri")
}
