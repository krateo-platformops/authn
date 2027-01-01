package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/routes/sessions"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// signOutCase is a provider with a session open, and a person signing out.
type signOutCase struct {
	spec    string // the OIDCConfig's, beside the endpoints
	subject string // whose session the browser has at the provider
	refresh string
	tokens  int // the token endpoint's status, 0 for 200
	end     int // the end-session endpoint's status
	claims  []string
	readErr error
	private bool // the provider has a private CA, which spec.tlsCA names

	exchanged, ended []url.Values
	log              bytesLog
}

type bytesLog struct{ b []byte }

func (l *bytesLog) Write(p []byte) (int, error) { l.b = append(l.b, p...); return len(p), nil }

func newSignOut() *signOutCase {
	return &signOutCase{spec: `"providerSignOut":{"sessions":"Current"}`, subject: "idp-user-1", refresh: "canary-refresh", end: http.StatusNoContent,
		claims: []string{storage.EncodeClaim(storage.StrategyOIDC, testIssuer, "idp-user-1")}}
}

func (s *signOutCase) call(t *testing.T, change func(*http.Request), token func(*jwtutil.CreateTokenOptions)) *httptest.ResponseRecorder {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	idp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.URL.Path {
		case "/token":
			s.exchanged = append(s.exchanged, r.PostForm)
			if s.tokens != 0 {
				w.WriteHeader(s.tokens)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			payload, _ := json.Marshal(map[string]any{"iss": testIssuer, "sub": s.subject, "aud": "portal", "exp": time.Now().Add(time.Hour).Unix()})
			_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "canary-access", RefreshToken: s.refresh,
				IDToken: "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"})
		case "/end":
			s.ended = append(s.ended, r.PostForm)
			w.WriteHeader(s.end)
		default:
			t.Errorf("unexpected call to the provider: %s", r.URL.Path)
		}
	}))
	ca := ""
	if s.private {
		idp.StartTLS()
		ca = base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}))
	} else {
		idp.Start()
	}
	t.Cleanup(idp.Close)
	spec := `"issuer":"` + testIssuer + `","authorizationURL":"https://idp.example/auth","tokenURL":"` + idp.URL + `/token","endSessionURL":"` + idp.URL + `/end",
		"redirectURI":"https://portal.example/auth","clientID":"portal"`
	if s.spec != "" {
		spec += "," + s.spec
	}
	if s.private {
		spec += `,"tlsCA":{"name":"idp-ca","namespace":"krateo-system","key":"ca.crt"}`
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/secrets/idp-ca") {
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"idp-ca","namespace":"krateo-system"},"data":{"ca.crt":"` + ca + `"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig","metadata":{"name":"kc","namespace":"krateo-system"},"spec":{` + spec + `}}`))
	}))
	t.Cleanup(api.Close)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	o := jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"devs"}, Duration: time.Hour, KeyID: "k", PrivateKey: key, Principal: jwtutil.PrincipalHuman}
	if token != nil {
		token(&o)
	}
	bearer, err := jwtutil.CreateToken(o)
	require.NoError(t, err)

	route := Logout(&rest.Config{Host: api.URL}, LogoutOptions{
		Owner: sessions.NewTokenOwner(&key.PublicKey, "k", nil),
		Claims: func(_ context.Context, _ zerolog.Logger, username string) ([]string, error) {
			assert.Equal(t, "alice", username)
			return s.claims, s.readErr
		},
	})
	assert.Equal(t, "POST /oidc/logout", route.Method()+" "+route.Pattern())
	req := httptest.NewRequest(http.MethodPost, LogoutPath+"?name=kc", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set(authCodeKey, "canary-code")
	req.Header.Set(codeVerifierKey, testCodeVerifier)
	if change != nil {
		change(req)
	}
	req = req.WithContext(zerolog.New(&s.log).WithContext(req.Context()))
	rec := httptest.NewRecorder()
	route.Handler().ServeHTTP(rec, req)
	// Nothing the provider sent, and nobody's name, reaches the answer or the log.
	for _, secret := range []string{"canary-", "alice", "idp-user-"} {
		assert.NotContains(t, rec.Body.String(), secret)
		assert.NotContains(t, string(s.log.b), secret)
	}
	return rec
}

// okf-feature: provider-sign-out
func TestLogoutEndsTheProvidersSession(t *testing.T) {
	s := newSignOut()
	rec := s.call(t, nil, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"provider":"ended","scope":"session"}`, rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.Len(t, s.exchanged, 1)
	assert.Equal(t, testCodeVerifier, s.exchanged[0].Get("code_verifier"))
	require.Len(t, s.ended, 1)
	assert.Equal(t, url.Values{"client_id": {"portal"}, "refresh_token": {"canary-refresh"}}, s.ended[0], "a public client sends no secret")
}

// A provider with a private CA (spec.tlsCA): the end-session call trusts it too.
func TestLogoutAtAProviderWithAPrivateCA(t *testing.T) {
	s := newSignOut()
	s.private = true
	rec := s.call(t, nil, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"provider":"ended","scope":"session"}`, rec.Body.String())
	assert.Len(t, s.ended, 1)
}

// Somebody else signed in at the provider in the same browser: theirs stays.
//
// okf-feature: provider-sign-out
func TestLogoutNeverEndsSomebodyElsesSession(t *testing.T) {
	for name, change := range map[string]func(*signOutCase){
		"another account": func(s *signOutCase) { s.subject = "idp-user-2" },
		"the person signed in some other way": func(s *signOutCase) {
			s.claims = []string{storage.EncodeClaim(storage.StrategyLDAP, "corp", "idp-user-1")}
		},
		"the same id at another provider": func(s *signOutCase) {
			s.claims = []string{storage.EncodeClaim(storage.StrategyOIDC, "https://other", "idp-user-1")}
		},
		"nothing says whose the person's name is": func(s *signOutCase) { s.claims = nil },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSignOut()
			change(s)
			rec := s.call(t, nil, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.JSONEq(t, `{"provider":"none"}`, rec.Body.String())
			assert.Empty(t, s.ended)
		})
	}
}

// Whatever leaves it open whether the session ended is said so, never "ended".
//
// okf-feature: provider-sign-out
func TestLogoutSaysWhenItIsNotCertain(t *testing.T) {
	for name, change := range map[string]func(*signOutCase){
		"the code is refused":                    func(s *signOutCase) { s.tokens = http.StatusBadRequest },
		"no refresh token":                       func(s *signOutCase) { s.refresh = "" },
		"the provider refuses":                   func(s *signOutCase) { s.end = http.StatusBadRequest },
		"the provider answers its sign-out page": func(s *signOutCase) { s.end = http.StatusOK },
		"the provider fails":                     func(s *signOutCase) { s.end = http.StatusInternalServerError },
		"the person's Secrets can't be read":     func(s *signOutCase) { s.readErr = errors.New("unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSignOut()
			change(s)
			rec := s.call(t, nil, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.JSONEq(t, `{"provider":"unconfirmed"}`, rec.Body.String())
		})
	}
}

// okf-feature: provider-sign-out
func TestLogoutRefusals(t *testing.T) {
	header := func(k, v string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set(k, v) }
	}
	for _, tc := range []struct {
		name   string
		spec   string
		change func(*http.Request)
		token  func(*jwtutil.CreateTokenOptions)
		code   int
		cause  string
	}{
		{name: "no token", change: header("Authorization", ""), code: 401, cause: "MissingBearer"},
		{name: "not a token", change: header("Authorization", "Bearer x"), code: 401, cause: "TokenInvalid"},
		{name: "a service's token", token: func(o *jwtutil.CreateTokenOptions) { o.Principal = jwtutil.PrincipalService }, code: 403, cause: "NotAPerson"},
		{name: "a delegated token", token: func(o *jwtutil.CreateTokenOptions) { o.Act = &jwtutil.Actor{Sub: "agent"} }, code: 403, cause: "NotAPerson"},
		{name: "no provider named", change: func(r *http.Request) { r.URL.RawQuery = "" }, code: 400, cause: "MissingConfigName"},
		{name: "no code", change: header(authCodeKey, ""), code: 400, cause: "MissingAuthorizationCode"},
		{name: "no verifier", change: header(codeVerifierKey, ""), code: 400, cause: "MissingCodeVerifier"},
		{name: "not switched on", spec: "-", code: 403, cause: "ProviderSignOutNotEnabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSignOut()
			if tc.spec != "" {
				s.spec = ""
			}
			rec := s.call(t, tc.change, tc.token)
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, tc.cause, causeOf(t, rec))
			assert.Empty(t, s.exchanged, "the code is not used up")
			assert.Empty(t, s.ended)
		})
	}
}

// okf-feature: provider-sign-out
func TestSignOutExtensions(t *testing.T) {
	on := &oidcv1alpha1.OIDCProviderSignOut{Sessions: "Current"}
	ext, err := SignOutExtensions(on, "https://idp/end", "https://idp/auth?client_id=portal&acr_values=gold&max_age=0&prompt=login&state=s")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{ExtSignOutPath: "/oidc/logout", ExtSignOutAuthCodeURL: "https://idp/auth?client_id=portal&prompt=none&state=s"}, ext)

	for name, get := range map[string]func() (map[string]string, error){
		"not switched on": func() (map[string]string, error) {
			return SignOutExtensions(nil, "https://idp/end", "https://idp/auth")
		},
		"no end-session endpoint": func() (map[string]string, error) { return SignOutExtensions(on, "", "https://idp/auth") },
	} {
		ext, err := get()
		require.NoError(t, err, name)
		assert.Empty(t, ext, name)
	}
	_, err = SignOutExtensions(on, "https://idp/end", "nowhere")
	assert.Error(t, err)
}
