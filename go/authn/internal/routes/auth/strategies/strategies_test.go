package strategies

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	authbasic "github.com/krateo-platformops/authn/internal/routes/auth/basic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// The oidc entries advertise step-up only for an OIDCConfig whose
// spec.stepUp is set and valid, and the existing extensions stay as they are.
//
// okf-feature: step-up
func TestOIDCStrategiesAdvertiseStepUp(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")

	item := func(name, stepUp string) string {
		spec := `"issuer":"https://idp.example","authorizationURL":"https://idp.example/auth","tokenURL":"https://idp.example/token",
			"redirectURI":"https://portal.example/auth","clientID":"portal"`
		if stepUp != "" {
			spec += `,"stepUp":` + stepUp
		}
		return `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig",
			"metadata":{"name":"` + name + `","namespace":"krateo-system"},"spec":{` + spec + `}}`
	}
	list := `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[` +
		item("plain", "") + `,` +
		item("kc", `{"acrValues":["gold","urn:kc:loa2"],"maxAge":"2m"}`) + `,` +
		item("broken", `{"acrValues":["gold"],"ttl":"1m"}`) + `]}`

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs" {
			http.NotFound(w, r) // the other strategies fail and are left out
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(list))
	}))
	t.Cleanup(api.Close)

	rec := httptest.NewRecorder()
	List(&rest.Config{Host: api.URL}, true).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var got []strategy
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	ext := map[string]map[string]string{}
	for _, s := range got {
		require.Equal(t, "oidc", s.Kind)
		ext[s.Name] = s.Extensions
	}
	require.Len(t, ext, 3)

	for name, e := range ext {
		assert.Contains(t, e["authCodeURL"], "https://idp.example/auth?", name)
		assert.Equal(t, "https://portal.example/auth", e["redirectURL"], name)
	}

	assert.Equal(t, "/oidc/stepup", ext["kc"]["stepUpPath"])
	assert.Equal(t, "gold urn:kc:loa2", ext["kc"]["stepUpAcrValues"])
	assert.Equal(t, "120", ext["kc"]["stepUpMaxAge"])
	stepUp, err := url.Parse(ext["kc"]["stepUpAuthCodeURL"])
	require.NoError(t, err)
	login, err := url.Parse(ext["kc"]["authCodeURL"])
	require.NoError(t, err)
	assert.Equal(t, login.Host+login.Path, stepUp.Host+stepUp.Path)
	for k, v := range login.Query() {
		assert.Equal(t, v, stepUp.Query()[k], "login parameter %s kept", k)
	}
	assert.Equal(t, "gold urn:kc:loa2", stepUp.Query().Get("acr_values"))
	assert.Equal(t, "120", stepUp.Query().Get("max_age"))

	for _, name := range []string{"plain", "broken"} {
		for _, k := range []string{"stepUpAuthCodeURL", "stepUpPath", "stepUpAcrValues", "stepUpMaxAge"} {
			assert.NotContains(t, ext[name], k, "%s advertises no step-up", name)
		}
	}
}

// spec.listed: false leaves the config out of /strategies, with its step-up
// advertisement. true and unset stay listed.
//
// okf-feature: sign-in-methods
func TestUnlistedOIDCConfigIsLeftOutOfStrategies(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")

	item := func(name, listed string) string {
		spec := `"issuer":"https://idp.example","authorizationURL":"https://idp.example/auth","tokenURL":"https://idp.example/token",
			"redirectURI":"https://portal.example/auth","clientID":"test-client","stepUp":{"acrValues":["gold"]}`
		if listed != "" {
			spec += `,"listed":` + listed
		}
		return `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig",
			"metadata":{"name":"` + name + `","namespace":"krateo-system"},"spec":{` + spec + `}}`
	}
	list := `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[` +
		item("hidden", "false") + `,` + item("shown", "true") + `,` + item("unset", "") + `]}`

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(list))
	}))
	t.Cleanup(api.Close)

	rec := httptest.NewRecorder()
	List(&rest.Config{Host: api.URL}, true).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var got []strategy
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	names := []string{}
	for _, s := range got {
		names = append(names, s.Name)
		assert.Contains(t, s.Extensions, "stepUpAuthCodeURL", s.Name)
	}
	assert.Equal(t, []string{"shown", "unset"}, names)
	assert.NotContains(t, rec.Body.String(), "hidden", "neither the entry nor its step-up advertisement")
}

// spec.endSessionURL and the discovery document's end_session_endpoint reach
// the extensions; clientID is always there, the secret never is.
//
// okf-feature: sign-in-methods
func TestOIDCStrategiesAdvertiseEndSessionURLAndClientID(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")

	disc := func(withEnd bool) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			doc := map[string]string{
				"issuer":                 "https://idp.example",
				"authorization_endpoint": "https://idp.example/auth",
				"token_endpoint":         "https://idp.example/token",
			}
			if withEnd {
				doc["end_session_endpoint"] = "https://idp.example/logout"
			}
			_ = json.NewEncoder(w).Encode(doc)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	withEnd, withoutEnd := disc(true), disc(false)

	const base = `"redirectURI":"https://portal.example/auth","clientID":"portal","clientSecret":{"name":"s3cret-secret","key":"k"}`
	explicit := `"issuer":"https://idp.example","authorizationURL":"https://idp.example/auth","tokenURL":"https://idp.example/token",` + base
	item := func(name, spec string) string {
		return `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig",
			"metadata":{"name":"` + name + `","namespace":"krateo-system"},"spec":{` + spec + `}}`
	}
	list := `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[` +
		item("disc", `"discoveryURL":"`+withEnd+`",`+base) + `,` +
		item("discnoend", `"discoveryURL":"`+withoutEnd+`",`+base) + `,` +
		item("override", `"discoveryURL":"`+withEnd+`","endSessionURL":"https://other.example/logout",`+base) + `,` +
		item("explicit", explicit+`,"endSessionURL":"https://idp.example/explicit-logout"`) + `,` +
		item("none", explicit) + `,` +
		item("hidden", explicit+`,"endSessionURL":"https://idp.example/hidden","listed":false`) + `]}`

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(list))
	}))
	t.Cleanup(api.Close)

	rec := httptest.NewRecorder()
	List(&rest.Config{Host: api.URL}, true).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var got []strategy
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	ext := map[string]map[string]string{}
	for _, s := range got {
		ext[s.Name] = s.Extensions
		assert.Equal(t, "portal", s.Extensions["clientID"], s.Name)
	}
	require.Len(t, ext, 5)
	assert.Equal(t, "https://idp.example/logout", ext["disc"]["endSessionURL"])
	assert.NotContains(t, ext["discnoend"], "endSessionURL")
	assert.Equal(t, "https://other.example/logout", ext["override"]["endSessionURL"])
	assert.Equal(t, "https://idp.example/explicit-logout", ext["explicit"]["endSessionURL"])
	assert.NotContains(t, ext["none"], "endSessionURL")
	assert.NotContains(t, rec.Body.String(), "hidden")
	assert.NotContains(t, rec.Body.String(), "s3cret")
}

// A failed discovery fetch leaves endSessionURL out when every login endpoint
// is explicit; it does not drop the config.
func TestOIDCStrategiesDiscoveryFailureOnlyOmitsEndSessionURL(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusNotFound) }))
	t.Cleanup(down.Close)
	list := `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[
		{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig","metadata":{"name":"a","namespace":"krateo-system"},
		"spec":{"discoveryURL":"` + down.URL + `","authorizationURL":"https://idp.example/auth","tokenURL":"https://idp.example/token",
		"userInfoURL":"https://idp.example/userinfo","redirectURI":"https://portal.example/auth","clientID":"portal"}}]}`
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(list))
	}))
	t.Cleanup(api.Close)

	rec := httptest.NewRecorder()
	List(&rest.Config{Host: api.URL}, true).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	var got []strategy
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Len(t, got, 1)
	assert.Equal(t, "portal", got[0].Extensions["clientID"])
	assert.NotContains(t, got[0].Extensions, "endSessionURL")
}

// Repeated /strategies calls fetch a discovery document once, and every answer
// has its own state: a config with an unset endpoint (no end_session_endpoint
// in the document) and one with every endpoint explicit.
func TestOIDCStrategiesFetchDiscoveryOnce(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for name, spec := range map[string]string{
		"unset-endpoint": `"authorizationURL":"https://idp.example/auth","tokenURL":"https://idp.example/token"`,
		"all-explicit":   `"authorizationURL":"https://idp.example/auth","tokenURL":"https://idp.example/token","userInfoURL":"https://idp.example/userinfo"`,
	} {
		t.Run(name, func(t *testing.T) {
			var fetches atomic.Int32
			disc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetches.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"issuer":                 "https://idp.example",
					"authorization_endpoint": "https://idp.example/auth",
					"token_endpoint":         "https://idp.example/token",
					"userinfo_endpoint":      "https://idp.example/userinfo",
				})
			}))
			t.Cleanup(disc.Close)
			list := `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[
				{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig","metadata":{"name":"a","namespace":"krateo-system"},
				"spec":{"discoveryURL":"` + disc.URL + `",` + spec + `,"redirectURI":"https://portal.example/auth","clientID":"portal"}}]}`
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(list))
			}))
			t.Cleanup(api.Close)

			route := List(&rest.Config{Host: api.URL}, true).Handler()
			states := map[string]bool{}
			for range 3 {
				rec := httptest.NewRecorder()
				route.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				var got []strategy
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
				require.Len(t, got, 1)
				assert.Equal(t, "portal", got[0].Extensions["clientID"])
				u, err := url.Parse(got[0].Extensions["authCodeURL"])
				require.NoError(t, err)
				states[u.Query().Get("state")] = true
			}
			assert.Len(t, states, 3)
			assert.EqualValues(t, 1, fetches.Load())
		})
	}
}

// A provider that is down costs its own entry and nobody else's, wherever it
// is in the list, and is not asked again on the next call. An unlisted config's
// provider is never asked.
//
// okf-feature: sign-in-methods
func TestOIDCStrategiesKeepProvidersApart(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	provider := func(status int) (string, *atomic.Int32) {
		var fetches atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fetches.Add(1)
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": "https://idp.example/auth", "token_endpoint": "https://idp.example/token"})
		}))
		t.Cleanup(srv.Close)
		return srv.URL, &fetches
	}
	item := func(name, discovery, more string) string {
		return `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig","metadata":{"name":"` + name + `","namespace":"krateo-system"},
			"spec":{"discoveryURL":"` + discovery + `","redirectURI":"https://portal.example/auth","clientID":"portal"` + more + `}}`
	}
	for _, downFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("down first: %v", downFirst), func(t *testing.T) {
			upURL, _ := provider(http.StatusOK)
			downURL, downFetches := provider(http.StatusBadGateway)
			hiddenURL, hiddenFetches := provider(http.StatusOK)
			items := []string{item("up", upURL, ""), item("hidden", hiddenURL, `,"listed":false`), item("down", downURL, "")}
			if downFirst {
				slices.Reverse(items)
			}
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[` + strings.Join(items, ",") + `]}`))
			}))
			t.Cleanup(api.Close)

			route := List(&rest.Config{Host: api.URL}, true).Handler()
			for range 2 {
				rec := httptest.NewRecorder()
				route.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
				var got []strategy
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
				require.Len(t, got, 1)
				assert.Equal(t, "up", got[0].Name)
				assert.Contains(t, got[0].Extensions["authCodeURL"], "https://idp.example/auth?")
			}
			assert.EqualValues(t, 1, downFetches.Load())
			assert.Zero(t, hiddenFetches.Load())
		})
	}
}

// The header says when a configured method may be missing and waiting may bring
// it: an outage of a listed provider, or a failed read of the configurations.
// The status and the list don't change.
//
// okf-feature: sign-in-methods
func TestStrategiesSayWhenTheListIsIncomplete(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	const oidcPath = "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs"
	provider := func(t *testing.T, status int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": "https://idp.example/auth", "token_endpoint": "https://idp.example/token"})
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	item := func(name, discovery, more string) string {
		return `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig","metadata":{"name":"` + name + `","namespace":"krateo-system"},
			"spec":{"discoveryURL":"` + discovery + `","redirectURI":"https://portal.example/auth","clientID":"portal"` + more + `}}`
	}
	for name, tc := range map[string]struct {
		items      func(t *testing.T) []string
		fail       string // the API server answers 500 for this path
		incomplete bool
		listed     int
	}{
		"nothing configured":      {items: func(*testing.T) []string { return nil }},
		"a provider that answers": {items: func(t *testing.T) []string { return []string{item("up", provider(t, http.StatusOK), "")} }, listed: 1},
		"the only provider is down": {items: func(t *testing.T) []string {
			return []string{item("down", provider(t, http.StatusServiceUnavailable), "")}
		}, incomplete: true},
		"one of two providers is down": {items: func(t *testing.T) []string {
			return []string{item("up", provider(t, http.StatusOK), ""), item("down", provider(t, http.StatusServiceUnavailable), "")}
		}, incomplete: true, listed: 1},
		"nobody listens at the provider":  {items: func(*testing.T) []string { return []string{item("down", "http://127.0.0.1:1", "")} }, incomplete: true},
		"a provider with a wrong address": {items: func(t *testing.T) []string { return []string{item("wrong", provider(t, http.StatusNotFound), "")} }},
		"an unlisted provider is down": {items: func(t *testing.T) []string {
			return []string{item("hidden", provider(t, http.StatusServiceUnavailable), `,"listed":false`)}
		}},
		"the OIDCConfigs can't be read":  {fail: oidcPath, incomplete: true},
		"the Users can't be read":        {fail: "/apis/basic.authn.krateo.io/v1alpha1/namespaces/krateo-system/users", incomplete: true},
		"the LDAPConfigs can't be read":  {fail: "/apis/ldap.authn.krateo.io/v1alpha1/namespaces/krateo-system/ldapconfigs", incomplete: true},
		"the OAuthConfigs can't be read": {fail: "/apis/oauth.authn.krateo.io/v1alpha1/namespaces/krateo-system/oauthconfigs", incomplete: true},
	} {
		t.Run(name, func(t *testing.T) {
			var items []string
			if tc.items != nil {
				items = tc.items(t)
			}
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case tc.fail:
					w.WriteHeader(http.StatusInternalServerError)
				case oidcPath:
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[` + strings.Join(items, ",") + `]}`))
				default:
					http.NotFound(w, r) // a kind that isn't installed
				}
			}))
			t.Cleanup(api.Close)

			route := List(&rest.Config{Host: api.URL}, true).Handler()
			for range 2 { // the second answer comes from the cache
				rec := httptest.NewRecorder()
				route.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				var got []strategy
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
				assert.Len(t, got, tc.listed)
				if !tc.incomplete {
					assert.NotContains(t, rec.Header(), HeaderIncomplete)
					assert.NotContains(t, rec.Header(), "Retry-After")
					continue
				}
				assert.Equal(t, "true", rec.Header().Get(HeaderIncomplete))
				secs, err := strconv.Atoi(rec.Header().Get("Retry-After"))
				require.NoError(t, err)
				assert.GreaterOrEqual(t, secs, 1)
				assert.LessOrEqual(t, secs, int(resolvers.SignInPageOutageTTL/time.Second))
			}
		})
	}
}

type basicGen struct {
	kubeconfig.Generator
	calls int
}

func (g *basicGen) Generate(storage.Strategy, userinfo.Info, ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	g.calls++
	return kubeconfig.Issued{Kubeconfig: []byte(`{}`), NotAfter: time.Now().Add(time.Hour)}, nil
}

// basicAPI serves one basic User "admin" and its password Secret; every other
// strategy's list is not found.
func basicAPI(t *testing.T) *httptest.Server {
	t.Helper()
	user := `{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"User","metadata":{"name":"admin","namespace":"krateo-system"},
		"spec":{"displayName":"Admin","groups":["admins"],"passwordRef":{"name":"admin-password","namespace":"krateo-system","key":"password"}}}`
	secret := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"admin-password","namespace":"krateo-system"},"data":{"password":"` +
		base64.StdEncoding.EncodeToString([]byte("s3cret")) + `"}}`
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/basic.authn.krateo.io/v1alpha1/namespaces/krateo-system/users":
			_, _ = w.Write([]byte(`{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"UserList","metadata":{},"items":[` + user + `]}`))
		case "/apis/basic.authn.krateo.io/v1alpha1/namespaces/krateo-system/users/admin":
			_, _ = w.Write([]byte(user))
		case "/api/v1/namespaces/krateo-system/secrets/admin-password":
			_, _ = w.Write([]byte(secret))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)
	return api
}

func listedKinds(t *testing.T, rc *rest.Config, basicListed bool) []string {
	t.Helper()
	rec := httptest.NewRecorder()
	List(rc, basicListed).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got []strategy
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	kinds := []string{}
	for _, s := range got {
		kinds = append(kinds, s.Kind)
	}
	return kinds
}

// basic.listed (AUTHN_BASIC_LISTED): true lists basic when a User exists;
// false omits it even then, and /basic/login still authenticates that User.
//
// okf-feature: sign-in-methods
func TestBasicListedHidesTheFormNotTheLogin(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	api := basicAPI(t)
	rc := &rest.Config{Host: api.URL}

	assert.Equal(t, []string{"basic"}, listedKinds(t, rc, true), "listed by default")
	assert.Empty(t, listedKinds(t, rc, false), "basic.listed false omits basic although a User exists")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	gen := &basicGen{}
	login := authbasic.Login(rc, authbasic.LoginOptions{KubeconfigGenerator: gen, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
	req := httptest.NewRequest(http.MethodGet, authbasic.Path, nil)
	req.SetBasicAuth("admin", "s3cret")
	rec := httptest.NewRecorder()
	login.Handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, 1, gen.calls, "an unlisted basic still signs the User in")
}

// graphics.displayNameKey and displayNameParams are passed through unchanged for
// oidc, ldap and oauth, and are absent when unset or empty (also when the defaults fill the graphics).
//
// okf-feature: sign-in-methods
func TestStrategiesPassDisplayNameKeyThrough(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")

	const (
		key  = `{"icon":"fa-key","displayName":"Sign in","displayNameKey":"login.sso","displayNameParams":{"name":"Key {cloak} <b>","other":""},"backgroundColor":"#fff","textColor":"#000"}`
		none = `{"icon":"fa-key","displayName":"Sign in","displayNameParams":{},"backgroundColor":"#fff","textColor":"#000"}`
	)
	obj := func(group, kind, name, spec string) string {
		return `{"apiVersion":"` + group + `/v1alpha1","kind":"` + kind + `","metadata":{"name":"` + name + `","namespace":"krateo-system"},"spec":` + spec + `}`
	}
	withGraphics := func(spec, graphics string) string {
		if graphics != "" {
			spec += `,"graphics":` + graphics
		}
		return spec + `}`
	}
	oidc := func(name, graphics string) string {
		return obj("oidc.authn.krateo.io", "OIDCConfig", name, withGraphics(
			`{"issuer":"https://idp.example","authorizationURL":"https://idp.example/auth","tokenURL":"https://idp.example/token","redirectURI":"https://portal.example/auth","clientID":"portal"`, graphics))
	}
	ldap := func(name, graphics string) string {
		return obj("ldap.authn.krateo.io", "LDAPConfig", name, withGraphics(
			`{"dialURL":"ldap://ldap.example","baseDN":"dc=example"`, graphics))
	}
	oauth := func(name, graphics string) string {
		return obj("oauth.authn.krateo.io", "OAuthConfig", name, withGraphics(
			`{"clientID":"portal","authURL":"https://idp.example/auth","tokenURL":"https://idp.example/token","redirectURL":"https://portal.example/auth"`, graphics))
	}
	list := func(kind, group string, items ...string) string {
		return `{"kind":"` + kind + `List","apiVersion":"` + group + `/v1alpha1","metadata":{},"items":[` + strings.Join(items, ",") + `]}`
	}
	lists := map[string]string{
		"/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs":   list("OIDCConfig", "oidc.authn.krateo.io", oidc("catalog-label", key), oidc("literal-only", none), oidc("defaults", "")),
		"/apis/ldap.authn.krateo.io/v1alpha1/namespaces/krateo-system/ldapconfigs":   list("LDAPConfig", "ldap.authn.krateo.io", ldap("catalog-label", key), ldap("literal-only", none)),
		"/apis/oauth.authn.krateo.io/v1alpha1/namespaces/krateo-system/oauthconfigs": list("OAuthConfig", "oauth.authn.krateo.io", oauth("catalog-label", key), oauth("literal-only", none)),
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := lists[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(api.Close)

	rec := httptest.NewRecorder()
	List(&rest.Config{Host: api.URL}, true).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var got []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	seen := map[string]bool{}
	for _, s := range got {
		id := s["kind"].(string) + "/" + s["name"].(string)
		seen[id] = true
		g := s["graphics"].(map[string]any)
		if s["name"] == "catalog-label" {
			assert.Equal(t, "login.sso", g["displayNameKey"], id)
			assert.Equal(t, map[string]any{"name": "Key {cloak} <b>", "other": ""}, g["displayNameParams"], id)
			assert.Equal(t, "Sign in", g["displayName"], id+": the literal fallback is kept")
		} else {
			assert.NotContains(t, g, "displayNameKey", id)
			assert.NotContains(t, g, "displayNameParams", id)
		}
	}
	for _, id := range []string{"oidc/catalog-label", "oidc/literal-only", "oidc/defaults", "ldap/catalog-label", "ldap/literal-only", "oauth/catalog-label", "oauth/literal-only"} {
		assert.True(t, seen[id], "%s is listed", id)
	}
}

// An OIDCConfig with both spec.secondFactor and a valid spec.stepUp offers
// extensions.secondFactorAuthCodeURL: the sign-in address with the step-up's
// acr_values and no max_age (authn#255). Any other combination offers none,
// and the step-up's own extensions stay as they are.
//
// okf-feature: second-factor
func TestOIDCStrategiesAdvertiseTheSecondFactorSignIn(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	const block = `"secondFactor":{"methods":[{"value":"otp","method":"otp"}]}`
	const up = `"stepUp":{"acrValues":["gold"],"maxAge":"2m"}`
	item := func(name string, extra ...string) string {
		spec := `"issuer":"https://idp.example","authorizationURL":"https://idp.example/auth?client_id=portal&max_age=60","tokenURL":"https://idp.example/token",
			"redirectURI":"https://portal.example/auth","clientID":"portal"`
		for _, e := range extra {
			spec += "," + e
		}
		return `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig",
			"metadata":{"name":"` + name + `","namespace":"krateo-system"},"spec":{` + spec + `}}`
	}
	list := `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[` +
		item("both", block, up) + `,` + item("blockOnly", block) + `,` + item("stepUpOnly", up) + `,` + item("neither") + `,` +
		item("brokenStepUp", block, `"stepUp":{"acrValues":["gold"],"ttl":"1m"}`) + `]}`
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(list))
	}))
	t.Cleanup(api.Close)

	rec := httptest.NewRecorder()
	List(&rest.Config{Host: api.URL}, true).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got []strategy
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	ext := map[string]map[string]string{}
	for _, s := range got {
		ext[s.Name] = s.Extensions
	}
	require.Len(t, ext, 5)

	u, err := url.Parse(ext["both"]["secondFactorAuthCodeURL"])
	require.NoError(t, err)
	assert.Equal(t, "idp.example", u.Host)
	assert.Equal(t, "/auth", u.Path)
	assert.Equal(t, "gold", u.Query().Get("acr_values"))
	assert.Equal(t, "portal", u.Query().Get("client_id"))
	assert.False(t, u.Query().Has("max_age"), "the person is in their session: no max_age")
	assert.Equal(t, "/oidc/stepup", ext["both"]["stepUpPath"], "the step-up's extensions are unchanged")
	assert.Contains(t, ext["both"]["stepUpAuthCodeURL"], "max_age=120")

	for _, name := range []string{"blockOnly", "stepUpOnly", "neither", "brokenStepUp"} {
		assert.NotContains(t, ext[name], "secondFactorAuthCodeURL", name)
	}
}

// The sign-out's extensions are there for a provider with spec.providerSignOut
// and an end-session endpoint, and for no other.
//
// okf-feature: provider-sign-out
func TestOIDCStrategiesAdvertiseTheProviderSignOut(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	item := func(name string, extra string) string {
		return `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig","metadata":{"name":"` + name + `","namespace":"krateo-system"},
			"spec":{"issuer":"https://idp.example","authorizationURL":"https://idp.example/auth","tokenURL":"https://idp.example/token",
			"redirectURI":"https://portal.example/auth?kind=oidc","clientID":"portal"` + extra + `}}`
	}
	const on, end = `,"providerSignOut":{"sessions":"Current"}`, `,"endSessionURL":"https://idp.example/logout"`
	list := `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","metadata":{},"items":[` +
		item("with", on+end) + `,` + item("without", end) + `,` + item("noEndpoint", on) + `]}`
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(list))
	}))
	t.Cleanup(api.Close)

	rec := httptest.NewRecorder()
	List(&rest.Config{Host: api.URL}, true).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got []strategy
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Len(t, got, 3)
	for _, s := range got {
		if s.Name != "with" {
			assert.NotContains(t, s.Extensions, "signOutAuthCodeURL", s.Name)
			assert.NotContains(t, s.Extensions, "signOutPath", s.Name)
			continue
		}
		assert.Equal(t, "/oidc/logout", s.Extensions["signOutPath"])
		u, err := url.Parse(s.Extensions["signOutAuthCodeURL"])
		require.NoError(t, err)
		assert.Equal(t, "none", u.Query().Get("prompt"))
		assert.Equal(t, "https://portal.example/auth?kind=oidc", u.Query().Get("redirect_uri"))
	}
}

// The condition ConnectionEncrypted changes nothing in the list, and writing it
// (a new resourceVersion) makes authn read no discovery document again.
//
// okf-feature: connection-encryption-status
func TestStrategiesIgnoreTheConnectionStatus(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	var discoveries atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		discoveries.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"https://idp.example","authorization_endpoint":"https://idp.example/auth?state=fixed","token_endpoint":"https://idp.example/token"}`))
	}))
	t.Cleanup(idp.Close)

	specs := map[string][3]string{
		"/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs": {"oidc.authn.krateo.io", "OIDCConfig",
			`{"discoveryURL":"` + idp.URL + `","redirectURI":"https://portal.example/auth","clientID":"portal"}`},
		"/apis/ldap.authn.krateo.io/v1alpha1/namespaces/krateo-system/ldapconfigs": {"ldap.authn.krateo.io", "LDAPConfig",
			`{"dialURL":"ldap://ldap.example","baseDN":"dc=example"}`},
		"/apis/oauth.authn.krateo.io/v1alpha1/namespaces/krateo-system/oauthconfigs": {"oauth.authn.krateo.io", "OAuthConfig",
			`{"clientID":"portal","authURL":"https://idp.example/auth","tokenURL":"http://idp.example/token","redirectURL":"https://portal.example/auth"}`},
	}
	var rv atomic.Int32
	status := func() string {
		if rv.Load() == 0 {
			return ""
		}
		return `,"status":{"conditions":[{"type":"ConnectionEncrypted","status":"False","reason":"NotEncrypted","message":"m","lastTransitionTime":"2026-01-01T00:00:00Z"}]}`
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := specs[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"apiVersion":"%[1]s/v1alpha1","kind":"%[2]sList","metadata":{},"items":[{"apiVersion":"%[1]s/v1alpha1","kind":"%[2]s",
			"metadata":{"name":"one","namespace":"krateo-system","resourceVersion":"%[3]d"},"spec":%[4]s%[5]s}]}`, s[0], s[1], rv.Load(), s[2], status())
	}))
	t.Cleanup(api.Close)

	handler := List(&rest.Config{Host: api.URL}, true).Handler()
	list := func() []strategy {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Path, nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got []strategy
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		// The state in an authorization request is new every time.
		for _, s := range got {
			if a := s.Extensions["authCodeURL"]; a != "" {
				u, err := url.Parse(a)
				require.NoError(t, err)
				q := u.Query()
				q.Del("state")
				u.RawQuery = q.Encode()
				s.Extensions["authCodeURL"] = u.String()
			}
		}
		return got
	}
	before := list()
	require.Len(t, before, 3)
	rv.Store(1)
	assert.Equal(t, before, list())
	assert.EqualValues(t, 1, discoveries.Load(), "the discovery document stays cached")
}
