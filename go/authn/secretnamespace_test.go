package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// signInObjects is an apiserver with sign-in objects of every kind. Each kind
// of reference (field) is in three objects, named <field>-own, <field>-other and
// <field>-empty after the namespace the reference names. A Secret is served in
// every namespace, and each read is noted. The same server is the providers'
// token endpoint, which rejects every code, and their discovery document.
type signInObjects struct {
	url string

	mu    sync.Mutex
	reads []string // paths of the Secrets asked for
}

func (s *signInObjects) secretReads() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reads)
}

func newSignInObjects(t *testing.T) *signInObjects {
	t.Helper()
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(tlsSrv.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}))

	s := &signInObjects{}
	kinds := map[string][2]string{
		"users":        {"basic.authn.krateo.io/v1alpha1", "User"},
		"ldapconfigs":  {"ldap.authn.krateo.io/v1alpha1", "LDAPConfig"},
		"oauthconfigs": {"oauth.authn.krateo.io/v1alpha1", "OAuthConfig"},
		"oidcconfigs":  {"oidc.authn.krateo.io/v1alpha1", "OIDCConfig"},
	}
	objects := func() map[string]map[string]string { // plural -> name -> spec
		oidc := `{"issuer":"` + s.url + `","authorizationURL":"` + s.url + `/auth","tokenURL":"` + s.url + `/token","redirectURI":"https://portal.example/auth","clientID":"portal",`
		out := map[string]map[string]string{"users": {}, "ldapconfigs": {}, "oauthconfigs": {}, "oidcconfigs": {}}
		for suffix, ns := range map[string]string{"own": "krateo-system", "other": "team-a", "empty": ""} {
			ref := func(key string) string { return fmt.Sprintf(`{"name":"creds","namespace":%q,"key":%q}`, ns, key) }
			out["users"]["password-"+suffix] = `{"displayName":"P","groups":["devs"],"passwordRef":` + ref("password") + `}`
			out["ldapconfigs"]["bind-"+suffix] = `{"dialURL":"ldap://127.0.0.1:1","baseDN":"dc=example","bindDN":"cn=admin","bindSecret":` + ref("password") + `}`
			out["ldapconfigs"]["ca-"+suffix] = `{"dialURL":"ldap://127.0.0.1:1","baseDN":"dc=example","tls":true,"tlsCA":` + ref("ca.crt") + `}`
			out["oauthconfigs"]["client-"+suffix] = `{"clientID":"portal","clientSecretRef":` + ref("password") +
				`,"authURL":"` + s.url + `/auth","tokenURL":"` + s.url + `/token","redirectURL":"https://portal.example/auth","scopes":["user"]}`
			out["oidcconfigs"]["client-"+suffix] = oidc + `"clientSecret":` + ref("password") + `}`
			out["oidcconfigs"]["ca-"+suffix] = oidc + `"tlsCA":` + ref("ca.crt") + `}`
			// The endpoints come from discovery, which /strategies reads with the CA.
			out["oidcconfigs"]["discovery-"+suffix] = `{"discoveryURL":"` + s.url + `/discovery","redirectURI":"https://portal.example/auth","clientID":"portal","tlsCA":` + ref("ca.crt") + `}`
		}
		return out
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		seg := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		switch {
		case r.URL.Path == "/token":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		case r.URL.Path == "/discovery":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": s.url, "authorization_endpoint": s.url + "/auth", "token_endpoint": s.url + "/token"})
			return
		case slices.Contains(seg, "secrets"):
			s.mu.Lock()
			s.reads = append(s.reads, r.URL.Path)
			s.mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"creds"},"data":{"password":%q,"ca.crt":%q}}`, b64("s3cret"), b64(ca))
			return
		}
		for plural, specs := range objects() {
			i := slices.Index(seg, plural)
			if i < 0 {
				continue
			}
			k := kinds[plural]
			object := func(name string) string {
				return fmt.Sprintf(`{"apiVersion":%q,"kind":%q,"metadata":{"name":%q,"namespace":"krateo-system"},"spec":%s}`, k[0], k[1], name, specs[name])
			}
			if i == len(seg)-1 {
				var items []string
				for _, name := range slices.Sorted(maps.Keys(specs)) {
					items = append(items, object(name))
				}
				_, _ = fmt.Fprintf(w, `{"apiVersion":%q,"kind":%q,"metadata":{},"items":[%s]}`, k[0], k[1]+"List", strings.Join(items, ","))
				return
			}
			if _, ok := specs[seg[i+1]]; ok {
				_, _ = io.WriteString(w, object(seg[i+1]))
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
	}))
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

// serveSignIns serves every route against s, and returns what they log.
func serveSignIns(t *testing.T, s *signInObjects) (http.Handler, *bytes.Buffer) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	healthy := int32(1)
	all, err := buildRoutes(routeOptions{RestConfig: &rest.Config{Host: s.url}, Generator: &mintCounter{}, PrivateKey: key, KeyID: "k",
		JwtDuration: time.Hour, ServiceAccountAudience: "authn", SelfUsername: "authn", SnowplowURL: "http://127.0.0.1:1",
		Healthy: &healthy, Version: "test", ServiceName: "authn"})
	require.NoError(t, err)
	logs := &bytes.Buffer{}
	return routes.Serve(all, zerolog.New(logs)), logs
}

// The Secret a sign-in object names must be in authn's own namespace. A
// reference to another one, or to none, is refused before the Secret is read.
// The caller learns only that the object can't be used; the log names the field.
func TestSignInObjectsNameSecretsInAuthnsOwnNamespace(t *testing.T) {
	code := func(path string) func(string) *http.Request {
		return func(name string) *http.Request {
			req := httptest.NewRequest(http.MethodGet, path+"?name="+name, nil)
			req.Header.Set("X-Auth-Code", "code")
			req.Header.Set("X-Code-Verifier", "verifier")
			return req
		}
	}
	ldap := func(name string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/ldap/login?name="+name, strings.NewReader(`{"username":"alice","password":"pw"}`))
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	basic := func(name string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/basic/login", nil)
		req.SetBasicAuth(name, "s3cret")
		return req
	}
	for _, tc := range []struct {
		name    string
		prefix  string
		request func(name string) *http.Request
		// own is the answer's cause with a reference to authn's own namespace: it
		// comes after the Secret was read. Empty: the sign-in succeeds.
		own     string
		refused string // the cause with any other reference
		field   string
		object  string // how the log names the object; %s is its name
	}{
		{"User passwordRef", "password-", basic, "", "PasswordSecretMissing", "spec.passwordRef", "the User's "},
		{"LDAPConfig bindSecret", "bind-", ldap, "LDAPUnavailable", "LDAPConfigInvalid", "spec.bindSecret", `LDAPConfig \"%s\": `},
		{"LDAPConfig tlsCA", "ca-", ldap, "LDAPUnavailable", "LDAPConfigInvalid", "spec.tlsCA", `LDAPConfig \"%s\": `},
		{"OAuthConfig clientSecretRef", "client-", code("/oauth/login"), "AuthorizationCodeRejected", "ClientSecretLookupFailed", "spec.clientSecretRef", `OAuthConfig \"%s\": `},
		{"OIDCConfig clientSecret", "client-", code("/oidc/login"), "AuthorizationCodeRejected", "OIDCConfigInvalid", "spec.clientSecret", `OIDCConfig \"%s\": `},
		{"OIDCConfig tlsCA", "ca-", code("/oidc/login"), "AuthorizationCodeRejected", "OIDCConfigInvalid", "spec.tlsCA", `OIDCConfig \"%s\": `},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSignInObjects(t)
			h, logs := serveSignIns(t, s)
			signIn := func(name string) (code int, cause, body string) {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, tc.request(name))
				var st struct {
					Details struct {
						Causes []struct {
							Reason string `json:"reason"`
						} `json:"causes"`
					} `json:"details"`
				}
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st), rec.Body.String())
				if len(st.Details.Causes) > 0 {
					cause = st.Details.Causes[0].Reason
				}
				return rec.Code, cause, rec.Body.String()
			}

			for _, ns := range []string{"other", "empty"} {
				logs.Reset()
				name := tc.prefix + ns
				status, cause, body := signIn(name)
				assert.Equal(t, http.StatusInternalServerError, status, ns)
				assert.Equal(t, tc.refused, cause, ns)
				assert.Empty(t, s.secretReads(), "%s: no Secret is read", ns)

				for _, detail := range []string{"spec.", "namespace", "krateo-system", "team-a"} {
					assert.NotContains(t, body, detail, ns)
				}
				object := tc.object
				if strings.Contains(object, "%s") {
					object = fmt.Sprintf(object, name)
				}
				assert.Contains(t, logs.String(), object+tc.field+`: the Secret must be in authn's own namespace, \"krateo-system\"`, ns)
			}

			// The objects beside them work as ever.
			status, cause, body := signIn(tc.prefix + "own")
			assert.Equal(t, tc.own, cause, body)
			if tc.own == "" {
				assert.Equal(t, http.StatusOK, status, body)
			}
			assert.Equal(t, []string{"/api/v1/namespaces/krateo-system/secrets/creds"}, s.secretReads())
		})
	}
}

// GET /strategies reads one referenced Secret, the CA a discovery document is
// read with. A reference to another namespace costs that entry only, and the
// list isn't called incomplete: waiting doesn't repair an object.
func TestStrategiesWithASecretInAnotherNamespace(t *testing.T) {
	s := newSignInObjects(t)
	h, logs := serveSignIns(t, s)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/strategies", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, rec.Header().Get("X-Strategies-Incomplete"))

	var list []struct{ Kind, Name string }
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list), rec.Body.String())
	var got []string
	for _, e := range list {
		got = append(got, strings.TrimSuffix(e.Kind+" "+e.Name, " "))
	}
	assert.ElementsMatch(t, []string{"basic",
		"ldap bind-own", "ldap bind-other", "ldap bind-empty", "ldap ca-own", "ldap ca-other", "ldap ca-empty",
		"oauth client-own", "oauth client-other", "oauth client-empty",
		"oidc client-own", "oidc client-other", "oidc client-empty", "oidc ca-own", "oidc ca-other", "oidc ca-empty",
		"oidc discovery-own"}, got)
	assert.Equal(t, []string{"/api/v1/namespaces/krateo-system/secrets/creds"}, s.secretReads())
	assert.Contains(t, logs.String(), `OIDCConfig \"discovery-other\": spec.tlsCA: the Secret must be in authn's own namespace`)
}
