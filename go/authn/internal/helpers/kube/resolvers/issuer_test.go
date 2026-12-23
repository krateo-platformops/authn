package resolvers

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"k8s.io/client-go/rest"
)

// An issuer is configured when a config signs people in from it, and it can't
// be told when a config that could be the issuer's can't be read or discovered.
func TestIssuerConfigured(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/down") {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `{"issuer":"https://discovered","jwks_uri":"https://discovered/keys"}`)
	}))
	defer idp.Close()
	private := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"issuer":"https://private"}`)
	}))
	defer private.Close()
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: private.Certificate().Raw}))
	explicit := `{"metadata":{"name":"a"},"spec":{"issuer":"https://explicit","discoveryURL":"` + idp.URL + `/down"}}`
	discovered := `{"metadata":{"name":"b"},"spec":{"discoveryURL":"` + idp.URL + `/up"}}`
	down := `{"metadata":{"name":"c"},"spec":{"discoveryURL":"` + idp.URL + `/down"}}`
	privateCA := `{"metadata":{"name":"e"},"spec":{"discoveryURL":"` + private.URL + `","tlsCA":{"name":"idp-ca","namespace":"krateo-system","key":"ca.crt"}}}`
	noCA := `{"metadata":{"name":"f"},"spec":{"discoveryURL":"` + private.URL + `"}}`
	none := `{"metadata":{"name":"d"},"spec":{}}`

	for _, tc := range []struct {
		name     string
		strategy storage.Strategy
		issuer   string
		configs  []string
		broken   bool
		want     bool
		err      bool
	}{
		{name: "oidc, spec.issuer, without asking the provider", strategy: "oidc", issuer: "https://explicit", configs: []string{explicit}, want: true},
		{name: "oidc, the discovered issuer", strategy: "oidc", issuer: "https://discovered", configs: []string{none, explicit, discovered}, want: true},
		{name: "oidc, another issuer", strategy: "oidc", issuer: "https://old", configs: []string{none, explicit, discovered}},
		{name: "oidc, a trailing slash is another issuer", strategy: "oidc", issuer: "https://explicit/", configs: []string{explicit}},
		{name: "oidc, no config", strategy: "oidc", issuer: "https://explicit"},
		{name: "oidc, found although another provider is down", strategy: "oidc", issuer: "https://discovered", configs: []string{down, discovered}, want: true},
		{name: "oidc, not found while a provider is down", strategy: "oidc", issuer: "https://old", configs: []string{down, discovered}, err: true},
		{name: "oidc, a provider with a private CA", strategy: "oidc", issuer: "https://private", configs: []string{privateCA}, want: true},
		{name: "oidc, a private CA that no config names", strategy: "oidc", issuer: "https://private", configs: []string{noCA}, err: true},
		{name: "oidc, the configs can't be read", strategy: "oidc", issuer: "https://explicit", broken: true, err: true},
		{name: "ldap", strategy: "ldap", issuer: "corp", want: true},
		{name: "ldap, no such config", strategy: "ldap", issuer: "old"},
		{name: "ldap, not a config's name", strategy: "ldap", issuer: "https://corp/x", broken: true},
		{name: "ldap, the config can't be read", strategy: "ldap", issuer: "corp", broken: true, err: true},
		{name: "oauth", strategy: "oauth", issuer: "corp", want: true},
		{name: "oauth, no such config", strategy: "oauth", issuer: "old"},
		{name: "a strategy with no identity source", strategy: "basic", issuer: "krateo-system"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch p := req.URL.Path; {
				case tc.broken:
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"InternalError","code":500}`)
				case strings.HasSuffix(p, "/namespaces/krateo-system/oidcconfigs"):
					fmt.Fprintf(w, `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","items":[%s]}`, strings.Join(tc.configs, ","))
				case strings.HasSuffix(p, "/namespaces/krateo-system/secrets/idp-ca"):
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"idp-ca"},"data":{"ca.crt":%q}}`, ca)
				case strings.HasSuffix(p, "/namespaces/krateo-system/ldapconfigs/corp"):
					fmt.Fprint(w, `{"apiVersion":"ldap.authn.krateo.io/v1alpha1","kind":"LDAPConfig","metadata":{"name":"corp"}}`)
				case strings.HasSuffix(p, "/namespaces/krateo-system/oauthconfigs/corp"):
					fmt.Fprint(w, `{"apiVersion":"oauth.authn.krateo.io/v1alpha1","kind":"OAuthConfig","metadata":{"name":"corp"}}`)
				default:
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
				}
			}))
			defer api.Close()
			got, err := NewIssuerResolver(&rest.Config{Host: api.URL}).Configured(t.Context(), tc.strategy, tc.issuer)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.err, err != nil, "%v", err)
		})
	}
}
