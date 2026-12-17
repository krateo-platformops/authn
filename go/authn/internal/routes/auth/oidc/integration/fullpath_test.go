//go:build integration
// +build integration

// Package integration proves, against a real apiserver (kind), that an OIDC
// login whose groups claim holds full-path groups ("/admins", "/team/dev", what
// Keycloak's group mapper sends with full path on) carries them verbatim into
// the issued credential, and that Kubernetes RBAC then tells "/admins" from
// "admins", and that the reserved-prefix guards refuse the full-path form of a
// reserved, system: or platform group. The login route, the generator, the name guard and the credential
// store are the real ones, the OIDCConfig is a real custom resource, and the
// certificate is signed by the apiserver's CSR API. Only the identity provider
// is a stand-in: an httptest token endpoint that returns the ID token.
package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes/auth/oidc"
	"github.com/krateo-platformops/plumbing/e2e"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/e2e-framework/pkg/env"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/envfuncs"
	"sigs.k8s.io/e2e-framework/pkg/features"
	"sigs.k8s.io/e2e-framework/support/kind"
)

var testenv env.Environment

const (
	authnNS     = "krateo-system"
	clusterName = "authn-oidc-groups-test"
	issuer      = "https://idp.example/realms/krateo"
	verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

func TestMain(m *testing.M) {
	restore := e2e.PinKubeconfig("authn-oidc-groups")
	testenv = env.New()
	testenv.Setup(
		envfuncs.CreateCluster(kind.NewProvider(), clusterName),
		envfuncs.SetupCRDs("../../../../../crds", "oidc.authn.krateo.io_oidcconfigs.yaml"),
		e2e.CreateNamespace(authnNS),
		e2e.CreateNamespace("ns-admins"),
		e2e.CreateNamespace("ns-team-dev"),
		e2e.CreateNamespace("ns-bare-admins"),
	).Finish(envfuncs.DestroyCluster(clusterName))
	code := testenv.Run(m)
	restore()
	os.Exit(code)
}

var oidcConfigs = schema.GroupVersionResource{Group: "oidc.authn.krateo.io", Version: "v1alpha1", Resource: "oidcconfigs"}

// idp is the token endpoint: the authorization code names the person, and the
// ID token carries that person's groups exactly as the test lists them.
func idp(t *testing.T, people map[string][]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		who := r.PostForm.Get("code")
		groups, ok := people[who]
		if !ok {
			http.Error(w, "unknown code", http.StatusBadRequest)
			return
		}
		payload, _ := json.Marshal(map[string]any{
			"iss": issuer, "sub": "sub-" + who, "aud": "portal", "exp": time.Now().Add(time.Hour).Unix(),
			"preferred_username": who, "name": who, "email": who + "@example.com", "groups": groups,
		})
		_ = json.NewEncoder(w).Encode(oidc.TokenResponse{AccessToken: "at", IDToken: "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func createConfig(t *testing.T, ctx context.Context, dyn dynamic.Interface, name, tokenURL string, allowed ...string) {
	t.Helper()
	spec := map[string]any{
		"issuer": issuer, "authorizationURL": "https://idp.example/auth", "tokenURL": tokenURL,
		"redirectURI": "https://portal.example/auth", "clientID": "portal",
	}
	if len(allowed) > 0 {
		list := make([]any, 0, len(allowed))
		for _, g := range allowed {
			list = append(list, g)
		}
		spec["allowedGroups"] = list
	}
	_, err := dyn.Resource(oidcConfigs).Namespace(authnNS).Create(ctx, &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "oidc.authn.krateo.io/v1alpha1", "kind": "OIDCConfig",
		"metadata": map[string]any{"name": name, "namespace": authnNS}, "spec": spec,
	}}, metav1.CreateOptions{})
	require.NoError(t, err)
}

func TestFullPathGroupsThroughARealLogin(t *testing.T) {
	f := features.New("full-path OIDC groups").
		Assess("full-path groups flow verbatim and RBAC tells them from bare names", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			t.Setenv("POD_NAMESPACE", authnNS)
			t.Setenv(util.NamespaceEnvVar, authnNS)
			rc := cfg.Client().RESTConfig()
			cs, err := kubernetes.NewForConfig(rc)
			require.NoError(t, err)
			dyn, err := dynamic.NewForConfig(rc)
			require.NoError(t, err)

			// carol's IdP sends full paths; dave's sends bare names; erin's, gina's and hana's
			// send the full-path form of a reserved, a system: and a platform group.
			fake := idp(t, map[string][]string{
				"carol": {"/admins", "/team/dev"},
				"dave":  {"admins", "team/dev"},
				"erin":  {"/admins", "/krateo:pam:x"},
				"gina":  {"/admins", "/system:masters"},
				"hana":  {"/admins", "/krateo:services"},
			})
			createConfig(t, ctx, dyn, "fullpath", fake.URL, "/admins")
			createConfig(t, ctx, dyn, "bare", fake.URL, "admins")
			createConfig(t, ctx, dyn, "open", fake.URL)

			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			gen := config.NewGenerator(rc, config.CAData(base64.StdEncoding.EncodeToString(rc.CAData)), config.KubernetesURL(rc.Host),
				config.CertDuration(time.Hour), config.ReservedGroupPrefixes("krateo:incident-analysis:"))
			audit, _ := auditlogtest.New(t)
			route := oidc.Login(ctx, rc, oidc.LoginOptions{KubeconfigGenerator: gen, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})

			login := func(name, who string) (int, []byte) {
				req := httptest.NewRequest(http.MethodGet, oidc.Path+"?name="+name, nil)
				req.Header.Set("X-Auth-Code", who)
				req.Header.Set("X-Code-Verifier", verifier)
				rec := httptest.NewRecorder()
				route.Handler().ServeHTTP(rec, req)
				return rec.Code, rec.Body.Bytes()
			}
			groupsOf := func(body []byte) []string {
				var out struct {
					AccessToken string `json:"accessToken"`
				}
				require.NoError(t, json.Unmarshal(body, &out), string(body))
				nfo, err := jwtutil.Validate(&key.PublicKey, out.AccessToken)
				require.NoError(t, err)
				return nfo.Groups
			}
			// certOf reads the certificate the apiserver signed for who's session,
			// from the Secret authn stored it in.
			certOf := func(who string) (*x509.Certificate, *rest.Config) {
				sec, err := cs.CoreV1().Secrets(authnNS).Get(ctx, storage.ClientConfigSecretName(who), metav1.GetOptions{})
				require.NoError(t, err)
				crt, err := base64.StdEncoding.DecodeString(string(sec.Data[storage.ClientCertLabel]))
				require.NoError(t, err)
				k, err := base64.StdEncoding.DecodeString(string(sec.Data[storage.ClientKeyLabel]))
				require.NoError(t, err)
				block, _ := pem.Decode(crt)
				require.NotNil(t, block, "a PEM certificate")
				x, err := x509.ParseCertificate(block.Bytes)
				require.NoError(t, err)
				return x, &rest.Config{Host: rc.Host, TLSClientConfig: rest.TLSClientConfig{CAData: rc.CAData, CertData: crt, KeyData: k}}
			}

			// The groups allowedGroups lets through: full path to full path, bare to
			// bare, never across.
			code, body := login("fullpath", "carol")
			require.Equal(t, http.StatusOK, code, string(body))
			assert.Equal(t, []string{"/admins", "/team/dev", userinfo.HumanGroup}, groupsOf(body), "the token's groups, verbatim")
			code, body = login("bare", "dave")
			require.Equal(t, http.StatusOK, code, string(body))
			assert.Equal(t, []string{"admins", "team/dev", userinfo.HumanGroup}, groupsOf(body))

			code, body = login("bare", "carol")
			t.Logf("control: allowedGroups [admins], groups [/admins /team/dev]: %d", code)
			require.Equal(t, http.StatusForbidden, code, string(body))
			assert.Contains(t, string(body), "GroupNotAllowed")
			code, body = login("fullpath", "dave")
			t.Logf("reverse control: allowedGroups [/admins], groups [admins team/dev]: %d", code)
			require.Equal(t, http.StatusForbidden, code, string(body))
			assert.Contains(t, string(body), "GroupNotAllowed")

			// The certificate's O= is the groups as the IdP sent them.
			carolCert, carol := certOf("carol")
			assert.Equal(t, "carol", carolCert.Subject.CommonName)
			assert.ElementsMatch(t, []string{"/admins", "/team/dev", userinfo.HumanGroup}, carolCert.Subject.Organization, "O= carries the full paths verbatim")
			daveCert, dave := certOf("dave")
			assert.ElementsMatch(t, []string{"admins", "team/dev", userinfo.HumanGroup}, daveCert.Subject.Organization)

			// RBAC: one namespace per binding, a Role that reads one ConfigMap.
			bind := func(ns, group string) {
				_, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "probe"}}, metav1.CreateOptions{})
				require.NoError(t, err)
				_, err = cs.RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "cm-reader"},
					Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get"}}}}, metav1.CreateOptions{})
				require.NoError(t, err)
				_, err = cs.RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "b"},
					RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "cm-reader"},
					Subjects: []rbacv1.Subject{{Kind: "Group", APIGroup: "rbac.authorization.k8s.io", Name: group}}}, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			bind("ns-admins", "/admins")
			bind("ns-team-dev", "/team/dev")
			bind("ns-bare-admins", "admins")

			can := func(c *rest.Config, ns string) (bool, error) {
				who, err := kubernetes.NewForConfig(c)
				require.NoError(t, err)
				_, err = who.CoreV1().ConfigMaps(ns).Get(ctx, "probe", metav1.GetOptions{})
				if apierrors.IsForbidden(err) {
					return false, nil
				}
				return err == nil, err
			}
			// Wait for the granting binding to be seen, then read the others.
			var granted bool
			for i := 0; i < 30 && !granted; i++ {
				granted, err = can(carol, "ns-admins")
				require.NoError(t, err)
				if !granted {
					time.Sleep(time.Second)
				}
			}
			require.True(t, granted, "a binding to /admins grants carol, whose group is /admins")

			for _, tc := range []struct {
				who  string
				c    *rest.Config
				ns   string
				want bool
				why  string
			}{
				{"carol", carol, "ns-admins", true, "the binding to /admins grants /admins"},
				{"carol", carol, "ns-team-dev", true, "the binding to /team/dev grants the nested full path"},
				{"carol", carol, "ns-bare-admins", false, "the binding to bare admins does not grant /admins"},
				{"dave", dave, "ns-bare-admins", true, "reverse control: the binding to bare admins grants admins"},
				{"dave", dave, "ns-admins", false, "reverse: the binding to /admins does not grant bare admins"},
				{"dave", dave, "ns-team-dev", false, "reverse: the binding to /team/dev does not grant team/dev"},
			} {
				got, err := can(tc.c, tc.ns)
				require.NoError(t, err, tc.why)
				t.Logf("%s get configmaps -n %s: allowed=%v (%s)", tc.who, tc.ns, got, tc.why)
				assert.Equal(t, tc.want, got, tc.why)
			}

			// The reserved-prefix guards trim one leading slash: the full-path form of a
			// reserved, a system: or a platform group is refused as the bare form is,
			// and nothing is issued (a person who also holds /admins gets no credential).
			for _, tc := range []struct{ who, cause string }{
				{"erin", "ReservedGroupNotAllowed"},
				{"gina", "SystemGroupNotAllowed"},
				{"hana", "PlatformGroupNotAllowed"},
			} {
				code, body = login("open", tc.who)
				t.Logf("%s: %d %s", tc.who, code, body)
				require.Equal(t, http.StatusForbidden, code, string(body))
				assert.Contains(t, string(body), tc.cause, tc.who)
				_, err := cs.CoreV1().Secrets(authnNS).Get(ctx, storage.ClientConfigSecretName(tc.who), metav1.GetOptions{})
				assert.True(t, apierrors.IsNotFound(err), "%s: no credential Secret was written: %v", tc.who, err)
			}
			// Control: the same login without the look-alike group is issued.
			code, body = login("open", "carol")
			require.Equal(t, http.StatusOK, code, string(body))
			return ctx
		}).Feature()
	testenv.Test(t, f)
}
