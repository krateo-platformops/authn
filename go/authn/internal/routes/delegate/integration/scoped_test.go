//go:build integration
// +build integration

// Package integration proves, against a real apiserver (kind), what a
// namespace-scoped delegated token is worth: the credential issued with it is
// authorised by RBAC in the one namespace whose group a RoleBinding names, and
// by nothing else. The route, the generator and the credential store are the
// real ones; the caller authenticates with a real projected ServiceAccount
// token (TokenReview) mapped by a real ServiceAccount CR.
package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes/delegate"
	"github.com/krateo-platformops/plumbing/e2e"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	authv1 "k8s.io/api/authentication/v1"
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
	clusterName = "authn-delegation-test"
	prefix      = "krateo:incident-analysis:"
)

func TestMain(m *testing.M) {
	restore := e2e.PinKubeconfig("authn-delegation")
	testenv = env.New()
	testenv.Setup(
		envfuncs.CreateCluster(kind.NewProvider(), clusterName),
		envfuncs.SetupCRDs("../../../../crds", "serviceaccount.authn.krateo.io_serviceaccounts.yaml"),
		e2e.CreateNamespace(authnNS),
		e2e.CreateNamespace("tenant-a"),
		e2e.CreateNamespace("tenant-b"),
		e2e.CreateNamespace("kube-public-ish"),
	).Finish(envfuncs.DestroyCluster(clusterName))
	code := testenv.Run(m)
	restore()
	os.Exit(code)
}

var mappings = schema.GroupVersionResource{Group: "serviceaccount.authn.krateo.io", Version: "v1alpha1", Resource: "serviceaccounts"}

func mapSA(t *testing.T, ctx context.Context, dyn dynamic.Interface, name string) {
	t.Helper()
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "serviceaccount.authn.krateo.io/v1alpha1", "kind": "ServiceAccount",
		"metadata": map[string]any{"name": name, "namespace": authnNS},
		"spec":     map[string]any{"serviceAccountRef": map[string]any{"name": name, "namespace": authnNS}, "principal": "controller"},
	}}
	_, err := dyn.Resource(mappings).Namespace(authnNS).Create(ctx, obj, metav1.CreateOptions{})
	require.NoError(t, err)
}

func projected(t *testing.T, ctx context.Context, cs kubernetes.Interface, name string) string {
	t.Helper()
	_, err := cs.CoreV1().ServiceAccounts(authnNS).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{})
	require.NoError(t, err)
	exp := int64(3600)
	tr, err := cs.CoreV1().ServiceAccounts(authnNS).CreateToken(ctx, name,
		&authv1.TokenRequest{Spec: authv1.TokenRequestSpec{Audiences: []string{"authn"}, ExpirationSeconds: &exp}}, metav1.CreateOptions{})
	require.NoError(t, err)
	return tr.Status.Token
}

func TestNamespaceScopedDelegation(t *testing.T) {
	f := features.New("namespace-scoped delegation").
		Assess("a scoped token is authorised only where a RoleBinding names its group", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			t.Setenv("POD_NAMESPACE", authnNS)
			t.Setenv(util.NamespaceEnvVar, authnNS)
			rc := cfg.Client().RESTConfig()
			cs, err := kubernetes.NewForConfig(rc)
			require.NoError(t, err)
			dyn, err := dynamic.NewForConfig(rc)
			require.NoError(t, err)

			// The callers: the one the policy names, and one it doesn't.
			mapSA(t, ctx, dyn, "alert-provider")
			mapSA(t, ctx, dyn, "intruder")
			callerToken := projected(t, ctx, cs, "alert-provider")
			intruderToken := projected(t, ctx, cs, "intruder")

			for _, ns := range []string{"tenant-a", "tenant-b"} {
				_, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "probe"}}, metav1.CreateOptions{})
				require.NoError(t, err)
			}

			policies, err := delegate.ParsePolicies([]byte(`{"reservedPrefixes":["` + prefix + `"],"policies":[{"name":"incident-analysis",
				"callers":{"usernames":["alert-provider"]},"audience":"krateo-incident-analysis","groupPrefix":"` + prefix + `","namespaces":["tenant-.*"],"ttl":"30m"}]}`))
			require.NoError(t, err)
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			gen := config.NewGenerator(rc, config.CAData(base64.StdEncoding.EncodeToString(rc.CAData)), config.KubernetesURL(rc.Host),
				config.CertDuration(time.Hour), config.ReservedGroupPrefixes(policies.Prefixes()...))
			srv := httptest.NewServer(delegate.Route(rc, delegate.Options{PrivateKey: key, KeyID: "k", Generator: gen, Policies: policies}).Handler())
			defer srv.Close()

			ask := func(bearer, policy, ns string) (*http.Response, []byte) {
				form := url.Values{"grant_type": {delegate.GrantType}, "policy": {policy}, "namespace": {ns}}
				req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Authorization", "Bearer "+bearer)
				resp, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp, b
			}

			// PLANTED CONTROL (i): a caller the policy doesn't name is refused.
			resp, body := ask(intruderToken, "incident-analysis", "tenant-a")
			t.Logf("control (i), a caller not in the policy: %d %s", resp.StatusCode, body)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			assert.Contains(t, string(body), "PolicyNotAllowed")
			// Namespaces: not allowed, and not existing.
			resp, body = ask(callerToken, "incident-analysis", "kube-public-ish")
			require.Equal(t, http.StatusForbidden, resp.StatusCode, string(body))
			assert.Contains(t, string(body), "NamespaceNotAllowed")
			notAllowedBody := string(body)
			resp, body = ask(callerToken, "incident-analysis", "tenant-nowhere")
			require.Equal(t, http.StatusForbidden, resp.StatusCode, string(body))
			assert.Equal(t, notAllowedBody, string(body), "a missing namespace is answered exactly as a disallowed one")

			// The grant.
			resp, body = ask(callerToken, "incident-analysis", "tenant-a")
			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			var out struct {
				AccessToken string `json:"access_token"`
				ExpiresIn   int64  `json:"expires_in"`
			}
			require.NoError(t, json.Unmarshal(body, &out))
			nfo, err := jwtutil.Validate(&key.PublicKey, out.AccessToken)
			require.NoError(t, err)
			assert.Equal(t, userinfo.ScopedUsername("incident-analysis", "tenant-a"), nfo.Username)
			assert.Equal(t, []string{prefix + "tenant-a", userinfo.DelegatedGroup}, nfo.Groups, "one group, and authn's delegated marker")
			require.NotNil(t, nfo.Act)
			assert.Equal(t, "alert-provider", nfo.Act.Sub)
			assert.LessOrEqual(t, out.ExpiresIn, int64(1800))
			claims, err := jwtutil.ValidateClaimsWithKeySource(jwtutil.NewStaticKeySource(&key.PublicKey), out.AccessToken)
			require.NoError(t, err)
			aud, err := claims.GetAudience()
			require.NoError(t, err)
			assert.Equal(t, []string{"krateo-incident-analysis"}, []string(aud), "the policy's audience")

			// The credential issued with it, as snowplow reads it.
			sec, err := cs.CoreV1().Secrets(authnNS).Get(ctx, endpoints.DelegatedSecretName(nfo.Username, nfo.Act.Sub, nfo.Groups), metav1.GetOptions{})
			require.NoError(t, err)
			crt, err := base64.StdEncoding.DecodeString(string(sec.Data[storage.ClientCertLabel]))
			require.NoError(t, err)
			k, err := base64.StdEncoding.DecodeString(string(sec.Data[storage.ClientKeyLabel]))
			require.NoError(t, err)
			scoped, err := kubernetes.NewForConfig(&rest.Config{Host: rc.Host,
				TLSClientConfig: rest.TLSClientConfig{CAData: rc.CAData, CertData: crt, KeyData: k}})
			require.NoError(t, err)

			get := func(ns string) error {
				_, err := scoped.CoreV1().ConfigMaps(ns).Get(ctx, "probe", metav1.GetOptions{})
				return err
			}
			// No RoleBinding yet: nothing is allowed anywhere.
			require.True(t, apierrors.IsForbidden(get("tenant-a")), "no binding: forbidden in tenant-a")
			require.True(t, apierrors.IsForbidden(get("tenant-b")))

			// A RoleBinding in tenant-a for the group, and only there.
			_, err = cs.RbacV1().Roles("tenant-a").Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "cm-reader"},
				Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get"}}}}, metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = cs.RbacV1().RoleBindings("tenant-a").Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "ia"},
				RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "cm-reader"},
				Subjects: []rbacv1.Subject{{Kind: "Group", APIGroup: "rbac.authorization.k8s.io", Name: prefix + "tenant-a"}}}, metav1.CreateOptions{})
			require.NoError(t, err)

			var allowed error
			for i := 0; i < 30; i++ { // RBAC propagates in moments
				if allowed = get("tenant-a"); allowed == nil {
					break
				}
				time.Sleep(time.Second)
			}
			t.Logf("get configmaps -n tenant-a with the binding: err=%v", allowed)
			require.NoError(t, allowed, "the bound group may get configmaps in tenant-a")
			errB := get("tenant-b")
			t.Logf("get configmaps -n tenant-b with the same token: %v", errB)
			require.True(t, apierrors.IsForbidden(errB), "the same token is forbidden in tenant-b")

			// An admission policy selects the delegated marker: the apiserver
			// shows the marker in request.userInfo.groups, as the certificate's O.
			// The same RoleBinding grants create; only the policy refuses it.
			_, err = cs.RbacV1().Roles("tenant-a").Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "cm-writer"},
				Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"create"}}}}, metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = cs.RbacV1().RoleBindings("tenant-a").Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "ia-writer"},
				RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "cm-writer"},
				Subjects: []rbacv1.Subject{{Kind: "Group", APIGroup: "rbac.authorization.k8s.io", Name: prefix + "tenant-a"}}}, metav1.CreateOptions{})
			require.NoError(t, err)
			deny := func(name, group string) {
				expr := "!request.userInfo.groups.exists(g, g == '" + group + "')"
				_, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, &admissionv1.ValidatingAdmissionPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: name},
					Spec: admissionv1.ValidatingAdmissionPolicySpec{
						FailurePolicy: ptr(admissionv1.Fail),
						MatchConstraints: &admissionv1.MatchResources{ResourceRules: []admissionv1.NamedRuleWithOperations{{
							RuleWithOperations: admissionv1.RuleWithOperations{
								Operations: []admissionv1.OperationType{admissionv1.Create},
								Rule:       admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"configmaps"}}}}}},
						Validations: []admissionv1.Validation{{Expression: expr, Message: name + " refused the request"}},
					}}, metav1.CreateOptions{})
				require.NoError(t, err)
				_, err = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, &admissionv1.ValidatingAdmissionPolicyBinding{
					ObjectMeta: metav1.ObjectMeta{Name: name},
					Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
						PolicyName:        name,
						ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
						MatchResources: &admissionv1.MatchResources{NamespaceSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"kubernetes.io/metadata.name": "tenant-a"}}},
					}}, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			deny("no-delegated", userinfo.DelegatedGroup)
			create := func(c kubernetes.Interface, name string) error {
				_, err := c.CoreV1().ConfigMaps("tenant-a").Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{})
				return err
			}
			var refused error
			for i := 0; i < 30; i++ { // the policy is compiled and bound in moments
				if refused = create(scoped, "from-delegated-"+strconv.Itoa(i)); refused != nil {
					break
				}
				time.Sleep(time.Second)
			}
			t.Logf("create configmap -n tenant-a by the delegated credential, under a policy on the marker: %v", refused)
			require.Error(t, refused)
			assert.True(t, apierrors.IsInvalid(refused) || apierrors.IsForbidden(refused), "refused by the policy: %v", refused)
			assert.Contains(t, refused.Error(), "no-delegated refused the request", "the policy selected the marker, not RBAC")
			require.NoError(t, create(cs, "from-admin"), "control: the same policy lets a request without the marker through")

			// PLANTED CONTROL (ii): an OIDC login whose upstream groups include the group is refused.
			up := userinfo.NewDefaultUser("mallory", "id", []string{"devs", prefix + "tenant-a"}, nil)
			up.Subject = userinfo.Subject{Issuer: "https://idp.example", ID: "m"}
			_, err = gen.Generate(storage.StrategyOIDC, userinfo.NewHumanUser(up))
			t.Logf("control (ii), an OIDC login asserting the group: %v", err)
			require.Error(t, err)
			assert.Equal(t, config.RefusalPlatformGroup, config.RefusalOf(err))
			return ctx
		}).Feature()
	testenv.Test(t, f)
}

func ptr[T any](v T) *T { return &v }
