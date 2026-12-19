//go:build integration
// +build integration

// Package integration proves the break-glass exchange against a real apiserver
// (kind): the route, the Grant reader, the Secret store and the CSR issuer are
// the real ones. authn runs as a user holding exactly the rights the chart
// grants for it, so a verb the code uses and the chart omits fails here. The
// Grant CRD is a stand-in carrying the fields the exchange reads.
package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes/pam"
	"github.com/krateo-platformops/plumbing/e2e"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
	clusterName = "authn-pam-test"
	credNS      = "krateo-pam-credentials"
	// authnUser is who the route runs as: the rights below are the chart's
	// for it (helm/authn/templates/pam.yaml and clusterrole.yaml), plus the CSR
	// rights authn always holds.
	authnUser = "authn-pam-test-user"
	requester = "alice"
	approver  = "bob"
)

func TestMain(m *testing.M) {
	restore := e2e.PinKubeconfig("authn-pam")
	testenv = env.New()
	testenv.Setup(
		envfuncs.CreateCluster(kind.NewProvider(), clusterName),
		envfuncs.SetupCRDs("testdata", "grants.yaml"),
		e2e.CreateNamespace(credNS),
	).Finish(envfuncs.DestroyCluster(clusterName))
	code := testenv.Run(m)
	restore()
	os.Exit(code)
}

func rules(t *testing.T, ctx context.Context, cs kubernetes.Interface) {
	t.Helper()
	_, err := cs.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "authn-pam-test"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"breakglass.krateo.io"}, Resources: []string{"grants"}, Verbs: []string{"get"}},
			// What authn always holds for the CSR flow (helm/authn/templates/clusterrole.yaml).
			{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests"},
				Verbs: []string{"get", "create", "list", "delete", "watch", "approve", "update"}},
			{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"signers"},
				ResourceNames: []string{"kubernetes.io/kube-apiserver-client"}, Verbs: []string{"approve"}},
			{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests/approval"}, Verbs: []string{"update"}},
		}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = cs.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "authn-pam-test"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "authn-pam-test"},
		Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: "rbac.authorization.k8s.io", Name: authnUser}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = cs.RbacV1().Roles(credNS).Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "authn-pam-exchange"},
		Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "create"}}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = cs.RbacV1().RoleBindings(credNS).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "authn-pam-exchange"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "authn-pam-exchange"},
		Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: "rbac.authorization.k8s.io", Name: authnUser}}}, metav1.CreateOptions{})
	require.NoError(t, err)
}

func TestBreakGlassExchange(t *testing.T) {
	f := features.New("break-glass exchange").
		Assess("the exchange against a real apiserver", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			t.Setenv("POD_NAMESPACE", "krateo-system")
			admin := cfg.Client().RESTConfig()
			cs, err := kubernetes.NewForConfig(admin)
			require.NoError(t, err)
			dyn, err := dynamic.NewForConfig(admin)
			require.NoError(t, err)
			rules(t, ctx, cs)

			// authn, as a user holding only those rights.
			as := rest.CopyConfig(admin)
			as.Impersonate = rest.ImpersonationConfig{UserName: authnUser}
			asCS, err := kubernetes.NewForConfig(as)
			require.NoError(t, err)
			grants, err := pam.NewClusterGrants(as)
			require.NoError(t, err)
			store, err := pam.NewClusterStore(as, credNS)
			require.NoError(t, err)
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			route, err := pam.Route(pam.Options{Grants: grants, Store: store, Issuer: pam.CSRIssuer{Client: asCS},
				PrivateKey: key, KeyID: "k"})
			require.NoError(t, err)
			srv := httptest.NewServer(auditlog.Middleware(route.Handler()))
			defer srv.Close()

			stepUp := func(authAgo time.Duration, groups ...string) string {
				tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{Username: requester, Groups: groups, Duration: 10 * time.Minute,
					KeyID: "k", PrivateKey: key, Principal: jwtutil.PrincipalHuman, AuthTime: time.Now().Add(-authAgo)})
				require.NoError(t, err)
				return tok
			}
			fresh := func() string { return stepUp(time.Minute, userinfo.HumanGroup, userinfo.StepUpGroup(2)) }
			exchange := func(bearer, grant string) (int, map[string]any) {
				req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(url.Values{"grant": {grant}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Authorization", "Bearer "+bearer)
				resp, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				var m map[string]any
				require.NoError(t, json.Unmarshal(b, &m), string(b))
				return resp.StatusCode, m
			}
			cause := func(m map[string]any) string {
				d, ok := m["details"].(map[string]any)
				if !ok {
					return ""
				}
				return d["causes"].([]any)[0].(map[string]any)["reason"].(string)
			}

			gvr := pam.GrantGVR
			mkGrant := func(name string, status map[string]any) *unstructured.Unstructured {
				obj := &unstructured.Unstructured{Object: map[string]any{
					"apiVersion": "breakglass.krateo.io/v1alpha1", "kind": "Grant",
					"metadata": map[string]any{"name": name},
					"spec":     map[string]any{"requester": requester},
				}}
				created, err := dyn.Resource(gvr).Create(ctx, obj, metav1.CreateOptions{})
				require.NoError(t, err)
				created.Object["status"] = status
				updated, err := dyn.Resource(gvr).UpdateStatus(ctx, created, metav1.UpdateOptions{})
				require.NoError(t, err)
				return updated
			}
			active := func(mut func(map[string]any)) map[string]any {
				s := map[string]any{"phase": "Active", "approvedBy": approver, "revokedBy": "",
					"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
				if mut != nil {
					mut(s)
				}
				return s
			}
			setStatus := func(name string, mut func(map[string]any)) {
				g, err := dyn.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				s, _ := g.Object["status"].(map[string]any)
				mut(s)
				_, err = dyn.Resource(gvr).UpdateStatus(ctx, g, metav1.UpdateOptions{})
				require.NoError(t, err)
			}

			t.Run("authn holds exactly the verbs the exchange uses", func(t *testing.T) {
				can := func(verb, resource, ns string) bool {
					r, err := asCS.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authzv1.SelfSubjectAccessReview{
						Spec: authzv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{Verb: verb, Resource: resource, Namespace: ns}}},
						metav1.CreateOptions{})
					require.NoError(t, err)
					return r.Status.Allowed
				}
				assert.True(t, can("get", "secrets", credNS))
				assert.True(t, can("create", "secrets", credNS))
				for _, v := range []string{"update", "patch", "delete", "list", "watch"} {
					assert.False(t, can(v, "secrets", credNS), v)
				}
				assert.False(t, can("get", "secrets", "default"), "in that namespace only")
			})

			t.Run("an approved grant is exchanged; its certificate is the grant's identity", func(t *testing.T) {
				g := mkGrant("g-ok", active(nil))
				code, body := exchange(fresh(), "g-ok")
				require.Equal(t, http.StatusOK, code, body)
				claims, err := jwtutil.ValidateClaimsWithKeySource(jwtutil.NewStaticKeySource(&key.PublicKey), body["access_token"].(string))
				require.NoError(t, err)
				assert.Equal(t, "krateo:pam:user:"+requester, claims.Subject)

				sec, err := cs.CoreV1().Secrets(credNS).Get(ctx, "pam-g-ok", metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, corev1.SecretTypeTLS, sec.Type)
				assert.Equal(t, string(g.GetUID()), sec.Annotations[pam.AnnotationGrantUID])
				block, _ := pem.Decode(sec.Data[corev1.TLSCertKey])
				cert, err := x509.ParseCertificate(block.Bytes)
				require.NoError(t, err)
				assert.Equal(t, "krateo:pam:user:"+requester, cert.Subject.CommonName)
				assert.Equal(t, []string{pam.CertGroup("krateo:pam:", "g-ok", string(g.GetUID()))}, cert.Subject.Organization)
				assert.False(t, cert.NotAfter.After(time.Now().Add(time.Hour)), "never past the grant's expiry: %s", cert.NotAfter)

				// The certificate authenticates as that person and group: a
				// binding of the group gives it, and only it, a right.
				held, err := kubernetes.NewForConfig(&rest.Config{Host: admin.Host,
					TLSClientConfig: rest.TLSClientConfig{CAData: admin.CAData, CertData: sec.Data[corev1.TLSCertKey], KeyData: sec.Data[corev1.TLSPrivateKeyKey]}})
				require.NoError(t, err)
				canList := func() bool {
					r, err := held.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authzv1.SelfSubjectAccessReview{
						Spec: authzv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{Verb: "list", Resource: "namespaces"}}},
						metav1.CreateOptions{})
					require.NoError(t, err)
					return r.Status.Allowed
				}
				assert.False(t, canList(), "no binding yet")
				_, err = cs.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "pam-g-ok"},
					RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "view"},
					Subjects: []rbacv1.Subject{{Kind: "Group", APIGroup: "rbac.authorization.k8s.io", Name: pam.CertGroup("krateo:pam:", "g-ok", string(g.GetUID()))}}}, metav1.CreateOptions{})
				require.NoError(t, err)
				var ok bool
				for i := 0; i < 30 && !ok; i++ {
					if ok = canList(); !ok {
						time.Sleep(time.Second)
					}
				}
				assert.True(t, ok, "the bound group's right reaches the certificate")
			})

			t.Run("a repeat exchange reuses the Secret and never updates it", func(t *testing.T) {
				before, err := cs.CoreV1().Secrets(credNS).Get(ctx, "pam-g-ok", metav1.GetOptions{})
				require.NoError(t, err)
				code, body := exchange(fresh(), "g-ok")
				require.Equal(t, http.StatusOK, code, body)
				after, err := cs.CoreV1().Secrets(credNS).Get(ctx, "pam-g-ok", metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, before.ResourceVersion, after.ResourceVersion, "not written")
				assert.Equal(t, before.Data, after.Data)
			})

			t.Run("a revoked grant whose Secret survives is refused; un-revoked it passes", func(t *testing.T) {
				// The controller is "paused": nobody deletes the Secret.
				setStatus("g-ok", func(s map[string]any) { s["revokedBy"] = approver })
				_, err := cs.CoreV1().Secrets(credNS).Get(ctx, "pam-g-ok", metav1.GetOptions{})
				require.NoError(t, err, "the Secret survives")
				code, body := exchange(fresh(), "g-ok")
				assert.Equal(t, http.StatusForbidden, code, body)
				assert.Equal(t, "grant_revoked", cause(body))

				setStatus("g-ok", func(s map[string]any) { s["revokedBy"] = "" })
				code, body = exchange(fresh(), "g-ok")
				assert.Equal(t, http.StatusOK, code, "control: un-revoked: %v", body)
			})

			t.Run("a grant re-created over a surviving Secret is refused; same UID is reused", func(t *testing.T) {
				require.NoError(t, dyn.Resource(gvr).Delete(ctx, "g-ok", metav1.DeleteOptions{}))
				g2 := mkGrant("g-ok", active(nil))
				code, body := exchange(fresh(), "g-ok")
				assert.Equal(t, http.StatusConflict, code, body)
				assert.Equal(t, "credential_grant_mismatch", cause(body))
				sec, err := cs.CoreV1().Secrets(credNS).Get(ctx, "pam-g-ok", metav1.GetOptions{})
				require.NoError(t, err)
				assert.NotEqual(t, string(g2.GetUID()), sec.Annotations[pam.AnnotationGrantUID], "not overwritten")

				// Control: the controller cleans up (here, the test does); the exchange then issues.
				require.NoError(t, cs.CoreV1().Secrets(credNS).Delete(ctx, "pam-g-ok", metav1.DeleteOptions{}))
				code, body = exchange(fresh(), "g-ok")
				assert.Equal(t, http.StatusOK, code, "control: Secret gone: %v", body)
				sec, err = cs.CoreV1().Secrets(credNS).Get(ctx, "pam-g-ok", metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, string(g2.GetUID()), sec.Annotations[pam.AnnotationGrantUID])
			})

			t.Run("four-eyes and step-up refusals, each with its control", func(t *testing.T) {
				mkGrant("g-self", active(func(s map[string]any) { s["approvedBy"] = requester }))
				mkGrant("g-unapproved", active(func(s map[string]any) { s["approvedBy"] = "" }))
				mkGrant("g-fine", active(nil))
				for _, tc := range []struct {
					name, bearer, grant, want string
					code                      int
				}{
					{"self-approved", fresh(), "g-self", "grant_not_approved", 403},
					{"approver empty", fresh(), "g-unapproved", "grant_not_approved", 403},
					{"no step-up group", stepUp(time.Minute, userinfo.HumanGroup), "g-fine", "stepup_missing", 403},
					{"stale auth_time", stepUp(10*time.Minute, userinfo.HumanGroup, userinfo.StepUpGroup(2)), "g-fine", "stepup_stale", 403},
					{"no such grant", fresh(), "g-nowhere", "grant_not_found", 404},
					{"control: the same person, a fine grant, a fresh step-up", fresh(), "g-fine", "", 200},
				} {
					t.Run(tc.name, func(t *testing.T) {
						start := time.Now()
						code, body := exchange(tc.bearer, tc.grant)
						assert.Equal(t, tc.code, code, body)
						assert.Equal(t, tc.want, cause(body))
						if tc.code != 200 {
							_, err := cs.CoreV1().Secrets(credNS).Get(ctx, "pam-"+tc.grant, metav1.GetOptions{})
							assert.True(t, apierrors.IsNotFound(err), "a refusal stores nothing")
						}
						t.Logf("%s: %s", tc.name, time.Since(start))
					})
				}
			})
			return ctx
		}).Feature()
	testenv.Test(t, f)
}
