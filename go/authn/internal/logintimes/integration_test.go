//go:build integration
// +build integration

package logintimes

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/krateo-platformops/plumbing/e2e"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/e2e-framework/pkg/env"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/envfuncs"
	"sigs.k8s.io/e2e-framework/pkg/features"
	"sigs.k8s.io/e2e-framework/support/kind"
)

var (
	testenv     env.Environment
	clusterName = "authn-logintimes-test" // a name only this suite uses: it destroys the cluster
)

const loginsNS = "logins"

func TestMain(m *testing.M) {
	restore := e2e.PinKubeconfig("authn-logintimes")
	testenv = env.New()
	testenv.Setup(
		envfuncs.CreateCluster(kind.NewProvider(), clusterName),
		e2e.CreateNamespace(loginsNS),
	).Finish(
		envfuncs.DestroyCluster(clusterName),
	)
	code := testenv.Run(m)
	restore()
	os.Exit(code)
}

func as(rc *rest.Config, user string) kubernetes.Interface {
	c := rest.CopyConfig(rc)
	c.Impersonate = rest.ImpersonationConfig{UserName: user}
	return kubernetes.NewForConfigOrDie(c)
}

// Against a real apiserver: authn, holding only its chart Role (AuthnRules) in the
// namespace, records two people's sign-ins; each person reads their own times and
// nothing else, cannot write them; deleting a person's RoleBinding with
// foreground propagation removes their ConfigMap and Role; the other person is
// untouched; the next sign-in makes it all again.
func TestAgainstARealAPIServer(t *testing.T) {
	f := features.New("sign-in times").Assess("the whole flow", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
		rc := cfg.Client().RESTConfig()
		admin := kubernetes.NewForConfigOrDie(rc)

		// authn's identity: exactly the chart's Role in the namespace, nothing else.
		_, err := admin.RbacV1().Roles(loginsNS).Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: "authn-login-times"}, Rules: AuthnRules()}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = admin.RbacV1().RoleBindings(loginsNS).Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "authn-login-times"},
			Subjects:   []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "authn-test"}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "authn-login-times"}}, metav1.CreateOptions{})
		require.NoError(t, err)

		rec := &Recorder{Client: as(rc, "authn-test"), Namespace: loginsNS}
		// RBAC changes take a moment to be seen by the authorizer.
		var last error
		require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 30*time.Second, true, func(ctx context.Context) (bool, error) {
			last = rec.Record(ctx, "alice.smith", "oidc|idp|a")
			return last == nil, nil
		}), "authn, with only its chart Role, can record a sign-in: %v", last)
		require.NoError(t, rec.Record(ctx, "alice.smith", "oidc|idp|a"))
		require.NoError(t, rec.Record(ctx, "bob", "oidc|idp|b"))

		aName, bName := Name("alice.smith"), Name("bob")
		alice := as(rc, "alice.smith")
		require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 30*time.Second, true, func(ctx context.Context) (bool, error) {
			_, err := alice.CoreV1().ConfigMaps(loginsNS).Get(ctx, aName, metav1.GetOptions{})
			return err == nil, nil
		}), "the person reads their own times")
		cm, _ := alice.CoreV1().ConfigMaps(loginsNS).Get(ctx, aName, metav1.GetOptions{})
		assert.NotEmpty(t, cm.Data[KeyLast])
		assert.NotEmpty(t, cm.Data[KeyPrevious], "the second sign-in rolled lastLogin into previousLogin")

		// ... and can do nothing else.
		cm.Data[KeyLast] = "2000-01-01T00:00:00Z"
		_, err = alice.CoreV1().ConfigMaps(loginsNS).Update(ctx, cm, metav1.UpdateOptions{})
		assert.True(t, apierrors.IsForbidden(err), "update: %v", err)
		_, err = alice.CoreV1().ConfigMaps(loginsNS).Patch(ctx, aName, "application/merge-patch+json", []byte(`{"data":{"lastLogin":"x"}}`), metav1.PatchOptions{})
		assert.True(t, apierrors.IsForbidden(err), "patch: %v", err)
		assert.True(t, apierrors.IsForbidden(alice.CoreV1().ConfigMaps(loginsNS).Delete(ctx, aName, metav1.DeleteOptions{})), "delete")
		_, err = alice.CoreV1().ConfigMaps(loginsNS).List(ctx, metav1.ListOptions{})
		assert.True(t, apierrors.IsForbidden(err), "list: %v", err)
		_, err = alice.CoreV1().ConfigMaps(loginsNS).Get(ctx, bName, metav1.GetOptions{})
		assert.True(t, apierrors.IsForbidden(err), "another person's: %v", err)
		_, err = alice.CoreV1().Secrets(loginsNS).Get(ctx, aName, metav1.GetOptions{})
		assert.True(t, apierrors.IsForbidden(err), "a Secret: %v", err)
		_, err = alice.RbacV1().Roles(loginsNS).Get(ctx, aName, metav1.GetOptions{})
		assert.True(t, apierrors.IsForbidden(err), "the Role: %v", err)

		// authn itself can delete nothing and list nothing here.
		authn := as(rc, "authn-test")
		assert.True(t, apierrors.IsForbidden(authn.CoreV1().ConfigMaps(loginsNS).Delete(ctx, aName, metav1.DeleteOptions{})))
		_, err = authn.CoreV1().ConfigMaps(loginsNS).List(ctx, metav1.ListOptions{})
		assert.True(t, apierrors.IsForbidden(err))
		_, err = authn.CoreV1().Secrets(loginsNS).List(ctx, metav1.ListOptions{})
		assert.True(t, apierrors.IsForbidden(err))

		// Leaver flow: identity lifecycle deletes the RoleBinding, foreground.
		fg := metav1.DeletePropagationForeground
		require.NoError(t, admin.RbacV1().RoleBindings(loginsNS).Delete(ctx, aName, metav1.DeleteOptions{PropagationPolicy: &fg}))
		require.NoError(t, wait.PollUntilContextTimeout(ctx, time.Second, 60*time.Second, true, func(ctx context.Context) (bool, error) {
			_, e1 := admin.CoreV1().ConfigMaps(loginsNS).Get(ctx, aName, metav1.GetOptions{})
			_, e2 := admin.RbacV1().Roles(loginsNS).Get(ctx, aName, metav1.GetOptions{})
			_, e3 := admin.RbacV1().RoleBindings(loginsNS).Get(ctx, aName, metav1.GetOptions{})
			return apierrors.IsNotFound(e1) && apierrors.IsNotFound(e2) && apierrors.IsNotFound(e3), nil
		}), "the ConfigMap and the Role go with the RoleBinding")
		_, err = admin.CoreV1().ConfigMaps(loginsNS).Get(ctx, bName, metav1.GetOptions{})
		assert.NoError(t, err, "another person's is untouched")

		// A later sign-in starts afresh.
		require.NoError(t, rec.Record(ctx, "alice.smith", "oidc|idp|a2"))
		cm, err = admin.CoreV1().ConfigMaps(loginsNS).Get(ctx, aName, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, "", cm.Data[KeyPrevious])
		return ctx
	}).Feature()
	testenv.Test(t, f)
}
