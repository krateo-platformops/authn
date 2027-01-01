//go:build integration
// +build integration

package crdvalidation

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/features"
	"sigs.k8s.io/yaml"
)

var peopleRes = schema.GroupVersionResource{Group: "person.authn.krateo.io", Version: "v1alpha1", Resource: "people"}

func person(name, username string, status map[string]any) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": "person.authn.krateo.io/v1alpha1",
		"kind":       "Person",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec":       map[string]any{"username": username},
	}
	if status != nil {
		obj["status"] = status
	}
	return &unstructured.Unstructured{Object: obj}
}

// The Person kind against a real apiserver: spec.username is required, 1 to
// 1024 characters and immutable (a CEL rule); status.state is one of three; the
// status is a field of the object and not a subresource, so one update writes
// the labels and the status together.
func TestPersonValidation(t *testing.T) {
	f := features.New("Person").
		Assess("valid and invalid", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			dyn, err := dynamic.NewForConfig(cfg.Client().RESTConfig())
			require.NoError(t, err)
			client := dyn.Resource(peopleRes).Namespace(namespace)
			create := func(o *unstructured.Unstructured) error {
				_, err := client.Create(ctx, o, metav1.CreateOptions{})
				return err
			}
			require.NoError(t, create(person("p-bare", "alice", nil)), "no status yet")
			for i, state := range []string{"Reserved", "Active", "Blocked"} {
				require.NoError(t, create(person("p-"+strings.ToLower(state), "user"+state, map[string]any{
					"state": state, "strategy": "oidc", "principal": "human",
					"credentialUntil": "2026-12-23T11:00:00Z", "stepUpUntil": "2026-12-23T11:05:00Z", "validAfter": "2026-12-23T10:00:00Z",
				})), "state %d %s", i, state)
			}

			// issuedGroups: at most 256 groups of at most 256 characters.
			groupsOf := func(n, length int) []any {
				out := make([]any, n)
				for i := range out {
					out[i] = strings.Repeat("g", length)
				}
				return out
			}
			require.NoError(t, create(person("p-groups", "gina", map[string]any{"state": "Active", "issuedGroups": groupsOf(256, 256)})), "the bounds themselves")
			require.Error(t, create(person("p-toomany", "gus", map[string]any{"state": "Active", "issuedGroups": groupsOf(257, 1)})), "257 groups")
			require.Error(t, create(person("p-toolong", "gwen", map[string]any{"state": "Active", "issuedGroups": groupsOf(1, 257)})), "a 257-character group")

			// None and not known are two different things, also once stored.
			require.NoError(t, create(person("p-nogroup", "gil", map[string]any{"state": "Active", "issuedGroups": []any{}})), "no group")
			require.NoError(t, create(person("p-cut", "gwyn", map[string]any{"state": "Active", "issuedGroups": []any{"devs"}, "issuedGroupsIncomplete": true})))
			for name, want := range map[string]map[string]any{
				"p-active":  {},
				"p-nogroup": {"issuedGroups": []any{}},
				"p-cut":     {"issuedGroups": []any{"devs"}, "issuedGroupsIncomplete": true},
			} {
				stored, err := client.Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				got := map[string]any{}
				for _, field := range []string{"issuedGroups", "issuedGroupsIncomplete"} {
					if v, found, _ := unstructured.NestedFieldNoCopy(stored.Object, "status", field); found {
						got[field] = v
					}
				}
				require.Equal(t, want, got, name)
			}

			// account: both parts, bounded.
			account := func(name string, a map[string]any) error {
				return create(person(name, "u-"+name, map[string]any{"state": "Active", "account": a}))
			}
			require.NoError(t, account("p-account", map[string]any{"issuer": strings.Repeat("i", 1024), "id": strings.Repeat("d", 255)}), "the bounds themselves")
			require.Error(t, account("p-noid", map[string]any{"issuer": "https://idp"}), "no id")
			require.Error(t, account("p-noissuer", map[string]any{"id": "1"}), "no issuer")
			require.Error(t, account("p-emptyid", map[string]any{"issuer": "https://idp", "id": ""}), "an empty id")
			require.Error(t, account("p-longid", map[string]any{"issuer": "https://idp", "id": strings.Repeat("d", 256)}), "a 256-character id")

			// ownerHash: a SHA-256 in lowercase hex.
			owner := func(name, hash string) error {
				return create(person(name, "u-"+name, map[string]any{"state": "Active", "ownerHash": hash}))
			}
			require.NoError(t, owner("p-owner", strings.Repeat("0a", 32)))
			require.Error(t, owner("p-owner-upper", strings.Repeat("0A", 32)))
			require.Error(t, owner("p-owner-short", strings.Repeat("a", 63)))
			require.Error(t, owner("p-owner-long", strings.Repeat("a", 65)))
			require.Error(t, owner("p-owner-empty", ""))

			noUsername := person("p-nouser", "x", nil)
			unstructured.RemoveNestedField(noUsername.Object, "spec", "username")
			require.Error(t, create(noUsername), "spec.username is required")
			require.Error(t, create(person("p-empty", "", nil)), "an empty username")
			require.Error(t, create(person("p-long", strings.Repeat("a", 1025), nil)), "1025 characters")
			require.NoError(t, create(person("p-1024", strings.Repeat("a", 1024), nil)), "1024 characters")
			require.Error(t, create(person("p-unknown", "bob", map[string]any{"state": "Unknown"})), "only three states")
			require.Error(t, create(person("p-nostate", "bob", map[string]any{"strategy": "oidc"})), "a status that has no state")

			// Immutable.
			got, err := client.Get(ctx, "p-bare", metav1.GetOptions{})
			require.NoError(t, err)
			require.NoError(t, unstructured.SetNestedField(got.Object, "mallory", "spec", "username"))
			_, err = client.Update(ctx, got, metav1.UpdateOptions{})
			require.Error(t, err, "spec.username never changes")
			assert.Contains(t, err.Error(), "immutable")

			// The status is a field of the object: one update writes the status
			// and the labels, and there is no status subresource.
			got, err = client.Get(ctx, "p-bare", metav1.GetOptions{})
			require.NoError(t, err)
			require.NoError(t, unstructured.SetNestedField(got.Object, map[string]any{"state": "Active"}, "status"))
			got.SetLabels(map[string]string{"authn.krateo.io/state": "Active"})
			updated, err := client.Update(ctx, got, metav1.UpdateOptions{})
			require.NoError(t, err)
			state, _, _ := unstructured.NestedString(updated.Object, "status", "state")
			assert.Equal(t, "Active", state)
			assert.Equal(t, "Active", updated.GetLabels()["authn.krateo.io/state"])
			_, err = client.UpdateStatus(ctx, updated, metav1.UpdateOptions{})
			assert.True(t, apierrors.IsNotFound(err), "there is no status subresource: %v", err)
			return ctx
		}).Feature()
	testenv.Test(t, f)
}

// applyYAML creates every object of a rendered manifest, namespaced or not. A
// namespaced one that names no namespace goes to ns, as helm does it.
func applyYAML(ctx context.Context, t *testing.T, rc *rest.Config, ns, manifest string) {
	t.Helper()
	disco, err := discovery.NewDiscoveryClientForConfig(rc)
	require.NoError(t, err)
	groups, err := restmapper.GetAPIGroupResources(disco)
	require.NoError(t, err)
	mapper := restmapper.NewDiscoveryRESTMapper(groups)
	dyn, err := dynamic.NewForConfig(rc)
	require.NoError(t, err)
	for _, doc := range strings.Split(manifest, "\n---\n") {
		var obj map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(doc), &obj), doc)
		if len(obj) == 0 {
			continue
		}
		u := &unstructured.Unstructured{Object: obj}
		gvk := u.GroupVersionKind()
		m, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
		require.NoError(t, err, "%s", gvk)
		var ri dynamic.ResourceInterface = dyn.Resource(m.Resource)
		if m.Scope.Name() == "namespace" {
			if u.GetNamespace() == "" {
				u.SetNamespace(ns)
			}
			ri = dyn.Resource(m.Resource).Namespace(u.GetNamespace())
		}
		_, err = ri.Create(ctx, u, metav1.CreateOptions{})
		require.NoError(t, err, "%s %s", gvk.Kind, u.GetName())
	}
}

// renderChart renders authn's chart as release authn in ns.
func renderChart(t *testing.T, ns string, args ...string) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	require.NoError(t, err, "helm is needed to render the chart")
	dst := filepath.Join(t.TempDir(), "authn")
	require.NoError(t, exec.Command("cp", "-R", filepath.Join("..", "..", "..", "..", "helm", "authn"), dst).Run())
	chartYAML, err := os.ReadFile(filepath.Join(dst, "Chart.yaml"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dst, "Chart.yaml"),
		[]byte(strings.NewReplacer("CHART_VERSION", "0.0.0", "APP_VERSION", "0.0.0").Replace(string(chartYAML))), 0o644))
	out, err := exec.Command(helm, append([]string{"template", "authn", dst, "--namespace", ns, "--kube-version", "1.32.0"}, args...)...).CombinedOutput()
	require.NoError(t, err, string(out))
	return string(out)
}

// The chart's people.yaml on a real apiserver: authn's ServiceAccount creates
// and updates Person objects and deletes a Reserved one only; anybody else's
// create or update, a cluster administrator's included, is refused by the
// admission policy; a delete by anybody else is left to RBAC; and the reader
// Role reads and writes nothing.
func TestPersonRoleAndPolicy(t *testing.T) {
	f := features.New("people role and admission policy").
		Assess("who may write", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			const peopleNS, authnNS = "people-policy", "authn-system"
			admin := cfg.Client().RESTConfig()
			applyYAML(ctx, t, admin, authnNS, renderChart(t, authnNS, "--show-only", "templates/people.yaml", "--set", "people.namespace="+peopleNS))

			as := func(user string) dynamic.ResourceInterface {
				rc := rest.CopyConfig(admin)
				rc.Impersonate = rest.ImpersonationConfig{UserName: user}
				dyn, err := dynamic.NewForConfig(rc)
				require.NoError(t, err)
				return dyn.Resource(peopleRes).Namespace(peopleNS)
			}
			authn := as("system:serviceaccount:" + authnNS + ":authn")
			obj := func(name, state string) *unstructured.Unstructured {
				o := person(name, "u-"+name, map[string]any{"state": state})
				o.SetNamespace(peopleNS)
				return o
			}

			// A user with every right on people by RBAC: only the policy stops them.
			applyYAML(ctx, t, admin, authnNS, `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: everything, namespace: `+peopleNS+`}
rules: [{apiGroups: ["person.authn.krateo.io"], resources: ["people"], verbs: ["*"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: mallory, namespace: `+peopleNS+`}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: everything}
subjects: [{kind: User, name: mallory, apiGroup: rbac.authorization.k8s.io}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: reader, namespace: `+peopleNS+`}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: authn-people-reader}
subjects: [{kind: User, name: reader, apiGroup: rbac.authorization.k8s.io}]`)

			// The policy takes a moment to be enforced.
			deadline := time.Now().Add(90 * time.Second)
			for {
				_, err := as("mallory").Create(ctx, obj("probe", "Active"), metav1.CreateOptions{})
				if err != nil {
					require.True(t, apierrors.IsInvalid(err) || apierrors.IsForbidden(err), "%v", err)
					assert.Contains(t, err.Error(), "authn only")
					break
				}
				_ = as("mallory").Delete(ctx, "probe", metav1.DeleteOptions{})
				require.True(t, time.Now().Before(deadline), "the admission policy is not enforced after 90s")
				time.Sleep(2 * time.Second)
			}

			// authn: create, update, read, list.
			created, err := authn.Create(ctx, obj("r1", "Reserved"), metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = authn.Create(ctx, obj("a1", "Active"), metav1.CreateOptions{})
			require.NoError(t, err)
			created.Object["status"] = map[string]any{"state": "Reserved", "strategy": "oidc"}
			_, err = authn.Update(ctx, created, metav1.UpdateOptions{})
			require.NoError(t, err)
			_, err = authn.Get(ctx, "r1", metav1.GetOptions{})
			require.NoError(t, err)
			_, err = authn.List(ctx, metav1.ListOptions{})
			require.NoError(t, err)

			// authn deletes a Reserved one, and nothing else.
			require.NoError(t, authn.Delete(ctx, "r1", metav1.DeleteOptions{}))
			err = authn.Delete(ctx, "a1", metav1.DeleteOptions{})
			require.Error(t, err, "authn never deletes an Active person")
			assert.Contains(t, err.Error(), "deletes only a Reserved one")

			// Anybody else creates and updates nothing, a cluster administrator included.
			_, err = as("mallory").Create(ctx, obj("x1", "Active"), metav1.CreateOptions{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "authn only")
			adminDyn, err := dynamic.NewForConfig(admin)
			require.NoError(t, err)
			_, err = adminDyn.Resource(peopleRes).Namespace(peopleNS).Create(ctx, obj("x2", "Active"), metav1.CreateOptions{})
			require.Error(t, err, "the policy binds the cluster administrator too")
			a1, err := authn.Get(ctx, "a1", metav1.GetOptions{})
			require.NoError(t, err)
			a1.Object["status"] = map[string]any{"state": "Blocked"}
			_, err = as("mallory").Update(ctx, a1, metav1.UpdateOptions{})
			require.Error(t, err, "nobody else updates a person")

			// A delete by anybody else is RBAC's: the one with the right deletes.
			require.NoError(t, as("mallory").Delete(ctx, "a1", metav1.DeleteOptions{}), "the removal process's delete is not stopped by the policy")

			// The reader reads and writes nothing.
			_, err = authn.Create(ctx, obj("a2", "Active"), metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = as("reader").Get(ctx, "a2", metav1.GetOptions{})
			require.NoError(t, err)
			_, err = as("reader").List(ctx, metav1.ListOptions{})
			require.NoError(t, err)
			_, err = as("reader").Create(ctx, obj("x3", "Active"), metav1.CreateOptions{})
			assert.True(t, apierrors.IsForbidden(err), "%v", err)
			assert.True(t, apierrors.IsForbidden(as("reader").Delete(ctx, "a2", metav1.DeleteOptions{})))
			return ctx
		}).Feature()
	testenv.Test(t, f)
}
