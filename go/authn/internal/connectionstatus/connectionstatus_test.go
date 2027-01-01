package connectionstatus

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/apis/core"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

const ns = "krateo-system"

var kindOf = map[schema.GroupVersionResource]string{OIDCConfigs: "OIDCConfig", OAuthConfigs: "OAuthConfig", LDAPConfigs: "LDAPConfig"}

func config(gvr schema.GroupVersionResource, name string, spec map[string]any) *unstructured.Unstructured {
	spec["unknownToThisAuthn"] = "kept"
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": gvr.GroupVersion().String(), "kind": kindOf[gvr],
		"metadata": map[string]any{"name": name, "namespace": ns, "generation": int64(3)},
		"spec":     spec,
	}}
}

func client(objs ...runtime.Object) *fake.FakeDynamicClient {
	lists := map[schema.GroupVersionResource]string{}
	for gvr, kind := range kindOf {
		lists[gvr] = kind + "List"
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), lists, objs...)
}

func get(t *testing.T, c *fake.FakeDynamicClient, gvr schema.GroupVersionResource, name string) *unstructured.Unstructured {
	t.Helper()
	obj, err := c.Resource(gvr).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	return obj
}

func conditionOf(t *testing.T, c *fake.FakeDynamicClient, gvr schema.GroupVersionResource, name string) *metav1.Condition {
	t.Helper()
	obj := get(t, c, gvr, name)
	kept, _, _ := unstructured.NestedString(obj.Object, "spec", "unknownToThisAuthn")
	assert.Equal(t, "kept", kept, "what authn doesn't know is left as it is")
	var got struct {
		Status core.ConnectionStatus `json:"status"`
	}
	require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &got))
	return meta.FindStatusCondition(got.Status.Conditions, core.ConditionConnectionEncrypted)
}

// requests counts c's requests by verb, and forgets them.
func requests(c *fake.FakeDynamicClient) map[string]int {
	n := map[string]int{}
	for _, a := range c.Actions() {
		n[a.GetVerb()]++
	}
	c.ClearActions()
	return n
}

// okf-feature: connection-encryption-status
func TestPassSaysWhetherTheConnectionIsEncrypted(t *testing.T) {
	const yes, no, unknown = metav1.ConditionTrue, metav1.ConditionFalse, metav1.ConditionUnknown
	signOut := map[string]any{"sessions": "Current"}
	for name, tc := range map[string]struct {
		gvr    schema.GroupVersionResource
		spec   map[string]any
		status metav1.ConditionStatus
		reason string
		fields []string // named in the message, and no others
	}{
		"oidc discovery": {OIDCConfigs, map[string]any{"discoveryURL": "https://idp.example/d"}, yes, core.ReasonEncrypted, []string{"discoveryURL"}},
		"oidc endpoints": {OIDCConfigs, map[string]any{"tokenURL": "https://idp.example/t", "userInfoURL": "HTTPS://idp.example/u"}, yes, core.ReasonEncrypted,
			[]string{"tokenURL", "userInfoURL"}},
		"oidc plain discovery": {OIDCConfigs, map[string]any{"discoveryURL": "http://idp.example/d", "tokenURL": "https://idp.example/t"}, no, core.ReasonNotEncrypted,
			[]string{"discoveryURL"}},
		"oidc plain endpoints": {OIDCConfigs, map[string]any{"discoveryURL": "https://idp.example/d", "tokenURL": "http://idp.example/t", "userInfoURL": "HTTP://idp.example/u"},
			no, core.ReasonNotEncrypted, []string{"tokenURL", "userInfoURL"}},
		"oidc, the browser's addresses": {OIDCConfigs, map[string]any{"discoveryURL": "https://idp.example/d", "authorizationURL": "http://idp.example/a",
			"endSessionURL": "http://idp.example/e", "redirectURI": "http://portal.example"}, yes, core.ReasonEncrypted, []string{"discoveryURL"}},
		"oidc, sign-out by authn": {OIDCConfigs, map[string]any{"discoveryURL": "https://idp.example/d", "endSessionURL": "http://idp.example/e",
			"providerSignOut": signOut}, no, core.ReasonNotEncrypted, []string{"endSessionURL"}},
		"oidc, plain wins over unrecognized": {OIDCConfigs, map[string]any{"tokenURL": "http://idp.example/t", "userInfoURL": "ftp://idp.example"}, no,
			core.ReasonNotEncrypted, []string{"tokenURL"}},
		"oidc, unrecognized wins over encrypted": {OIDCConfigs, map[string]any{"tokenURL": "https://idp.example/t", "userInfoURL": "idp.example/u"}, unknown,
			core.ReasonAddressNotRecognized, []string{"userInfoURL"}},
		"oidc, no address":   {OIDCConfigs, map[string]any{"authorizationURL": "https://idp.example/a"}, unknown, core.ReasonNoAddress, nil},
		"oidc, no web":       {OIDCConfigs, map[string]any{"discoveryURL": "ldaps://idp.example/"}, unknown, core.ReasonAddressNotRecognized, []string{"discoveryURL"}},
		"oauth":              {OAuthConfigs, map[string]any{"tokenURL": "https://idp.example/t", "authURL": "http://idp.example/a"}, yes, core.ReasonEncrypted, []string{"tokenURL"}},
		"oauth plain":        {OAuthConfigs, map[string]any{"tokenURL": "http://someone:canary@idp.example/t"}, no, core.ReasonNotEncrypted, []string{"tokenURL"}},
		"oauth, not an URL":  {OAuthConfigs, map[string]any{"tokenURL": "http://someone:canary@idp example"}, unknown, core.ReasonAddressNotRecognized, []string{"tokenURL"}},
		"oauth, no host":     {OAuthConfigs, map[string]any{"tokenURL": "https:///token"}, unknown, core.ReasonAddressNotRecognized, []string{"tokenURL"}},
		"ldaps":              {LDAPConfigs, map[string]any{"dialURL": "ldaps://ldap.example"}, yes, core.ReasonEncrypted, []string{"dialURL"}},
		"ldap":               {LDAPConfigs, map[string]any{"dialURL": "ldap://ldap.example:389"}, no, core.ReasonNotEncrypted, []string{"dialURL"}},
		"ldap, tls false":    {LDAPConfigs, map[string]any{"dialURL": "ldap://ldap.example", "tls": false}, no, core.ReasonNotEncrypted, []string{"dialURL"}},
		"ldap with StartTLS": {LDAPConfigs, map[string]any{"dialURL": "ldap://ldap.example", "tls": true}, yes, core.ReasonEncrypted, []string{"dialURL"}},
		"ldap, a socket":     {LDAPConfigs, map[string]any{"dialURL": "ldapi:///run/ldapi", "tls": true}, unknown, core.ReasonAddressNotRecognized, []string{"dialURL"}},
		"ldap, another kind": {LDAPConfigs, map[string]any{"dialURL": "https://ldap.example"}, unknown, core.ReasonAddressNotRecognized, []string{"dialURL"}},
	} {
		t.Run(name, func(t *testing.T) {
			c := client(config(tc.gvr, "one", tc.spec))
			res, err := Pass(context.Background(), Options{Client: c, Namespace: ns})
			require.NoError(t, err)
			want := Result{Configs: 1, Written: 1}
			switch tc.status {
			case no:
				want.NotEncrypted = 1
			case unknown:
				want.Unknown = 1
			}
			assert.Equal(t, want, res)
			got := conditionOf(t, c, tc.gvr, "one")
			require.NotNil(t, got)
			assert.Equal(t, tc.status, got.Status)
			assert.Equal(t, tc.reason, got.Reason)
			assert.EqualValues(t, 3, got.ObservedGeneration)
			assert.False(t, got.LastTransitionTime.IsZero())
			assert.Equal(t, len(tc.fields), strings.Count(got.Message, "spec."), got.Message)
			for _, f := range tc.fields {
				assert.Contains(t, got.Message, "spec."+f)
			}
			assert.NotContains(t, got.Message, "canary")
			assert.NotContains(t, got.Message, "example")
		})
	}
}

// While nothing changes a pass costs one list per kind and no write.
//
// okf-feature: connection-encryption-status
func TestPassWritesOnlyChanges(t *testing.T) {
	c := client(config(OIDCConfigs, "a", map[string]any{"discoveryURL": "https://idp.example"}), config(OIDCConfigs, "b", map[string]any{"discoveryURL": "http://idp.example"}),
		config(OAuthConfigs, "a", map[string]any{"tokenURL": "http://idp.example"}), config(LDAPConfigs, "a", map[string]any{"dialURL": "x"}))
	o := Options{Client: c, Namespace: ns}
	_, err := Pass(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"list": 3, "update": 4}, requests(c))
	for range 10 {
		res, err := Pass(context.Background(), o)
		require.NoError(t, err)
		assert.Equal(t, Result{Configs: 4, NotEncrypted: 2, Unknown: 1}, res)
	}
	assert.Equal(t, map[string]int{"list": 30}, requests(c))
}

// The condition follows the spec; its time changes only with its status, and
// another writer's condition and status fields stay.
//
// okf-feature: connection-encryption-status
func TestPassFollowsTheSpec(t *testing.T) {
	const then = "2026-01-02T03:04:05Z"
	obj := config(LDAPConfigs, "one", map[string]any{"dialURL": "ldap://ldap.example"})
	obj.Object["status"] = map[string]any{"other": "kept", "conditions": []any{
		map[string]any{"type": "Other", "status": "True", "reason": "R", "message": "", "lastTransitionTime": then},
		map[string]any{"type": core.ConditionConnectionEncrypted, "status": "False", "reason": "Earlier", "message": "", "lastTransitionTime": then},
	}}
	c := client(obj)
	step := func(generation int64, change func(spec map[string]any)) *metav1.Condition {
		o := get(t, c, LDAPConfigs, "one")
		o.SetGeneration(generation)
		change(o.Object["spec"].(map[string]any))
		_, err := c.Resource(LDAPConfigs).Namespace(ns).Update(context.Background(), o, metav1.UpdateOptions{})
		require.NoError(t, err)
		res, err := Pass(context.Background(), Options{Client: c, Namespace: ns})
		require.NoError(t, err)
		assert.Equal(t, 1, res.Written)
		got := conditionOf(t, c, LDAPConfigs, "one")
		assert.Equal(t, generation, got.ObservedGeneration)
		return got
	}
	got := step(4, func(spec map[string]any) { spec["baseDN"] = "dc=example" })
	assert.Equal(t, metav1.ConditionFalse, got.Status)
	assert.Equal(t, core.ReasonNotEncrypted, got.Reason)
	assert.Equal(t, then, got.LastTransitionTime.UTC().Format(time.RFC3339), "the same status")

	got = step(5, func(spec map[string]any) { spec["tls"] = true })
	assert.Equal(t, metav1.ConditionTrue, got.Status)
	assert.NotEqual(t, then, got.LastTransitionTime.UTC().Format(time.RFC3339))

	assert.Equal(t, metav1.ConditionFalse, step(6, func(spec map[string]any) { spec["tls"] = false }).Status)

	status := get(t, c, LDAPConfigs, "one").Object["status"].(map[string]any)
	assert.Equal(t, "kept", status["other"])
	assert.Len(t, status["conditions"], 2)
}

// An authn-crds older than the status: one request per kind and pass finds out,
// and the log says it once.
func TestRunWithoutTheStatusSubresource(t *testing.T) {
	c := client(config(OIDCConfigs, "a", map[string]any{"discoveryURL": "https://idp.example"}), config(OIDCConfigs, "b", map[string]any{"discoveryURL": "http://idp.example"}),
		config(LDAPConfigs, "a", map[string]any{"dialURL": "ldap://ldap.example"}), config(LDAPConfigs, "b", map[string]any{"dialURL": "ldap://ldap.example"}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lists := 0
	c.PrependReactor("list", "ldapconfigs", func(clienttesting.Action) (bool, runtime.Object, error) {
		if lists++; lists == 6 {
			cancel()
		}
		return false, nil, nil
	})
	c.PrependReactor("update", "*", func(a clienttesting.Action) (bool, runtime.Object, error) {
		assert.Equal(t, "status", a.GetSubresource(), "only the status is ever written")
		return true, nil, apierrors.NewNotFound(a.GetResource().GroupResource(), "canary")
	})
	var log bytes.Buffer
	Run(ctx, Options{Client: c, Namespace: ns, Interval: time.Millisecond, Log: zerolog.New(&log)})
	assert.Equal(t, 6, lists)
	assert.Equal(t, map[string]int{"list": 18, "update": 12}, requests(c))
	assert.Equal(t, 1, bytes.Count(log.Bytes(), []byte("\n")), log.String())
	assert.Contains(t, log.String(), `"kindsWithoutStatus":2`)
	assert.Contains(t, log.String(), `"notEncrypted":3`)
	assert.NotContains(t, log.String(), "canary")
}

// One kind that can't be listed, or one object that can't be written, doesn't
// stop the others.
func TestPassFailures(t *testing.T) {
	c := client(config(OIDCConfigs, "a", map[string]any{"discoveryURL": "https://idp.example"}),
		config(LDAPConfigs, "a", map[string]any{"dialURL": "ldap://ldap.example"}), config(LDAPConfigs, "b", map[string]any{"dialURL": "ldap://ldap.example"}),
		config(LDAPConfigs, "c", map[string]any{"dialURL": "ldap://ldap.example"}))
	c.PrependReactor("list", "oidcconfigs", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(OIDCConfigs.GroupResource(), "canary", errors.New("canary"))
	})
	c.PrependReactor("update", "ldapconfigs", func(a clienttesting.Action) (bool, runtime.Object, error) {
		switch a.(clienttesting.UpdateAction).GetObject().(*unstructured.Unstructured).GetName() {
		case "a":
			return true, nil, apierrors.NewForbidden(LDAPConfigs.GroupResource(), "a", errors.New("no right"))
		case "b":
			return true, nil, apierrors.NewConflict(LDAPConfigs.GroupResource(), "b", errors.New("changed"))
		}
		return false, nil, nil
	})
	res, err := Pass(context.Background(), Options{Client: c, Namespace: ns})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "canary")
	assert.Equal(t, Result{Configs: 3, NotEncrypted: 3, Written: 1, Failed: 1}, res)
	assert.NotNil(t, conditionOf(t, c, LDAPConfigs, "c"))
}

// The log says an outage once, not once a pass.
func TestRunLogsAnOutageOnce(t *testing.T) {
	c := client()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	c.PrependReactor("list", "ldapconfigs", func(clienttesting.Action) (bool, runtime.Object, error) {
		if calls++; calls == 5 {
			cancel()
		}
		return true, nil, errors.New("canary")
	})
	var log bytes.Buffer
	Run(ctx, Options{Client: c, Namespace: ns, Interval: time.Millisecond, Log: zerolog.New(&log)})
	assert.Equal(t, 5, calls)
	assert.Equal(t, 1, bytes.Count(log.Bytes(), []byte("\n")), log.String())
	assert.NotContains(t, log.String(), "canary")
}
