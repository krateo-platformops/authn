// Package readerstest stands in for the API server in tests of the credential
// readers: it holds the Roles and the Secrets of one namespace.
package readerstest

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// Namespace is where the Roles and the Secrets are.
const Namespace = "krateo-system"

// API holds the objects as an API server does, which client-go's fake doesn't:
// every change gets a new resourceVersion, a write that names an older
// resourceVersion is a conflict, a write that changes nothing keeps the
// resourceVersion, and a list comes in pages.
type API struct {
	// Before is called before a call is served, with "<verb> <resource>" and the
	// object's name. It may use another Client of the same API, or its methods, never
	// the Client that called. Set it while no call is running.
	Before func(call, name string)
	// Fail answers "<verb> <resource>" with an error.
	Fail map[string]error

	mu      sync.Mutex
	roles   map[string]*rbacv1.Role
	secrets map[string]*corev1.Secret
	version int
	calls   []string
}

// New has an empty Role, as the chart creates it, for each of roles.
func New(roles ...string) *API {
	a := &API{roles: map[string]*rbacv1.Role{}, secrets: map[string]*corev1.Secret{}, Fail: map[string]error{}}
	for _, n := range roles {
		a.PutRole(&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: n, Namespace: Namespace, Labels: map[string]string{"chart": "authn"}}})
	}
	return a
}

// PutRole and PutSecret store an object as it is, whatever is there.
func (a *API) PutRole(role *rbacv1.Role) {
	a.mu.Lock()
	defer a.mu.Unlock()
	role = role.DeepCopy()
	a.stamp(&role.ObjectMeta)
	a.roles[role.Name] = role
}

func (a *API) PutSecret(sec *corev1.Secret) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.storeSecret(sec)
}

func (a *API) DeleteSecret(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.secrets, name)
}

// Role is the stored Role, nil when there is none.
func (a *API) Role(name string) *rbacv1.Role {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.roles[name].DeepCopy()
}

// Names are the resourceNames of all rules of the Role, as they are stored.
func (a *API) Names(role string) []string {
	var out []string
	for _, r := range a.Role(role).Rules {
		out = append(out, r.ResourceNames...)
	}
	return out
}

// Calls are the calls served since the last time, as "<verb> <resource>".
func (a *API) Calls() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.calls
	a.calls = nil
	return out
}

// Writes counts the writes among calls.
func Writes(calls []string) int {
	n := 0
	for _, c := range calls {
		if c == "update roles" || c == "create secrets" || c == "update secrets" {
			n++
		}
	}
	return n
}

// Client is a client of a: each has a lock of its own, as replicas do.
func (a *API) Client() kubernetes.Interface {
	c := fake.NewSimpleClientset()
	c.PrependReactor("*", "*", a.react)
	return c
}

func (a *API) stamp(m *metav1.ObjectMeta) {
	a.version++
	m.ResourceVersion = strconv.Itoa(a.version)
	if m.UID == "" {
		m.UID = types.UID(fmt.Sprintf("uid-%d", a.version))
	}
}

func (a *API) storeSecret(sec *corev1.Secret) *corev1.Secret {
	sec = sec.DeepCopy()
	sec.Namespace = Namespace
	for k, v := range sec.StringData {
		if sec.Data == nil {
			sec.Data = map[string][]byte{}
		}
		sec.Data[k] = []byte(v)
	}
	sec.StringData = nil
	a.stamp(&sec.ObjectMeta)
	a.secrets[sec.Name] = sec
	return sec.DeepCopy()
}

var errUnexpected = errors.New("a call that authn has no reason to make")

func (a *API) react(action k8stesting.Action) (bool, runtime.Object, error) {
	call := action.GetVerb() + " " + action.GetResource().Resource
	name := ""
	switch x := action.(type) {
	case k8stesting.UpdateAction:
		name = x.GetObject().(metav1.Object).GetName()
	case k8stesting.GetAction:
		name = x.GetName()
	}
	if a.Before != nil {
		a.Before(call, name)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, call)
	if err := a.Fail[call]; err != nil {
		return true, nil, err
	}
	if action.GetNamespace() != Namespace {
		return true, nil, errUnexpected
	}
	roles, secrets := schema.GroupResource{Group: rbacv1.GroupName, Resource: "roles"}, schema.GroupResource{Resource: "secrets"}
	changed := errors.New("changed")
	switch call {
	case "get roles":
		if r := a.roles[name]; r != nil {
			return true, r.DeepCopy(), nil
		}
		return true, nil, apierrors.NewNotFound(roles, name)
	case "update roles":
		next, have := action.(k8stesting.UpdateAction).GetObject().(*rbacv1.Role).DeepCopy(), a.roles[name]
		if have == nil {
			return true, nil, apierrors.NewNotFound(roles, name)
		}
		if next.ResourceVersion != have.ResourceVersion {
			return true, nil, apierrors.NewConflict(roles, name, changed)
		}
		if equality.Semantic.DeepEqual(next, have) {
			return true, next, nil
		}
		a.stamp(&next.ObjectMeta)
		a.roles[name] = next
		return true, next.DeepCopy(), nil
	case "get secrets":
		if s := a.secrets[name]; s != nil {
			return true, s.DeepCopy(), nil
		}
		return true, nil, apierrors.NewNotFound(secrets, name)
	case "create secrets":
		sec := action.(k8stesting.CreateAction).GetObject().(*corev1.Secret)
		if a.secrets[sec.Name] != nil {
			return true, nil, apierrors.NewAlreadyExists(secrets, sec.Name)
		}
		return true, a.storeSecret(sec), nil
	case "update secrets":
		sec, have := action.(k8stesting.UpdateAction).GetObject().(*corev1.Secret), a.secrets[name]
		if have == nil {
			return true, nil, apierrors.NewNotFound(secrets, name)
		}
		if sec.ResourceVersion != "" && sec.ResourceVersion != have.ResourceVersion {
			return true, nil, apierrors.NewConflict(secrets, name, changed)
		}
		return true, a.storeSecret(sec), nil
	case "list secrets":
		opts := action.(k8stesting.ListActionImpl).ListOptions
		names := slices.Sorted(maps.Keys(a.secrets))
		from, _ := strconv.Atoi(opts.Continue)
		to := len(names)
		out := &corev1.SecretList{}
		if opts.Limit > 0 && from+int(opts.Limit) < to {
			to = from + int(opts.Limit)
			out.Continue = strconv.Itoa(to)
		}
		for _, n := range names[from:to] {
			out.Items = append(out.Items, *a.secrets[n].DeepCopy())
		}
		return true, out, nil
	}
	return true, nil, errUnexpected
}
