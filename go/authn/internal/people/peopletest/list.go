// Package peopletest stands in for the API server in tests of the list of
// blocked people.
package peopletest

import (
	"errors"
	"strconv"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

const name = "blocked"

var resource = schema.GroupResource{Group: "person.authn.krateo.io", Resource: "blockedpeople"}

// ListAPI holds the one list as an API server does, which client-go's fake
// doesn't: every write changes the resourceVersion, and one that names an older
// resourceVersion is a conflict.
type ListAPI struct {
	// Before is called before a call is served, with its verb. It may use
	// another Client of the same ListAPI, never the one that called. Set it while
	// no call is running.
	Before func(verb string)
	// Fail answers a verb (get, create, update) with an error.
	Fail map[string]error

	mu      sync.Mutex
	obj     *unstructured.Unstructured
	version int
	writes  int
}

// Client is a client of a: each has a lock of its own, as replicas do.
func (a *ListAPI) Client() dynamic.Interface {
	c := dynfake.NewSimpleDynamicClient(runtime.NewScheme())
	c.PrependReactor("*", "*", a.react)
	return c
}

func (a *ListAPI) react(action k8stesting.Action) (bool, runtime.Object, error) {
	verb := action.GetVerb()
	if a.Before != nil {
		a.Before(verb)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.Fail[verb]; err != nil {
		return true, nil, err
	}
	if action.GetResource().GroupResource() != resource {
		return true, nil, errors.New("unexpected resource")
	}
	missing := apierrors.NewNotFound(resource, name)
	switch verb {
	case "get":
		if a.obj == nil || action.(k8stesting.GetAction).GetName() != name {
			return true, nil, missing
		}
		return true, a.obj.DeepCopy(), nil
	case "create":
		if a.obj != nil {
			return true, nil, apierrors.NewAlreadyExists(resource, name)
		}
		return true, a.store(action.(k8stesting.CreateAction).GetObject()), nil
	case "update":
		u := action.(k8stesting.UpdateAction).GetObject().(*unstructured.Unstructured)
		if a.obj == nil {
			return true, nil, missing
		}
		if u.GetResourceVersion() != a.obj.GetResourceVersion() {
			return true, nil, apierrors.NewConflict(resource, name, errors.New("changed"))
		}
		return true, a.store(u), nil
	}
	return true, nil, errors.New("unexpected verb " + verb)
}

func (a *ListAPI) store(o runtime.Object) *unstructured.Unstructured {
	a.obj = o.(*unstructured.Unstructured).DeepCopy()
	a.version++
	a.writes++
	a.obj.SetResourceVersion(strconv.Itoa(a.version))
	return a.obj.DeepCopy()
}

// Set makes entries the list, as if it had been there before.
func (a *ListAPI) Set(entries map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": resource.Group + "/v1alpha1", "kind": "BlockedPeople", "metadata": map[string]any{"name": name},
	}}
	_ = unstructured.SetNestedStringMap(u.Object, entries, "spec", "usernames")
	a.store(u)
	a.writes = 0
}

// Object is the list as stored, nil when there is none.
func (a *ListAPI) Object() *unstructured.Unstructured {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.obj == nil {
		return nil
	}
	return a.obj.DeepCopy()
}

// Entries are the usernames in the list and their times.
func (a *ListAPI) Entries() map[string]string {
	u := a.Object()
	if u == nil {
		return nil
	}
	m, _, _ := unstructured.NestedStringMap(u.Object, "spec", "usernames")
	return m
}

// Writes counts the creates and updates that were done.
func (a *ListAPI) Writes() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.writes
}
