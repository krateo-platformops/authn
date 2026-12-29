// Package mappingtest is an apiserver that holds ServiceAccount mappings, for
// tests: it answers a list, a read by name and a watch, and counts them.
package mappingtest

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	// Namespace is the operator namespace, which holds the mappings.
	Namespace = "krateo-system"
	// SANamespace is the namespace of every ServiceAccount a mapping references.
	SANamespace = "apps"

	apiVersion = "serviceaccount.authn.krateo.io/v1alpha1"
	collection = "/apis/" + apiVersion + "/namespaces/" + Namespace + "/serviceaccounts"
)

type event struct {
	version int
	body    map[string]any
}

// API is an http.Handler. The zero value isn't usable; see New.
type API struct {
	t *testing.T

	mu       sync.Mutex
	mappings map[string]string // name to the ServiceAccount it references
	version  int
	events   []event
	// changed is closed, and replaced, whenever a watch has something to do.
	changed chan struct{}
	// ended is closed, and replaced, to end the watches that are open.
	ended chan struct{}
	held  bool

	listCode, watchCode int
	logins, reads       int
}

// New returns an API that holds mappings: each name with the ServiceAccount it
// references. It sets POD_NAMESPACE for the test.
func New(t *testing.T, mappings map[string]string) *API {
	t.Helper()
	t.Setenv("POD_NAMESPACE", Namespace)
	a := &API{t: t, mappings: map[string]string{}, version: 1,
		changed: make(chan struct{}), ended: make(chan struct{})}
	for name, sa := range mappings {
		a.mappings[name] = sa
	}
	return a
}

// Set creates a mapping, or makes an existing one reference another
// ServiceAccount.
func (a *API) Set(name, sa string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	kind := "ADDED"
	if _, ok := a.mappings[name]; ok {
		kind = "MODIFIED"
	}
	a.mappings[name] = sa
	a.record(kind, name, sa)
}

// Delete deletes a mapping.
func (a *API) Delete(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	sa, ok := a.mappings[name]
	if !ok {
		return
	}
	delete(a.mappings, name)
	a.record("DELETED", name, sa)
}

// Hold keeps the changes made from now on from the open watches, as if they
// were still on their way.
func (a *API) Hold() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.held = true
}

// Release sends what Hold kept.
func (a *API) Release() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.held = false
	a.wake()
}

// EndWatches closes the open watches. A new one may be opened.
func (a *API) EndWatches() {
	a.mu.Lock()
	defer a.mu.Unlock()
	close(a.ended)
	a.ended = make(chan struct{})
}

// Refuse answers the index's lists and watches with these codes from now on; 0
// answers them.
func (a *API) Refuse(listCode, watchCode int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.listCode, a.watchCode = listCode, watchCode
}

// LoginLists is how often a login listed the mappings. The index's own lists,
// which name a resourceVersion or a limit, aren't counted.
func (a *API) LoginLists() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.logins
}

// Reads is how often one mapping was read by its name.
func (a *API) Reads() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reads
}

// record and wake are called with mu held.
func (a *API) record(kind, name, sa string) {
	a.version++
	a.events = append(a.events, event{version: a.version,
		body: map[string]any{"type": kind, "object": object(name, sa, a.version)}})
	a.wake()
}

func (a *API) wake() {
	close(a.changed)
	a.changed = make(chan struct{})
}

func object(name, sa string, version int) map[string]any {
	return map[string]any{"apiVersion": apiVersion, "kind": "ServiceAccount",
		"metadata": map[string]any{"name": name, "namespace": Namespace, "uid": "uid-of-" + name,
			"resourceVersion": strconv.Itoa(version)},
		"spec": map[string]any{"serviceAccountRef": map[string]any{"namespace": SANamespace, "name": sa}}}
}

func refuse(w http.ResponseWriter, code int, reason string) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure",
		"reason": reason, "code": code})
}

// ServeHTTP answers as an apiserver does.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	name, byName := strings.CutPrefix(r.URL.Path, collection+"/")
	switch {
	case r.Method == http.MethodGet && byName:
		a.read(w, name)
	case r.Method == http.MethodGet && r.URL.Path == collection && r.URL.Query().Get("watch") == "true":
		a.watch(w, r)
	case r.Method == http.MethodGet && r.URL.Path == collection:
		a.list(w, r)
	default:
		a.t.Errorf("unexpected apiserver call: %s %s", r.Method, r.URL.Path)
		refuse(w, http.StatusNotFound, "NotFound")
	}
}

func (a *API) read(w http.ResponseWriter, name string) {
	a.mu.Lock()
	a.reads++
	sa, ok := a.mappings[name]
	version := a.version
	a.mu.Unlock()
	if !ok {
		refuse(w, http.StatusNotFound, "NotFound")
		return
	}
	_ = json.NewEncoder(w).Encode(object(name, sa, version))
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	code := 0
	if r.URL.RawQuery == "" {
		a.logins++
	} else {
		code = a.listCode
	}
	items := []any{}
	for name, sa := range a.mappings {
		items = append(items, object(name, sa, a.version))
	}
	version := a.version
	a.mu.Unlock()
	if code != 0 {
		refuse(w, code, "")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": apiVersion, "kind": "ServiceAccountList",
		"metadata": map[string]any{"resourceVersion": strconv.Itoa(version)}, "items": items})
}

func (a *API) watch(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	code, ended := a.watchCode, a.ended
	a.mu.Unlock()
	if code != 0 {
		refuse(w, code, "")
		return
	}
	sent, err := strconv.Atoi(r.URL.Query().Get("resourceVersion"))
	if err != nil {
		refuse(w, http.StatusBadRequest, "BadRequest")
		return
	}
	flush := http.NewResponseController(w)
	w.WriteHeader(http.StatusOK)
	_ = flush.Flush()
	for {
		a.mu.Lock()
		var due []event
		if !a.held {
			for _, e := range a.events {
				if e.version > sent {
					due = append(due, e)
				}
			}
		}
		changed := a.changed
		a.mu.Unlock()
		for _, e := range due {
			if err := json.NewEncoder(w).Encode(e.body); err != nil {
				return
			}
			sent = e.version
		}
		_ = flush.Flush()
		select {
		case <-changed:
		case <-ended:
			return
		case <-r.Context().Done():
			return
		}
	}
}
