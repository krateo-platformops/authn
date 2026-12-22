package usernames

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
)

// cluster is a stateful apiserver for the reservation routes: the TokenReview,
// the caller's mapping, authn's namespace's Secrets (with uids, resource
// versions and delete preconditions), the basic Users and mappings that make
// a name provisioned, and the RBAC bindings. The routes and the real
// generator run against it unchanged, through their real cluster lookup and
// store.
type cluster struct {
	t *testing.T

	mu       sync.Mutex
	secrets  map[string]corev1.Secret
	rv       int
	users    map[string]bool // basic Users, by name
	bound    []string        // User subjects of RoleBindings
	clusterB []string        // User subjects of ClusterRoleBindings
	requests []string        // "METHOD name" of every Secret request

	mappings string
	// beforeCreate runs, under the lock, before a Secret's create is decided: a
	// competitor creating the same name first.
	beforeCreate func(c *cluster, name string)
	// beforeDelete is the same before a delete.
	beforeDelete func(c *cluster, name string)
	// createStatus, when set, answers every create with it (a failing store).
	createStatus int
	// getStatus and deleteStatus, when set, answer every Secret read or delete with it.
	getStatus, deleteStatus int
}

func newCluster(t *testing.T, mappingSpec string, secs ...corev1.Secret) (*cluster, *rest.Config) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	c := &cluster{t: t, secrets: map[string]corev1.Secret{}, users: map[string]bool{}, mappings: mappings(mappingSpec)}
	for _, s := range secs {
		c.put(s)
	}
	srv := httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(srv.Close)
	// JSON, so the fake can read what the clientset writes (it defaults to protobuf).
	return c, &rest.Config{Host: srv.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}}
}

// put stores s as the apiserver would (a uid and a resource version).
func (c *cluster) put(s corev1.Secret) corev1.Secret {
	c.rv++
	s.Namespace = "krateo-system"
	if s.UID == "" {
		s.UID = k8stypes.UID("uid-" + s.Name)
	}
	s.ResourceVersion = itoa(c.rv)
	// As stored: what was sent as StringData is Data.
	if len(s.StringData) > 0 && s.Data == nil {
		s.Data = map[string][]byte{}
	}
	for k, v := range s.StringData {
		s.Data[k] = []byte(v)
	}
	s.StringData = nil
	c.secrets[s.Name] = s
	return s
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// secret is the stored Secret name, false when there is none.
func (c *cluster) secret(name string) (corev1.Secret, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.secrets[name]
	return s, ok
}

// count is how many Secret requests of method were sent.
func (c *cluster) count(method string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.requests {
		if strings.HasPrefix(r, method+" ") {
			n++
		}
	}
	return n
}

func apiStatus(w http.ResponseWriter, code int, reason string) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": reason, "code": code})
}

func (c *cluster) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	const secrets = "/api/v1/namespaces/krateo-system/secrets"
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/apis/authentication.k8s.io/v1/tokenreviews":
		_, _ = w.Write([]byte(review(caller)))
	case r.Method == http.MethodGet && p == "/apis/serviceaccount.authn.krateo.io/v1alpha1/namespaces/krateo-system/serviceaccounts":
		_, _ = w.Write([]byte(c.mappings))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/apis/serviceaccount.authn.krateo.io/v1alpha1/namespaces/krateo-system/serviceaccounts/"):
		apiStatus(w, http.StatusNotFound, "NotFound")
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/apis/basic.authn.krateo.io/v1alpha1/namespaces/krateo-system/users/"):
		c.mu.Lock()
		have := c.users[strings.TrimPrefix(p, "/apis/basic.authn.krateo.io/v1alpha1/namespaces/krateo-system/users/")]
		c.mu.Unlock()
		if !have {
			apiStatus(w, http.StatusNotFound, "NotFound")
			return
		}
		_, _ = w.Write([]byte(`{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"User","metadata":{"name":"x"}}`))
	case r.Method == http.MethodGet && p == "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
		c.mu.Lock()
		list := rbacv1.ClusterRoleBindingList{}
		for _, u := range c.clusterB {
			list.Items = append(list.Items, rbacv1.ClusterRoleBinding{Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: u}}})
		}
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(list)
	case r.Method == http.MethodGet && p == "/apis/rbac.authorization.k8s.io/v1/rolebindings":
		c.mu.Lock()
		list := rbacv1.RoleBindingList{}
		for _, u := range c.bound {
			list.Items = append(list.Items, rbacv1.RoleBinding{Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: u}}})
		}
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(list)
	case p == secrets || strings.HasPrefix(p, secrets+"/"):
		c.serveSecret(w, r, strings.TrimPrefix(strings.TrimPrefix(p, secrets), "/"))
	default:
		c.t.Errorf("unexpected apiserver call: %s %s", r.Method, p)
		http.NotFound(w, r)
	}
}

func (c *cluster) serveSecret(w http.ResponseWriter, r *http.Request, name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var sent corev1.Secret
	var opts metav1.DeleteOptions
	body, _ := io.ReadAll(r.Body)
	switch r.Method {
	case http.MethodPost, http.MethodPut:
		require.NoError(c.t, json.Unmarshal(body, &sent))
		name = sent.Name
	case http.MethodDelete:
		_ = json.Unmarshal(body, &opts)
	}
	c.requests = append(c.requests, r.Method+" "+name)
	have, exists := c.secrets[name]
	switch r.Method {
	case http.MethodGet:
		if c.getStatus != 0 {
			apiStatus(w, c.getStatus, "InternalError")
			return
		}
		if !exists {
			apiStatus(w, http.StatusNotFound, "NotFound")
			return
		}
		_ = json.NewEncoder(w).Encode(have)
	case http.MethodPost:
		if c.beforeCreate != nil {
			c.beforeCreate(c, name)
			have, exists = c.secrets[name]
		}
		switch {
		case c.createStatus != 0:
			apiStatus(w, c.createStatus, "InternalError")
		case exists:
			apiStatus(w, http.StatusConflict, "AlreadyExists")
		default:
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(c.put(sent))
		}
	case http.MethodPut:
		switch {
		case !exists:
			apiStatus(w, http.StatusNotFound, "NotFound")
		case sent.ResourceVersion != "" && sent.ResourceVersion != have.ResourceVersion:
			apiStatus(w, http.StatusConflict, "Conflict")
		default:
			sent.UID = have.UID
			_ = json.NewEncoder(w).Encode(c.put(sent))
		}
	case http.MethodDelete:
		if c.beforeDelete != nil {
			c.beforeDelete(c, name)
			have, exists = c.secrets[name]
		}
		pre := opts.Preconditions
		switch {
		case c.deleteStatus != 0:
			apiStatus(w, c.deleteStatus, "InternalError")
		case !exists:
			apiStatus(w, http.StatusNotFound, "NotFound")
		case pre != nil && (pre.UID != nil && *pre.UID != have.UID || pre.ResourceVersion != nil && *pre.ResourceVersion != have.ResourceVersion):
			apiStatus(w, http.StatusConflict, "Conflict")
		default:
			delete(c.secrets, name)
			_ = json.NewEncoder(w).Encode(metav1.Status{Status: "Success"})
		}
	}
}
