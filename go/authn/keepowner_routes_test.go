package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/delegate"
	"github.com/krateo-platformops/authn/internal/routes/exchange"
	"github.com/krateo-platformops/authn/internal/routes/sessions"
	"github.com/krateo-platformops/authn/internal/routes/usernames"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
)

const (
	ownerIssuer = "https://idp.example"

	ownerSecrets = "/api/v1/namespaces/krateo-system/secrets"
	ownerPeople  = "/apis/person.authn.krateo.io/v1alpha1/namespaces/krateo-system/people"
	ownerUsers   = "/apis/basic.authn.krateo.io/v1alpha1/namespaces/krateo-system/users"
	ownerCallers = "/apis/serviceaccount.authn.krateo.io/v1alpha1/namespaces/krateo-system/serviceaccounts"
	ownerOIDC    = "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs"
)

// ownerKinds are the lists ownerAPI serves: each one's apiVersion and kind.
var ownerKinds = map[string][2]string{
	ownerSecrets: {"v1", "SecretList"},
	ownerPeople:  {"person.authn.krateo.io/v1alpha1", "PersonList"},
	ownerUsers:   {"basic.authn.krateo.io/v1alpha1", "UserList"},
	ownerCallers: {"serviceaccount.authn.krateo.io/v1alpha1", "ServiceAccountList"},
	ownerOIDC:    {"oidc.authn.krateo.io/v1alpha1", "OIDCConfigList"},
	"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":       {"rbac.authorization.k8s.io/v1", "ClusterRoleBindingList"},
	"/apis/rbac.authorization.k8s.io/v1/rolebindings":              {"rbac.authorization.k8s.io/v1", "RoleBindingList"},
	"/apis/coordination.k8s.io/v1/namespaces/krateo-system/leases": {"coordination.k8s.io/v1", "LeaseList"},
}

// ownerAPI is an API server that holds the objects of ownerKinds, by path. It
// authenticates every caller as the opted-in mapping il, allows every
// SubjectAccessReview, and has no CertificateSigningRequests: nothing is issued.
type ownerAPI struct {
	mu      sync.Mutex
	version int
	objects map[string]map[string]any
}

// newOwnerAPI has the names these tests ask about. Only their Person objects say
// that alice is a's and bob is b's. john.doe is a's too, and the Secret under his
// legacy name is johndoe's. dora, the administrator, has a session.
func newOwnerAPI(t *testing.T) (*ownerAPI, *rest.Config) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	a := &ownerAPI{objects: map[string]map[string]any{}}
	allowed := map[string]any{"allowed": true}
	a.put(ownerCallers, "il", map[string]any{"spec": map[string]any{
		"serviceAccountRef": map[string]any{"namespace": "krateo-system", "name": "il"},
		"usernameCheck":     allowed, "usernameReserve": allowed, "usernameLookup": allowed,
		"sessionEnd": allowed, "usernameRetire": allowed, "delegation": allowed,
	}})
	a.put(ownerOIDC, "idp", map[string]any{"spec": map[string]any{"issuer": ownerIssuer}})
	a.putPerson("alice", "a")
	a.putPerson("bob", "b")
	a.putPerson("john.doe", "a")
	a.putSession("johndoe-clientconfig", "johndoe", "y")
	a.putSession("dora-clientconfig", "dora", "d")
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	return a, &rest.Config{Host: srv.URL}
}

func ownerClaim(sub string) string {
	return storage.EncodeClaim(storage.StrategyOIDC, ownerIssuer, sub)
}

func (a *ownerAPI) put(list, name string, o map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := map[string]any{"name": name, "namespace": "krateo-system"}
	if ann := o["annotations"]; ann != nil {
		m["annotations"] = ann
		delete(o, "annotations")
	}
	o["metadata"] = m
	o["apiVersion"], o["kind"] = ownerKinds[list][0], strings.TrimSuffix(ownerKinds[list][1], "List")
	a.store(list+"/"+name, o)
}

// putPerson is the object of somebody who has signed in, sub's; "" says no owner.
func (a *ownerAPI) putPerson(username, sub string) {
	status := map[string]any{"state": "Active", "strategy": "oidc", "principal": "human"}
	if sub != "" {
		status["ownerHash"] = storage.OwnerHash(username, ownerClaim(sub))
	}
	a.put(ownerPeople, people.Name(username), map[string]any{"spec": map[string]any{"username": username}, "status": status})
}

func (a *ownerAPI) putSession(name, username, sub string) {
	a.put(ownerSecrets, name, map[string]any{"annotations": map[string]any{
		storage.UsernameAnnotation: username, storage.ClaimAnnotation: ownerClaim(sub),
		storage.StrategyAnnotation: "oidc", storage.GroupsAnnotation: userinfo.HumanGroup,
	}})
}

// store gives o, the object at p, a new resourceVersion. The caller has the lock.
func (a *ownerAPI) store(p string, o map[string]any) {
	a.version++
	m := o["metadata"].(map[string]any)
	m["uid"], m["resourceVersion"] = "uid-"+path.Base(p), strconv.Itoa(a.version)
	a.objects[p] = o
}

// field is a text of the object's, "" when there is none.
func (a *ownerAPI) field(list, name string, fields ...string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, _, _ := unstructured.NestedString(a.objects[list+"/"+name], fields...)
	return s
}

// nameReason is the reason of the condition on a basic User, its only one.
func (a *ownerAPI) nameReason(user string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	all, _, _ := unstructured.NestedSlice(a.objects[ownerUsers+"/"+user], "status", "conditions")
	if len(all) == 0 {
		return ""
	}
	return fmt.Sprint(all[0].(map[string]any)["reason"])
}

// readObject is a request's object, which a typed client sends as protobuf.
func readObject(r *http.Request) map[string]any {
	body, _ := io.ReadAll(r.Body)
	if obj, kind, err := scheme.Codecs.UniversalDeserializer().Decode(body, nil, nil); err == nil {
		obj.GetObjectKind().SetGroupVersionKind(*kind)
		body, _ = json.Marshal(obj)
	}
	var o map[string]any
	_ = json.Unmarshal(body, &o)
	return o
}

func (a *ownerAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	p := strings.TrimSuffix(r.URL.Path, "/status")
	answer := func(code int, o any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(o)
	}
	refuse := func(code int, reason string) {
		answer(code, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": reason, "code": code,
			"details": map[string]any{"name": path.Base(p)}})
	}
	have, kind := a.objects[p], ownerKinds[p]
	switch {
	case strings.HasSuffix(p, "/tokenreviews"):
		answer(http.StatusCreated, map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "status": map[string]any{
			"authenticated": true, "audiences": []string{"authn"}, "user": map[string]any{"username": "system:serviceaccount:krateo-system:il"}}})
	case strings.HasSuffix(p, "/subjectaccessreviews"):
		answer(http.StatusCreated, map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview",
			"status": map[string]any{"allowed": true}})
	case r.Method == http.MethodGet && have != nil:
		answer(http.StatusOK, have)
	case r.Method == http.MethodGet && kind[1] != "" && !r.URL.Query().Has("watch"):
		items := []any{}
		for _, k := range slices.Sorted(maps.Keys(a.objects)) {
			if path.Dir(k) == p {
				items = append(items, a.objects[k])
			}
		}
		answer(http.StatusOK, map[string]any{"apiVersion": kind[0], "kind": kind[1],
			"metadata": map[string]any{"resourceVersion": strconv.Itoa(a.version)}, "items": items})
	case r.Method == http.MethodPost && kind[1] != "":
		o := readObject(r)
		name, _, _ := unstructured.NestedString(o, "metadata", "name")
		if a.objects[p+"/"+name] != nil {
			refuse(http.StatusConflict, "AlreadyExists")
			return
		}
		a.store(p+"/"+name, o)
		answer(http.StatusCreated, o)
	case r.Method == http.MethodPut && have != nil:
		o := readObject(r)
		now, _, _ := unstructured.NestedString(have, "metadata", "resourceVersion")
		if rv, _, _ := unstructured.NestedString(o, "metadata", "resourceVersion"); rv != "" && rv != now {
			refuse(http.StatusConflict, "Conflict")
			return
		}
		a.store(p, o)
		answer(http.StatusOK, o)
	case r.Method == http.MethodDelete && have != nil:
		delete(a.objects, p)
		answer(http.StatusOK, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Success"})
	default:
		refuse(http.StatusNotFound, "NotFound")
	}
}

// keepingComponents are main's components with people.keepOwner on or off.
func keepingComponents(rc *rest.Config, naming storage.Naming, keep bool) components {
	return newComponents(componentConfig{RestConfig: rc, Naming: naming, Log: zerolog.Nop(), CertDuration: time.Hour,
		KubernetesURL: "https://k8s.example", PeopleNamespace: "krateo-system", PeopleKeepOwner: keep})
}

// Every route that decides about a name asks its Person object whose it is, when
// its Secret is gone: with people.keepOwner on the name is refused to another
// identity than its owner, and off each one answers as before.
func TestRoutesKeepTheOwner(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	token := func(o jwtutil.CreateTokenOptions) string {
		o.Duration, o.KeyID, o.PrivateKey, o.Principal = time.Hour, "k", key, jwtutil.PrincipalHuman
		tok, err := jwtutil.CreateToken(o)
		require.NoError(t, err)
		return tok
	}
	admin := token(jwtutil.CreateTokenOptions{Username: "dora", Groups: []string{"admins", userinfo.HumanGroup, userinfo.StepUpGroup(2)},
		AuthTime: time.Now().Add(-time.Minute), AuthenticationMethods: []string{"password", "otp"}})
	identity := func(sub string) string {
		return `{"strategy":"oidc","issuer":"` + ownerIssuer + `","subject":"` + sub + `"}`
	}
	by := func(username, sub string) string {
		return `{"username":"` + username + `","claimant":` + identity(sub) + `}`
	}
	move := func(username, from, to string) string {
		return `{"username":"` + username + `","from":` + identity(from) + `,"to":` + identity(to) + `,"reason":"account_recreated","reference":"OPS-1"}`
	}
	delegated := url.Values{"grant_type": {delegate.GrantType}, "subject_token_type": {delegate.TokenTypeJWT},
		"subject_token": {token(jwtutil.CreateTokenOptions{Username: "john.doe", Groups: []string{"devs", userinfo.HumanGroup}})}}.Encode()
	exact := storage.Naming{Exact: true}

	for _, tc := range []struct {
		name, path, body string
		naming           storage.Naming
		on, off          string // the code, and a part of the answer
	}{
		{"check", usernames.Path, by("alice", "mallory"), exact, `200 "claimedBy":"another"`, `200 "available":true`},
		{"check, the owner", usernames.Path, by("alice", "a"), exact, `200 "claimedBy":"you"`, `200 "available":true`},
		{"reserve", usernames.ReservePath, by("alice", "mallory"), exact, `409 "NameClaimed"`, `200 "reserved":true`},
		// Somebody else is told "not released" either way: it is the owner who sees the difference.
		{"release, the owner", usernames.ReleasePath, by("alice", "a"), exact, `409 "NameInUse"`, `200 "released":false`},
		{"lookup", usernames.LookupPath, `{"identity":` + identity("b") + `}`, exact, `200 "username":"bob"`, `200 "usernames":[]`},
		{"end", sessions.EndPath, strings.TrimSuffix(by("alice", "mallory"), "}") + `,"block":false}`, exact, `409 "NameClaimed"`, `200 "ended":`},
		{"unblock", sessions.UnblockPath, by("alice", "mallory"), exact, `409 "NameClaimed"`, `200 `},
		{"retire", sessions.RetirePath, by("alice", "mallory"), exact, `409 "NameClaimed"`, `409 "NotBlocked"`},
		{"move, not from its owner", usernames.MovePath, move("alice", "mallory", "c"), exact, `409 "MoveFromMismatch"`, `409 "MoveNotHeld"`},
		{"move, to an owner of another name", usernames.MovePath, move("bob", "b", "a"), exact, `409 "MoveToHasName"`, `409 "MoveNotHeld"`},
		// Legacy names: the Secret found is johndoe's, so it doesn't say whose john.doe is.
		{"delegate", delegate.Path, delegated, storage.Naming{}, `403 "UsernameUnavailable"`, `500 "IssuanceFailed"`},
	} {
		for keep, want := range map[bool]string{true: tc.on, false: tc.off} {
			t.Run(fmt.Sprintf("%s, keepOwner %v", tc.name, keep), func(t *testing.T) {
				_, rc := newOwnerAPI(t)
				c := keepingComponents(rc, tc.naming, keep)
				healthy := int32(1)
				o := routeOptions{RestConfig: c.RequestConfig, Generator: &mintCounter{}, PrivateKey: key, KeyID: "k", JwtDuration: time.Hour,
					ServiceAccountAudience: "authn", SelfUsername: "authn", SnowplowURL: "http://127.0.0.1:1", Healthy: &healthy,
					Version: "test", ServiceName: "authn", Naming: tc.naming,
					People: c.People, Blocks: c.Blocks, Persons: c.Persons, Owners: c.Owners, PersonsNamespace: "krateo-system",
					UsernameMove: &UsernameMoveConfig{PeopleNamespace: "krateo-system", Record: func(*http.Request, auditlog.MoveRecord) {}}}
				served := buildInternalRoutes(o)
				if tc.path == usernames.MovePath || tc.path == delegate.Path {
					var err error
					served, err = buildRoutes(o)
					require.NoError(t, err)
				}
				h := auditlog.Middleware(routes.Serve(served, testLogger()))

				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				req.Header.Set("Authorization", "Bearer "+admin) // il's for the TokenReview
				req.Header.Set("Content-Type", "application/json")
				if tc.path == delegate.Path {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				resp := httptest.NewRecorder()
				h.ServeHTTP(resp, req)
				code, part, _ := strings.Cut(want, " ")
				assert.Equal(t, code, strconv.Itoa(resp.Code), resp.Body.String())
				assert.Contains(t, resp.Body.String(), part)
			})
		}
	}
}

// The exchange asks the Person object too, when the Secret is gone: a token from
// before the person's sign-in was ended gets nothing. Off, nothing says it ended.
// The break-glass exchange has the same lookup (sessionLookup).
func TestExchangeAsksWhenTheSignInWasEnded(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{userinfo.HumanGroup, userinfo.StepUpGroup(2)},
		AuthTime: time.Now().Add(-time.Second), Duration: time.Hour, KeyID: "k", PrivateKey: key, Principal: jwtutil.PrincipalHuman})
	require.NoError(t, err)
	for keep, want := range map[bool]int{true: http.StatusUnauthorized, false: http.StatusOK} {
		a, rc := newOwnerAPI(t)
		a.put(ownerPeople, people.Name("alice"), map[string]any{"spec": map[string]any{"username": "alice"},
			"status": map[string]any{"state": "Active", "strategy": "oidc", "principal": "human", "ownerHash": storage.OwnerHash("alice", ownerClaim("a")),
				"validAfter": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)}})
		c := keepingComponents(rc, storage.Naming{Exact: true}, keep)
		healthy := int32(1)
		served, err := buildRoutes(routeOptions{RestConfig: c.RequestConfig, Generator: &mintCounter{}, PrivateKey: key, KeyID: "k", JwtDuration: time.Hour,
			SelfUsername: "authn", SnowplowURL: "http://127.0.0.1:1", Healthy: &healthy, Version: "test", ServiceName: "authn", Naming: storage.Naming{Exact: true}, Owners: c.Owners,
			AudienceExchange: &exchange.Config{Audiences: []exchange.Audience{{Audience: "krateo-replay", TTL: time.Minute, StepUpMaxAge: time.Minute}}}})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, exchange.Path, strings.NewReader("audience=krateo-replay"))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp := httptest.NewRecorder()
		auditlog.Middleware(routes.Serve(served, testLogger())).ServeHTTP(resp, req)
		assert.Equal(t, want, resp.Code, "keepOwner %v: %s", keep, resp.Body.String())
	}
}

// The same at a sign-in and a step-up, whose generator reads the objects itself.
func TestSignInAndStepUpKeepTheOwner(t *testing.T) {
	for _, keep := range []bool{true, false} {
		_, rc := newOwnerAPI(t)
		gen := keepingComponents(rc, storage.Naming{Exact: true}, keep).Generator
		for _, sub := range []string{"a", "mallory"} {
			u := userinfo.NewDefaultUser("alice", "1", []string{"devs"}, nil)
			u.Subject = userinfo.Subject{Issuer: ownerIssuer, ID: sub}
			human := userinfo.NewHumanUser(u)
			_, signIn := gen.Generate(storage.StrategyOIDC, human)
			_, stepUp := gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(human, 2), 15*time.Minute)
			for name, err := range map[string]error{"sign-in": signIn, "step-up": stepUp} {
				require.Error(t, err, "there is no signer")
				refused := kubeconfig.RefusalOf(err) == kubeconfig.RefusalClaimed
				assert.Equal(t, keep && sub == "mallory", refused, "%s, %s, keepOwner %v: %v", name, sub, keep, err)
			}
		}
	}
}

// The pass over the basic Users says the same of a name that somebody from an
// identity source has.
func TestUserStatusAsksWithKeepOwner(t *testing.T) {
	for keep, want := range map[bool]string{true: "HeldByAnotherIdentity", false: "Available"} {
		a, rc := newOwnerAPI(t)
		a.put(ownerUsers, "alice", map[string]any{"spec": map[string]any{}})
		owners := keepingComponents(rc, storage.Naming{}, keep).Owners
		runUserStatus(t.Context(), rc, "krateo-system", storage.Naming{}, kubeconfig.RefusedNames{}, owners, zerolog.Nop())
		require.Eventually(t, func() bool { return a.nameReason("alice") != "" }, 20*time.Second, 20*time.Millisecond)
		assert.Equal(t, want, a.nameReason("alice"), "keepOwner %v", keep)
	}
}

// The real binary: main hands the setting to the components, and the reader to the
// routes, to the leader's reconcile and to its pass over the basic Users.
func TestMainHandsOnKeepOwner(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	a, rc := newOwnerAPI(t)
	a.put(ownerUsers, "alice", map[string]any{"spec": map[string]any{}})
	a.putPerson("carol", "")
	a.putSession("carol-clientconfig", "carol", "c")

	dir := t.TempDir()
	bin := filepath.Join(dir, "authn")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Stderr = os.Stderr
	require.NoError(t, build.Run())
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyFile, kubeconfigFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "kubeconfig")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600))
	require.NoError(t, os.WriteFile(kubeconfigFile, []byte(strings.Replace(kubeconfigYAML, "https://127.0.0.1:1", rc.Host, 1)), 0o600))

	internal := free(t)
	cmd := exec.CommandContext(t.Context(), bin, "--kubeconfig", kubeconfigFile, "--jwt-kid", "k", "--jwt-sign-key-file", keyFile,
		"--namespace", "krateo-system", "--port", free(t), "--internal-port", internal, "--edge-port", free(t))
	cmd.Env = append(os.Environ(), "AUTHN_PEOPLE_NAMESPACE=krateo-system", "AUTHN_PEOPLE_KEEP_OWNER=true", "AUTHN_EXACT_USERNAMES=true")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	require.NoError(t, cmd.Start())
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(out.String())
		}
	}()

	var got string
	require.Eventually(t, func() bool {
		req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+internal+usernames.Path, strings.NewReader(`{"username":"alice"}`))
		if err != nil {
			return false
		}
		req.Header.Set("Authorization", "Bearer t")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		got = string(body)
		return err == nil
	}, 30*time.Second, 200*time.Millisecond)
	assert.JSONEq(t, `{"available":false,"reason":"name_claimed"}`, got)

	assert.Eventually(t, func() bool { return a.nameReason("alice") == "HeldByAnotherIdentity" }, 30*time.Second, 200*time.Millisecond,
		"the pass over the basic Users")
	assert.Eventually(t, func() bool {
		return a.field(ownerPeople, people.Name("carol"), "status", "ownerHash") == storage.OwnerHash("carol", ownerClaim("c"))
	}, 30*time.Second, 200*time.Millisecond, "the reconcile")
}
