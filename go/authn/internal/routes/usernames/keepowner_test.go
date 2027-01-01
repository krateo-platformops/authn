package usernames

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

// keeping is an authn with people.keepOwner: the real routes, recorder, reader,
// name guard and store, on a cluster that holds the Secrets and one that holds the
// Person objects.
type keeping struct {
	t      *testing.T
	c      *cluster
	rc     *rest.Config
	people *dynfake.FakeDynamicClient
	store  people.Store
	rec    *people.Recorder
	block  *people.Blocker
}

func newKeeping(t *testing.T) *keeping {
	t.Helper()
	k := &keeping{t: t}
	k.c, k.rc = newCluster(t, optedInBoth)
	k.people = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{people.GVR: "PersonList"})
	k.store = people.NewStore(k.people, "people")
	k.rec = &people.Recorder{Store: k.store, Log: zerolog.Nop(), KeepOwner: true, After: func(time.Duration) <-chan time.Time { return nil }}
	k.block = &people.Blocker{Store: k.store}
	return k
}

func (k *keeping) signIn(username, sub string) error {
	k.t.Helper()
	signer, _ := configtest.FakeSigner(k.t)
	lookup, err := kubeconfig.NewNameLookup(k.rc, k.block)
	require.NoError(k.t, err)
	gen := kubeconfig.NewGenerator(nil,
		kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"), kubeconfig.Log(zerolog.Nop()),
		kubeconfig.Lookup(lookup), kubeconfig.Storage(storage.NewStore(k.rc, exactNaming)), kubeconfig.Naming(exactNaming),
		kubeconfig.CSRClient(signer), kubeconfig.CertDuration(time.Hour), kubeconfig.People(k.rec), kubeconfig.Blocks(k.block))
	u := userinfo.NewDefaultUser(username, "random", []string{"devs"}, nil)
	u.Subject = userinfo.Subject{Issuer: issuer, ID: sub}
	issued, err := gen.Generate(storage.StrategyOIDC, userinfo.NewHumanUser(u))
	if err == nil {
		issued.Record()
	}
	return err
}

func (k *keeping) ask(path, body string) (int, map[string]any) {
	k.t.Helper()
	rec := ask(k.t, k.rc, Options{People: k.rec, Persons: k.block, Owners: k.block}, path, body)
	out := map[string]any{}
	require.NoError(k.t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return rec.Code, out
}

// removeSecrets deletes every Secret.
func (k *keeping) removeSecrets() {
	k.c.mu.Lock()
	defer k.c.mu.Unlock()
	clear(k.c.secrets)
}

func (k *keeping) person(username string) *people.Person {
	k.t.Helper()
	p, err := k.store.Get(k.t.Context(), username)
	require.NoError(k.t, err)
	return p
}

func (k *keeping) fail(verb string, err *error) {
	k.people.PrependReactor(verb, "people", func(k8stesting.Action) (bool, runtime.Object, error) {
		return *err != nil, nil, *err
	})
}

// Without a Secret the Person object decides: its owner comes in, with what was
// ended still ended, everybody else is refused, a blocked person stays out, and a
// reserved name stays reserved.
func TestWithoutASecretThePersonObjectDecides(t *testing.T) {
	k := newKeeping(t)
	require.NoError(t, k.signIn("alice", "a"))
	require.NoError(t, k.signIn("bob", "b"))
	code, _ := k.ask(ReservePath, oidcBody("carol", "c"))
	require.Equal(t, http.StatusOK, code)
	limit := endpoints.FormatValidAfter(time.Now().Add(-time.Minute))
	require.NoError(t, people.NoteValidAfter(t.Context(), k.store, "alice", limit, true))
	_, _, err := people.Block(t.Context(), k.store, "bob", limit)
	require.NoError(t, err)
	k.removeSecrets()

	for _, name := range []string{"alice", "bob", "carol"} {
		require.Error(t, k.signIn(name, "mallory"), name)
		code, _ = k.ask(ReservePath, oidcBody(name, "mallory"))
		assert.Equal(t, http.StatusConflict, code, name)
		code, out := k.ask(Path, oidcBody(name, "mallory"))
		assert.Equal(t, http.StatusOK, code, name)
		assert.Equal(t, false, out["available"], name)
		code, out = k.ask(ReleasePath, oidcBody(name, "mallory"))
		assert.Equal(t, http.StatusOK, code, name)
		assert.Equal(t, false, out["released"], name)
	}
	require.Error(t, k.signIn("bob", "b"), "blocked")
	assert.Zero(t, k.c.held(), "nothing was written for any of them")

	require.NoError(t, k.signIn("alice", "a"))
	sec, ok := k.c.secret("alice-clientconfig")
	require.True(t, ok)
	assert.Equal(t, limit, sec.Annotations[endpoints.ValidAfterAnnotation])
	require.NoError(t, k.signIn("carol", "c"), "reserved for her")
	require.NoError(t, k.signIn("dave", "d"), "a name nobody has")
	assert.Equal(t, people.Active, k.person("carol").State)
}

// Two accounts at the same moment, for a name without a Secret: only the owner
// comes in.
func TestTwoAccountsAtOnceForANameWithoutASecret(t *testing.T) {
	k := newKeeping(t)
	require.NoError(t, k.signIn("alice", "a"))
	k.removeSecrets()
	var owner, other error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); other = k.signIn("alice", "mallory") }()
	go func() { defer wg.Done(); owner = k.signIn("alice", "a") }()
	wg.Wait()
	require.NoError(t, owner)
	assert.Equal(t, kubeconfig.RefusalClaimed, kubeconfig.RefusalOf(other))
	sec, _ := k.c.secret("alice-clientconfig")
	assert.True(t, storage.SameClaim(storage.EncodeClaim(storage.StrategyOIDC, issuer, "a"), sec.Annotations[storage.ClaimAnnotation]))
}

// A release that deleted the Secret and not the object is an error: the name is
// still the identity's, and a repeat finishes it.
func TestAReleaseStoppedBetweenItsWritesIsFinishedByARepeat(t *testing.T) {
	k := newKeeping(t)
	code, _ := k.ask(ReservePath, oidcBody("alice", "a"))
	require.Equal(t, http.StatusOK, code)
	down := errors.New("down")
	k.fail("delete", &down)
	code, _ = k.ask(ReleasePath, oidcBody("alice", "a"))
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Zero(t, k.c.held(), "the Secret went first")
	assert.Equal(t, kubeconfig.RefusalClaimed, kubeconfig.RefusalOf(k.signIn("alice", "b")))

	down = nil
	code, out := k.ask(ReleasePath, oidcBody("alice", "a"))
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, out["released"])
	assert.Nil(t, k.person("alice"))
	code, out = k.ask(ReleasePath, oidcBody("alice", "a"))
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, false, out["released"], "nothing left")
	require.NoError(t, k.signIn("alice", "b"), "free")
}

// A reserve that wrote the Secret and not the object holds the name, and a repeat
// notes the owner.
func TestAReserveStoppedBetweenItsWritesIsFinishedByARepeat(t *testing.T) {
	k := newKeeping(t)
	down := errors.New("down")
	k.fail("create", &down)
	code, _ := k.ask(ReservePath, oidcBody("alice", "a"))
	require.Equal(t, http.StatusOK, code)
	assert.Nil(t, k.person("alice"))
	assert.Equal(t, kubeconfig.RefusalClaimed, kubeconfig.RefusalOf(k.signIn("alice", "b")))

	down = nil
	code, _ = k.ask(ReservePath, oidcBody("alice", "a"))
	require.Equal(t, http.StatusOK, code)
	k.removeSecrets()
	code, out := k.ask(ReservePath, oidcBody("alice", "a"))
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, out["changed"], "the Secret is made again")
	assert.Equal(t, 1, k.c.held())
}

// A name somebody has signed in under isn't released for the lack of a Secret, nor
// after the Secret was reserved again.
func TestANameInUseIsNotReleasedWithoutItsSecret(t *testing.T) {
	k := newKeeping(t)
	require.NoError(t, k.signIn("alice", "a"))
	k.removeSecrets()
	code, _ := k.ask(ReleasePath, oidcBody("alice", "a"))
	assert.Equal(t, http.StatusConflict, code)
	code, _ = k.ask(ReservePath, oidcBody("alice", "a"))
	require.Equal(t, http.StatusOK, code)
	code, _ = k.ask(ReleasePath, oidcBody("alice", "a"))
	assert.Equal(t, http.StatusConflict, code)
	assert.NotNil(t, k.person("alice"))
}

// Nobody gets a name while its Person object can't be read.
func TestWithoutThePersonObjectsNobodyGetsAName(t *testing.T) {
	k := newKeeping(t)
	down := errors.New("down")
	k.fail("get", &down)
	require.Error(t, k.signIn("alice", "a"))
	for _, path := range []string{Path, ReservePath, ReleasePath} {
		code, _ := k.ask(path, oidcBody("alice", "a"))
		assert.Equal(t, http.StatusServiceUnavailable, code, path)
	}
	assert.Zero(t, k.c.held())
}

// An object without the last write: a Secret that is there decides.
func TestAnOlderObjectDoesNotOverruleTheSecret(t *testing.T) {
	k := newKeeping(t)
	require.NoError(t, k.signIn("alice", "a"))
	old := *k.person("alice")
	old.OwnerHash = storage.OwnerHash("alice", storage.EncodeClaim(storage.StrategyOIDC, issuer, "before"))
	require.NoError(t, k.store.Upsert(t.Context(), "alice", func(*people.Person) *people.Person { return &old }))
	require.NoError(t, k.signIn("alice", "a"))
	require.Error(t, k.signIn("alice", "before"))
	assert.Equal(t, old.OwnerHash, k.person("alice").OwnerHash, "neither is corrected")
}

// A release that frees a name only its Person object held is a change in the audit
// record; its repeat, which finds nothing, is none.
func TestAReleaseOfTheObjectAloneIsAChange(t *testing.T) {
	k := newKeeping(t)
	code, _ := k.ask(ReservePath, oidcBody("carol", "c"))
	require.Equal(t, http.StatusOK, code)
	k.removeSecrets()
	for _, nothing := range []bool{false, true} {
		ar, rec := auditlogtest.New(t)
		h := ReleaseRoute(k.rc, Options{Audience: "authn", Audit: ar, People: k.rec, Persons: k.block, Owners: k.block}).Handler()
		req := httptest.NewRequest(http.MethodPost, ReleasePath, strings.NewReader(oidcBody("carol", "c")))
		req.Header.Set("Authorization", "Bearer t")
		resp := httptest.NewRecorder()
		auditlog.Middleware(h).ServeHTTP(resp, req)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		r := only(t, rec)
		assert.Equal(t, audit.OutcomeSuccess, auditlogtest.String(r, audit.KeyOutcome))
		assert.Equal(t, nothing, has(r, audit.KeyNoChange))
		assert.False(t, has(r, "krateo.audit.object_ref.uid"), "no Secret was deleted")
		assert.Nil(t, k.person("carol"))
	}
}
