package people

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// signedIn is when a test's sign-in arrives, where it makes no difference.
var signedIn = at(0, 0)

func at(h, m int) time.Time { return time.Date(2026, 12, 23, h, m, 0, 0, time.UTC) }

// flaky fails its first n writes (Upsert or delete), then is the real store.
type flaky struct {
	Store
	mu    sync.Mutex
	fails int
	tries int
}

func (f *flaky) Upsert(ctx context.Context, u string, apply func(*Person) *Person) error {
	f.mu.Lock()
	f.tries++
	if f.fails > 0 {
		f.fails--
		f.mu.Unlock()
		return errors.New("writing the person: ServiceUnavailable (503)")
	}
	f.mu.Unlock()
	return f.Store.Upsert(ctx, u, apply)
}

// fakeClock is an After that fires at once and remembers what it was asked to wait.
type fakeClock struct {
	mu     sync.Mutex
	waited []time.Duration
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.waited = append(c.waited, d)
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

func (c *fakeClock) total() (sum time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range c.waited {
		sum += d
	}
	return
}

func realStore() (Store, *fakeStoreClient) {
	c := newClient()
	return NewStore(c, ns), &fakeStoreClient{c}
}

type fakeStoreClient struct {
	c interface{ Actions() []k8stesting.Action }
}

func writes(c *fakeStoreClient) (n int) {
	for _, a := range c.c.Actions() {
		if v := a.GetVerb(); v == "create" || v == "update" || v == "delete" {
			n++
		}
	}
	return
}

func TestIssuedGroupsLeavesOutMarksAndBoundsTheRest(t *testing.T) {
	in := []string{"devs", userinfo.HumanGroup, userinfo.StepUpGroup(2), userinfo.DelegatedGroup, "", "sre"}
	assert.Equal(t, []string{"devs", "sre"}, IssuedGroups(in))
	assert.Nil(t, IssuedGroups([]string{userinfo.HumanGroup}))

	long := string(make([]byte, MaxGroupLen+1))
	assert.Equal(t, []string{"a"}, IssuedGroups([]string{long, "a"}), "a group the CRD would refuse is left out")

	var many []string
	for i := 0; i < MaxGroups+10; i++ {
		many = append(many, "g"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	got := IssuedGroups(many)
	assert.Len(t, got, MaxGroups)
	assert.Equal(t, many[:MaxGroups], got, "the first ones, in order")
}

// With the option on the groups are written, without authn's marks; off, none
// is written and an existing value is removed at the next write.
func TestIssuedGroupsOptionOnAndOff(t *testing.T) {
	st, _ := realStore()
	on := &Recorder{Store: st, IncludeGroups: true, After: never}
	on.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(12, 0), []string{"devs", userinfo.HumanGroup, "sre"}, "")
	got, _ := st.Get(context.Background(), "alice")
	assert.Equal(t, []string{"devs", "sre"}, got.IssuedGroups)

	// A step-up leaves the session's groups as they were.
	on.SteppedUp(context.Background(), "alice", "oidc", "human", at(12, 30))
	got, _ = st.Get(context.Background(), "alice")
	assert.Equal(t, []string{"devs", "sre"}, got.IssuedGroups)

	// The option goes off: the next write removes the list.
	off := &Recorder{Store: st, After: never}
	off.SteppedUp(context.Background(), "alice", "oidc", "human", at(12, 40))
	got, _ = st.Get(context.Background(), "alice")
	assert.Empty(t, got.IssuedGroups)

	off.SignedIn(context.Background(), "bob", "oidc", "human", signedIn, at(12, 0), []string{"devs"}, "")
	got, _ = st.Get(context.Background(), "bob")
	assert.Empty(t, got.IssuedGroups, "never written with the option off")

	// A new sign-in replaces the list with the new groups.
	on.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(13, 0), []string{"sre"}, "")
	got, _ = st.Get(context.Background(), "alice")
	assert.Equal(t, []string{"sre"}, got.IssuedGroups)
}

// Consumers are triggered by a change of the object: every sign-in changes it,
// because credentialUntil does.
func TestEverySignInChangesTheObject(t *testing.T) {
	st, _ := realStore()
	r := &Recorder{Store: st, After: never}
	var seen []string
	for _, until := range []time.Time{at(12, 0), at(13, 0), at(14, 0)} {
		r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, until, []string{"devs"}, "")
		got, err := st.Get(context.Background(), "alice")
		require.NoError(t, err)
		seen = append(seen, got.CredentialUntil)
	}
	assert.Equal(t, []string{"2026-12-23T12:00:00Z", "2026-12-23T13:00:00Z", "2026-12-23T14:00:00Z"}, seen)
}

// The first write fails: the retry brings the object within a minute, and the
// sign-in did not wait for it.
func TestFailedWriteIsRetriedWithinAMinute(t *testing.T) {
	real, _ := realStore()
	st := &flaky{Store: real, fails: 1}
	clock := &fakeClock{}
	r := &Recorder{Store: st, After: clock.After, Log: zerolog.Nop()}

	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(12, 0), nil, "")
	r.Wait()
	got, err := real.Get(context.Background(), "alice")
	require.NoError(t, err)
	require.NotNil(t, got, "the retry wrote it")
	assert.Equal(t, Active, got.State)
	assert.Equal(t, []time.Duration{5 * time.Second}, clock.waited, "one retry, after about five seconds")
	assert.Less(t, clock.total(), time.Minute)
	assert.Equal(t, 0, r.Pending())
}

// The waits are about 5, 15 and 45 seconds, and the last failure is dropped
// with a log line that names nobody.
func TestRetriesAreBoundedAndTheLastIsLogged(t *testing.T) {
	real, _ := realStore()
	st := &flaky{Store: real, fails: 100}
	clock := &fakeClock{}
	var lines []string
	hook := zerolog.HookFunc(func(e *zerolog.Event, l zerolog.Level, msg string) { lines = append(lines, msg) })
	r := &Recorder{Store: st, After: clock.After, Log: zerolog.New(zerolog.Nop()).Hook(hook)}

	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(12, 0), nil, "")
	r.Wait()
	assert.Equal(t, []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}, clock.waited)
	assert.Equal(t, 4, st.tries, "the first write and three retries")
	assert.Equal(t, 0, r.Pending())
	assert.Contains(t, lines[len(lines)-1], "retries failed")
	got, _ := real.Get(context.Background(), "alice")
	assert.Nil(t, got)
}

// A later sign-in replaces an older pending one: the retry never writes the
// older state over the newer.
func TestALaterSignInReplacesAPendingOne(t *testing.T) {
	real, _ := realStore()
	st := &flaky{Store: real, fails: 1}
	gate := make(chan time.Time)
	r := &Recorder{Store: st, After: func(time.Duration) <-chan time.Time { return gate }, Log: zerolog.Nop()}

	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(12, 0), []string{"old"}, "") // fails, waits
	require.Equal(t, 1, r.Pending())
	r.SignedIn(context.Background(), "alice", "ldap", "human", signedIn, at(13, 0), []string{"new"}, "") // succeeds
	got, _ := real.Get(context.Background(), "alice")
	assert.Equal(t, "2026-12-23T13:00:00Z", got.CredentialUntil)

	gate <- time.Time{} // the retry wakes: nothing is waiting any more
	r.Wait()
	got, _ = real.Get(context.Background(), "alice")
	assert.Equal(t, "2026-12-23T13:00:00Z", got.CredentialUntil, "the older sign-in did not come back")
	assert.Equal(t, "ldap", got.Strategy)
	assert.Equal(t, 2, st.tries, "no write by the retry")
}

// Two failures of different kinds are both kept, and one failure of a kind
// replaces the older of its kind: the retry writes the newest of each, in one
// write.
func TestRetryKeepsTheNewestOfEachKind(t *testing.T) {
	real, _ := realStore()
	st := &flaky{Store: real, fails: 3}
	gate := make(chan time.Time, 1)
	r := &Recorder{Store: st, After: func(time.Duration) <-chan time.Time { return gate }, Log: zerolog.Nop()}

	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(12, 0), nil, "")
	r.SteppedUp(context.Background(), "alice", "oidc", "human", at(12, 15))
	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(13, 0), nil, "")
	gate <- time.Time{}
	r.Wait()
	got, err := real.Get(context.Background(), "alice")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "2026-12-23T13:00:00Z", got.CredentialUntil, "the newest sign-in")
	assert.Equal(t, "2026-12-23T12:15:00Z", got.StepUpUntil, "the step-up that was waiting too")
}

// A release that failed is retried, and a sign-in after it is not undone by it.
func TestFailedReleaseIsRetried(t *testing.T) {
	real, _ := realStore()
	require.NoError(t, (&Recorder{Store: real}).do(context.Background(), "r", []event{{kind: "reserve", apply: func(*Person, bool) *Person { return &Person{State: Reserved} }}}, false))
	st := &delFlaky{Store: real, fails: 1}
	clock := &fakeClock{}
	r := &Recorder{Store: st, After: clock.After, Log: zerolog.Nop()}
	r.Released(context.Background(), "r")
	r.Wait()
	got, _ := real.Get(context.Background(), "r")
	assert.Nil(t, got)
}

type delFlaky struct {
	Store
	fails int
}

func (d *delFlaky) DeleteReserved(ctx context.Context, u string) (bool, error) {
	if d.fails > 0 {
		d.fails--
		return false, errors.New("deleting the person: ServiceUnavailable (503)")
	}
	return d.Store.DeleteReserved(ctx, u)
}

// --- the reconcile ---

func sessionSecret(name, username, strategy string, groups []string, notAfter string) *corev1.Secret {
	ann := map[string]string{
		storage.UsernameAnnotation: username,
		storage.StrategyAnnotation: strategy,
		storage.GroupsAnnotation:   joinGroups(groups),
		storage.ClaimAnnotation:    storage.EncodeClaim(storage.Strategy(strategy), "https://idp", "sub-"+username),
	}
	if notAfter != "" {
		ann[storage.NotAfterAnnotation] = notAfter
	}
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "krateo-system", Annotations: ann}, Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"client-certificate-data": []byte("x")}}
}

func joinGroups(g []string) string {
	out := ""
	for i, x := range g {
		if i > 0 {
			out += "\n"
		}
		out += x
	}
	return out
}

func reservation(username string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: username + "-clientconfig", Namespace: "krateo-system", Annotations: map[string]string{
		storage.UsernameAnnotation: username,
		storage.ClaimAnnotation:    storage.EncodeClaim(storage.StrategyOIDC, "https://idp", "sub-"+username),
	}}, Type: corev1.SecretTypeOpaque}
}

func reconcileOpts(st Store, kc *fake.Clientset) ReconcileOptions {
	return ReconcileOptions{Client: kc, Namespaces: []string{"krateo-system", "", "krateo-system"}, Store: st, Naming: storage.Naming{Exact: true}, Log: zerolog.Nop()}
}

var humanGroups = []string{"devs", userinfo.HumanGroup, "sre"}

// The process died before the write (or the sign-in came before the upgrade):
// the reconcile creates the object from the Secret's annotations alone.
func TestReconcileCreatesTheObjectOfAnExistingSession(t *testing.T) {
	st, _ := realStore()
	kc := fake.NewSimpleClientset(
		sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z"),
		sessionSecret("svc-clientconfig", "svc", "serviceaccount", []string{"agents"}, "2026-12-23T12:00:00Z"),
		sessionSecret("nomarker-clientconfig", "nomarker", "oidc", []string{"devs"}, "2026-12-23T12:00:00Z"),
		sessionSecret("alice-clientconfig-stepup", "alice", "oidc", humanGroups, "2026-12-23T09:00:00Z"),
	)
	o := reconcileOpts(st, kc)
	o.IncludeGroups = true
	res, err := Reconcile(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Sessions: 1, Written: 1}, res)

	got, _ := st.Get(context.Background(), "alice")
	require.NotNil(t, got)
	assert.Equal(t, Active, got.State)
	assert.Equal(t, "oidc", got.Strategy)
	assert.Equal(t, "human", got.Principal)
	assert.Equal(t, "2026-12-23T12:00:00Z", got.CredentialUntil)
	assert.Equal(t, []string{"devs", "sre"}, got.IssuedGroups, "without authn's mark")
	for _, u := range []string{"svc", "nomarker"} {
		p, _ := st.Get(context.Background(), u)
		assert.Nil(t, p, u+": not a person's session")
	}
}

func TestReconcileWritesOnlyRealDifferences(t *testing.T) {
	st, sc := realStore()
	kc := fake.NewSimpleClientset(sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z"), reservation("bob"))
	o := reconcileOpts(st, kc)
	res, err := Reconcile(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, 2, res.Written)
	before := writes(sc)

	res, err = Reconcile(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Sessions: 1, Reservations: 1}, res)
	assert.Equal(t, before, writes(sc), "a second pass writes nothing")
}

func TestReconcileNeverTouchesBlockedOrValidAfter(t *testing.T) {
	st, _ := realStore()
	require.NoError(t, st.Upsert(context.Background(), "alice", func(*Person) *Person {
		return &Person{State: Blocked, ValidAfter: "2026-12-23T10:00:00Z", StepUpUntil: "2026-12-23T10:30:00Z", CredentialUntil: "2026-12-23T11:00:00Z"}
	}))
	kc := fake.NewSimpleClientset(sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	_, err := Reconcile(context.Background(), reconcileOpts(st, kc))
	require.NoError(t, err)
	got, _ := st.Get(context.Background(), "alice")
	assert.Equal(t, Blocked, got.State)
	assert.Equal(t, "2026-12-23T10:00:00Z", got.ValidAfter)
	assert.Equal(t, "2026-12-23T10:30:00Z", got.StepUpUntil)
}

// A Secret older than the object must not move the object back.
func TestReconcileDoesNotMoveCredentialUntilBack(t *testing.T) {
	st, _ := realStore()
	require.NoError(t, st.Upsert(context.Background(), "alice", func(*Person) *Person {
		return &Person{State: Active, Strategy: "ldap", CredentialUntil: "2026-12-23T14:00:00Z"}
	}))
	kc := fake.NewSimpleClientset(sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	_, err := Reconcile(context.Background(), reconcileOpts(st, kc))
	require.NoError(t, err)
	got, _ := st.Get(context.Background(), "alice")
	assert.Equal(t, "2026-12-23T14:00:00Z", got.CredentialUntil)
	assert.Equal(t, "ldap", got.Strategy)
}

func TestReconcileReservationsAndTheirEnd(t *testing.T) {
	st, _ := realStore()
	// carol's reservation is gone (her object remains), dave's is there.
	require.NoError(t, st.Upsert(context.Background(), "carol", func(*Person) *Person { return &Person{State: Reserved} }))
	require.NoError(t, st.Upsert(context.Background(), "dave", func(*Person) *Person { return &Person{State: Reserved} }))
	// erin is Active and has no Secret: only a Reserved object is ever deleted.
	require.NoError(t, st.Upsert(context.Background(), "erin", func(*Person) *Person { return &Person{State: Active} }))
	kc := fake.NewSimpleClientset(reservation("dave"), reservation("frank"))

	res, err := Reconcile(context.Background(), reconcileOpts(st, kc))
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Reservations: 2, Written: 1, Deleted: 1}, res)
	for u, want := range map[string]State{"dave": Reserved, "frank": Reserved, "erin": Active} {
		p, _ := st.Get(context.Background(), u)
		require.NotNil(t, p, u)
		assert.Equal(t, want, p.State, u)
	}
	p, _ := st.Get(context.Background(), "carol")
	assert.Nil(t, p, "a Reserved object whose reservation is gone")
}

// A person who signed in has a session where the reservation was: the object
// becomes Active, and is not deleted.
func TestReconcileTurnsAReservationIntoActive(t *testing.T) {
	st, _ := realStore()
	require.NoError(t, st.Upsert(context.Background(), "alice", func(*Person) *Person { return &Person{State: Reserved} }))
	kc := fake.NewSimpleClientset(sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	res, err := Reconcile(context.Background(), reconcileOpts(st, kc))
	require.NoError(t, err)
	assert.Equal(t, 0, res.Deleted)
	got, _ := st.Get(context.Background(), "alice")
	assert.Equal(t, Active, got.State)
}

func TestReconcileGroupsOnAndOff(t *testing.T) {
	st, _ := realStore()
	kc := fake.NewSimpleClientset(sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	o := reconcileOpts(st, kc)
	o.IncludeGroups = true
	_, err := Reconcile(context.Background(), o)
	require.NoError(t, err)
	got, _ := st.Get(context.Background(), "alice")
	assert.Equal(t, []string{"devs", "sre"}, got.IssuedGroups)

	o.IncludeGroups = false
	res, err := Reconcile(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, 1, res.Written, "the value is removed")
	got, _ = st.Get(context.Background(), "alice")
	assert.Empty(t, got.IssuedGroups)
}

func TestAccountOf(t *testing.T) {
	claim := func(s storage.Strategy, iss, id string) string { return storage.EncodeClaim(s, iss, id) }
	long := strings.Repeat("a", MaxAccountIDLen)
	for name, tc := range map[string]struct {
		claim string
		want  Account
	}{
		"oidc":                {claim(storage.StrategyOIDC, "https://idp", "id-1"), Account{"https://idp", "id-1"}},
		"quotes and a slash":  {claim(storage.StrategyOIDC, `https://idp/"a"`, `i\\d`), Account{`https://idp/"a"`, `i\\d`}},
		"the longest id":      {claim(storage.StrategyOIDC, "https://idp", long), Account{"https://idp", long}},
		"a longer id":         {claim(storage.StrategyOIDC, "https://idp", long+"a"), Account{}},
		"a longer issuer":     {claim(storage.StrategyOIDC, strings.Repeat("i", MaxIssuerLen+1), "id-1"), Account{}},
		"a control character": {claim(storage.StrategyOIDC, "https://idp", "id\n1"), Account{}},
		"no id":               {claim(storage.StrategyOIDC, "https://idp", ""), Account{}},
		"no issuer":           {claim(storage.StrategyOIDC, "", "id-1"), Account{}},
		"ldap":                {claim(storage.StrategyLDAP, "ldap://x", "uid=a"), Account{}},
		"oauth":               {claim(storage.StrategyOAuth, "https://git", "1"), Account{}},
		"no claim":            {"", Account{}},
		"not a claim":         {`["oidc","https://idp"]`, Account{}},
	} {
		assert.Equal(t, tc.want, AccountOf(tc.claim), name)
	}
}

// status.account follows the last sign-in, and never stands beside a sign-in
// that isn't its own.
func TestAccountOptionOnAndOff(t *testing.T) {
	ctx := context.Background()
	st, _ := realStore()
	claim := func(id string) string { return storage.EncodeClaim(storage.StrategyOIDC, "https://idp", id) }
	account := func(u string) Account {
		p, err := st.Get(ctx, u)
		require.NoError(t, err)
		require.NotNil(t, p)
		return p.Account
	}
	on := &Recorder{Store: st, IncludeAccount: true, After: never}
	on.SignedIn(ctx, "alice", "oidc", "human", signedIn, at(12, 0), []string{"devs"}, claim("id-1"))
	assert.Equal(t, Account{"https://idp", "id-1"}, account("alice"))
	p, _ := st.Get(ctx, "alice")
	assert.Empty(t, p.IssuedGroups, "one option doesn't switch the other on")

	on.SteppedUp(ctx, "alice", "oidc", "human", at(12, 30))
	assert.Equal(t, Account{"https://idp", "id-1"}, account("alice"), "a step-up leaves it")
	on.SignedIn(ctx, "alice", "oidc", "human", signedIn, at(13, 0), nil, claim("id-2"))
	assert.Equal(t, Account{"https://idp", "id-2"}, account("alice"), "another account with the name")
	on.SignedIn(ctx, "alice", "ldap", "human", signedIn, at(14, 0), nil, storage.EncodeClaim(storage.StrategyLDAP, "ldap://x", "uid=a"))
	assert.Zero(t, account("alice"), "another strategy removes it")

	on.SignedIn(ctx, "alice", "oidc", "human", signedIn, at(15, 0), nil, claim("id-2"))
	off := &Recorder{Store: st, After: never}
	off.SteppedUp(ctx, "alice", "oidc", "human", at(15, 10))
	assert.Zero(t, account("alice"), "off, the next write removes it")
	off.SignedIn(ctx, "bob", "oidc", "human", signedIn, at(12, 0), nil, claim("id-3"))
	assert.Zero(t, account("bob"), "off, never written")
}

func TestReconcileAccountOnAndOff(t *testing.T) {
	ctx := context.Background()
	st, _ := realStore()
	kc := fake.NewSimpleClientset(
		sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z"),
		sessionSecret("bob-clientconfig", "bob", "oidc", humanGroups, "2026-12-23T12:00:00Z"),
	)
	// bob signed in again since, with another account: the Secret read is the older one.
	(&Recorder{Store: st, IncludeAccount: true, After: never}).SignedIn(ctx, "bob", "oidc", "human", signedIn,
		time.Date(2026, 12, 23, 13, 0, 0, 0, time.UTC), nil, storage.EncodeClaim(storage.StrategyOIDC, "https://idp", "newer"))
	o := reconcileOpts(st, kc)
	o.IncludeAccount = true
	res, err := Reconcile(ctx, o)
	require.NoError(t, err)
	assert.Equal(t, 1, res.Written)
	got, _ := st.Get(ctx, "alice")
	assert.Equal(t, Account{"https://idp", "sub-alice"}, got.Account)
	got, _ = st.Get(ctx, "bob")
	assert.Equal(t, Account{"https://idp", "newer"}, got.Account, "never back to an older sign-in's")
	res, err = Reconcile(ctx, o)
	require.NoError(t, err)
	assert.Zero(t, res.Written, "nothing differs any more")

	o.IncludeAccount = false
	res, err = Reconcile(ctx, o)
	require.NoError(t, err)
	assert.Equal(t, 2, res.Written, "the values are removed")
	got, _ = st.Get(ctx, "alice")
	assert.Zero(t, got.Account)
}

// A blocked person's object holds neither the groups nor the account, whichever
// way it is written, and has them again once the block is lifted.
func TestABlockedPersonHasNeitherGroupsNorAccount(t *testing.T) {
	ctx := context.Background()
	st, _ := realStore()
	sec := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	kc := fake.NewSimpleClientset(sec)
	o := reconcileOpts(st, kc)
	o.IncludeGroups, o.IncludeAccount = true, true
	pass := func() ReconcileResult {
		res, err := Reconcile(ctx, o)
		require.NoError(t, err)
		return res
	}
	has := func(want bool, when string) {
		p, err := st.Get(ctx, "alice")
		require.NoError(t, err)
		require.NotNil(t, p)
		assert.Equal(t, want, len(p.IssuedGroups) > 0, "the groups, %s", when)
		assert.Equal(t, want, p.Account != Account{}, "the account, %s", when)
	}
	pass()
	has(true, "active")
	_, _, err := Block(ctx, st, "alice", "2026-12-23T10:00:00Z")
	require.NoError(t, err)
	has(false, "blocked")

	pass() // gives the Secret the block it lacks
	pass()
	has(false, "after the reconcile")
	assert.Zero(t, pass().Written, "and nothing differs any more")
	r := &Recorder{Store: st, IncludeGroups: true, IncludeAccount: true, After: never}
	r.SteppedUp(ctx, "alice", "oidc", "human", at(12, 0))
	r.SignedIn(ctx, "alice", "oidc", "human", signedIn, at(12, 0), []string{"devs"}, storage.EncodeClaim(storage.StrategyOIDC, "https://idp", "id-1"))
	has(false, "after a write that was under way")

	// An object from before this rule loses them at the next pass.
	require.NoError(t, st.Upsert(ctx, "alice", func(cur *Person) *Person {
		next := *cur
		next.IssuedGroups, next.Account = []string{"devs"}, Account{"https://idp", "id-1"}
		return &next
	}))
	has(true, "planted")
	pass()
	has(false, "after the next pass")

	now, err := kc.CoreV1().Secrets("krateo-system").Get(ctx, "alice-clientconfig", metav1.GetOptions{})
	require.NoError(t, err)
	delete(now.Annotations, storage.BlockedAnnotation)
	_, err = kc.CoreV1().Secrets("krateo-system").Update(ctx, now, metav1.UpdateOptions{})
	require.NoError(t, err)
	_, err = Unblock(ctx, st, "alice", true, false)
	require.NoError(t, err)
	r.SignedIn(ctx, "alice", "oidc", "human", signedIn, at(13, 0), []string{"devs"}, storage.EncodeClaim(storage.StrategyOIDC, "https://idp", "id-1"))
	has(true, "unblocked and signed in again")
}

func TestReconcileListsPageByPageAndOnFailureDeletesNothing(t *testing.T) {
	st, _ := realStore()
	var objs []*corev1.Secret
	for _, u := range []string{"a1", "a2", "a3", "a4", "a5"} {
		objs = append(objs, sessionSecret(u+"-clientconfig", u, "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	}
	kc := fake.NewSimpleClientset()
	for _, s := range objs {
		_, err := kc.CoreV1().Secrets("krateo-system").Create(context.Background(), s, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	o := reconcileOpts(st, kc)
	o.PageSize = 2
	res, err := Reconcile(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, 5, res.Sessions)

	// A list that fails: a Reserved object whose Secret could not be seen is not deleted.
	require.NoError(t, st.Upsert(context.Background(), "gone", func(*Person) *Person { return &Person{State: Reserved} }))
	kc.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("boom")
	})
	_, err = Reconcile(context.Background(), o)
	require.Error(t, err)
	p, _ := st.Get(context.Background(), "gone")
	assert.NotNil(t, p)
}

// status.signInEnded: false from a sign-in on, true once it was ended, false
// again after the next one, and never lost to a record that comes late.
func TestSignInEnded(t *testing.T) {
	ctx := context.Background()
	st, _ := realStore()
	r := &Recorder{Store: st, After: never}
	ended := func() Ended {
		p, err := st.Get(ctx, "alice")
		require.NoError(t, err)
		require.NotNil(t, p)
		return p.SignInEnded
	}
	in := func(arrived time.Time) {
		r.SignedIn(ctx, "alice", "oidc", "human", arrived, at(23, 0), nil, "")
	}
	in(at(10, 0))
	assert.Equal(t, EndedNo, ended())
	r.SteppedUp(ctx, "alice", "oidc", "human", at(10, 30))
	assert.Equal(t, EndedNo, ended(), "a step-up leaves it")

	require.NoError(t, NoteValidAfter(ctx, st, "alice", Stamp(at(11, 0)), true))
	assert.Equal(t, EndedYes, ended())
	p, _ := st.Get(ctx, "alice")
	assert.Equal(t, Stamp(at(23, 0)), p.CredentialUntil, "the certificate is accepted until then")
	r.SteppedUp(ctx, "alice", "oidc", "human", at(11, 30))
	assert.Equal(t, EndedYes, ended(), "a step-up leaves it")

	in(at(10, 59)) // the sign-out came between this sign-in and its record
	assert.Equal(t, EndedYes, ended())
	in(at(11, 0)) // the first moment that counts
	assert.Equal(t, EndedNo, ended())

	require.NoError(t, NoteValidAfter(ctx, st, "alice", Stamp(at(10, 0)), false))
	assert.Equal(t, EndedNo, ended(), "an earlier limit ends nothing")

	_, _, err := Block(ctx, st, "alice", Stamp(at(12, 0)))
	require.NoError(t, err)
	assert.Equal(t, EndedYes, ended())
	_, err = Unblock(ctx, st, "alice", true, false)
	require.NoError(t, err)
	assert.Equal(t, EndedYes, ended(), "an unblock gives no sign-in back")

	// A name nobody signed in with says nothing.
	_, _, err = Block(ctx, st, "nobody", Stamp(at(12, 0)))
	require.NoError(t, err)
	require.NoError(t, st.Upsert(ctx, "held", func(*Person) *Person { return &Person{State: Reserved} }))
	require.NoError(t, NoteValidAfter(ctx, st, "held", Stamp(at(12, 0)), true))
	for _, u := range []string{"nobody", "held"} {
		p, _ := st.Get(ctx, u)
		assert.Equal(t, EndedUnknown, p.SignInEnded, u)
	}
}

// The reconcile corrects it from the Secret, also on an object that has none.
func TestReconcileSignInEnded(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, issuedAt, validAfter string
		want                       Ended
	}{
		{"no limit", "2026-12-23T10:00:00Z", "", EndedNo},
		{"no limit, no issue time", "", "", EndedNo},
		{"issued before the limit", "2026-12-23T10:00:00Z", "2026-12-23T10:00:01Z", EndedYes},
		{"issued at the limit", "2026-12-23T10:00:01Z", "2026-12-23T10:00:01Z", EndedNo},
		{"no issue time", "", "2026-12-23T10:00:01Z", EndedYes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, _ := realStore()
			sec := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z")
			if tc.issuedAt != "" {
				sec.Annotations[storage.IssuedAtAnnotation] = tc.issuedAt
			}
			if tc.validAfter != "" {
				sec.Annotations["authn.krateo.io/valid-after"] = tc.validAfter
			}
			o := reconcileOpts(st, fake.NewSimpleClientset(sec))
			require.NoError(t, st.Upsert(ctx, "alice", func(*Person) *Person {
				return &Person{State: Active, Strategy: "oidc", Principal: "human", CredentialUntil: "2026-12-23T12:00:00Z", ValidAfter: tc.validAfter}
			}))
			_, err := Reconcile(ctx, o)
			require.NoError(t, err)
			p, _ := st.Get(ctx, "alice")
			assert.Equal(t, tc.want, p.SignInEnded)
			res, err := Reconcile(ctx, o)
			require.NoError(t, err)
			assert.Zero(t, res.Written, "nothing differs any more")

			// The object knows a newer sign-in than the Secret read: left alone.
			require.NoError(t, st.Upsert(ctx, "alice", func(cur *Person) *Person {
				cur.CredentialUntil, cur.SignInEnded = "2026-12-23T13:00:00Z", EndedNo
				return cur
			}))
			_, err = Reconcile(ctx, o)
			require.NoError(t, err)
			p, _ = st.Get(ctx, "alice")
			assert.Equal(t, EndedNo, p.SignInEnded)
		})
	}
}
