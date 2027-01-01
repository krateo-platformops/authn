package people

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
)

var (
	onlyMarks    = []string{userinfo.HumanGroup, userinfo.StepUpGroup(2)}
	tooLongGroup = strings.Repeat("g", MaxGroupLen+1)
)

func manyGroups(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("g%03d", i)
	}
	return out
}

// said is what an object says about the groups: the two fields, as stored.
type said map[string]any

var unknown = said{}

func groupsSaid(list ...any) said {
	if list == nil {
		list = []any{}
	}
	return said{"issuedGroups": list}
}

func (s said) incomplete() said {
	return said{"issuedGroups": s["issuedGroups"], "issuedGroupsIncomplete": true}
}

func anyOf(list []string) []any {
	out := make([]any, len(list))
	for i, g := range list {
		out[i] = g
	}
	return out
}

func storedGroups(t *testing.T, c *dynfake.FakeDynamicClient, username string) said {
	t.Helper()
	status, _, err := unstructured.NestedMap(raw(t, c, username).Object, "status")
	require.NoError(t, err)
	out := said{}
	for _, k := range []string{"issuedGroups", "issuedGroupsIncomplete"} {
		if v, ok := status[k]; ok {
			out[k] = v
		}
	}
	return out
}

// plant stores p as it is.
func plant(t *testing.T, st Store, username string, p Person) {
	t.Helper()
	require.NoError(t, st.Upsert(t.Context(), username, func(*Person) *Person { return &p }))
}

func secretClient(t *testing.T, secs ...*corev1.Secret) *fake.Clientset {
	t.Helper()
	kc := fake.NewSimpleClientset()
	for _, s := range secs {
		_, err := kc.CoreV1().Secrets(s.Namespace).Create(t.Context(), s, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	return kc
}

// okf-feature: person-objects
func TestIssuedGroups(t *testing.T) {
	long := strings.Repeat("g", MaxGroupLen)
	full := manyGroups(MaxGroups)
	for name, tc := range map[string]struct {
		in, want   []string
		incomplete bool
	}{
		"groups and marks":              {[]string{"devs", userinfo.HumanGroup, userinfo.StepUpGroup(2), userinfo.DelegatedGroup, "", "sre"}, []string{"devs", "sre"}, false},
		"nothing":                       {nil, []string{}, false},
		"only marks":                    {onlyMarks, []string{}, false},
		"an empty string":               {[]string{""}, []string{}, false},
		"the longest name":              {[]string{long, "a"}, []string{long, "a"}, false},
		"a longer name":                 {[]string{tooLongGroup, "a"}, []string{"a"}, true},
		"only a longer name":            {[]string{userinfo.HumanGroup, tooLongGroup}, []string{}, true},
		"a full list":                   {full, full, false},
		"a full list and then marks":    {append(manyGroups(MaxGroups), append([]string{""}, onlyMarks...)...), full, false},
		"one more than a full list":     {manyGroups(MaxGroups + 1), full, true},
		"a longer name after it":        {append(manyGroups(MaxGroups), tooLongGroup), full, true},
		"a longer name inside the list": {append([]string{tooLongGroup}, full...), full, true},
	} {
		t.Run(name, func(t *testing.T) {
			got, incomplete := IssuedGroups(tc.in)
			assert.Equal(t, tc.want, got) // an empty list isn't a nil one
			assert.Equal(t, tc.incomplete, incomplete)
		})
	}
}

// An object, the Person read from it and the object written from that say the
// same, and two different ones are never the same content.
func TestGroupsRoundTrip(t *testing.T) {
	states := map[string]said{
		"unknown": unknown, "none": groupsSaid(), "some": groupsSaid("devs", "sre"),
		"none, incomplete": groupsSaid().incomplete(), "some, incomplete": groupsSaid("devs", "sre").incomplete(),
	}
	read := map[string]*Person{}
	for name, s := range states {
		status := map[string]any{"state": "Active"}
		for k, v := range s {
			status[k] = v
		}
		p, err := fromObject(&unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"username": "alice"}, "status": status}})
		require.NoError(t, err)
		assert.Equal(t, s["issuedGroups"] == nil, p.IssuedGroups == nil, name)
		assert.Equal(t, status, toObject(ns, Name("alice"), p, nil).Object["status"], name)
		read[name] = p
	}
	for a, pa := range read {
		for b, pb := range read {
			assert.Equal(t, a == b, sameContent(pa, pb), "%s and %s", a, b)
		}
	}

	// What authn never writes: no list beside the mark, a false, and no list of names.
	for name, tc := range map[string]struct {
		status map[string]any
		want   said
	}{
		"the mark alone": {map[string]any{"issuedGroupsIncomplete": true}, unknown},
		"false":          {map[string]any{"issuedGroups": []any{}, "issuedGroupsIncomplete": false}, groupsSaid()},
		"null":           {map[string]any{"issuedGroups": nil}, unknown},
		"not a list":     {map[string]any{"issuedGroups": "devs"}, unknown},
		"not names":      {map[string]any{"issuedGroups": []any{int64(1)}}, unknown},
	} {
		p, err := fromObject(&unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"username": "alice"}, "status": tc.status}})
		require.NoError(t, err, name)
		want := map[string]any{"state": ""}
		for k, v := range tc.want {
			want[k] = v
		}
		assert.Equal(t, want, toObject(ns, Name("alice"), p, nil).Object["status"], name)
	}
	p := &Person{State: Active, GroupsIncomplete: true}
	assert.Equal(t, map[string]any{"state": "Active"}, toObject(ns, Name("alice"), p, nil).Object["status"], "never the mark without the list")
}

// What each event leaves on an object, whatever it said before.
func TestGroupsAfterEachEvent(t *testing.T) {
	rec := func(st Store, on bool) *Recorder {
		return &Recorder{Store: st, IncludeGroups: on, After: never, Log: zerolog.Nop()}
	}
	signIn := func(on bool, groups ...string) func(context.Context, Store) {
		return func(ctx context.Context, st Store) {
			rec(st, on).SignedIn(ctx, "alice", "oidc", "human", signedIn, at(13, 0), append([]string{userinfo.HumanGroup}, groups...), "")
		}
	}
	active := func(list []string, incomplete bool) *Person {
		return &Person{State: Active, Strategy: "oidc", Principal: "human", CredentialUntil: Stamp(at(12, 0)), IssuedGroups: list, GroupsIncomplete: incomplete}
	}
	some, none, cut := active([]string{"devs"}, false), active([]string{}, false), active([]string{"devs"}, true)
	blocked := active(nil, false)
	blocked.State = Blocked
	oldBlocked := active([]string{"devs"}, true) // from before a block took the groups away
	oldBlocked.State = Blocked

	for name, tc := range map[string]struct {
		before *Person
		do     func(context.Context, Store)
		want   said
	}{
		"first sign-in, groups":        {nil, signIn(true, "devs"), groupsSaid("devs")},
		"first sign-in, none":          {nil, signIn(true), groupsSaid()},
		"first sign-in, too long":      {nil, signIn(true, tooLongGroup), groupsSaid().incomplete()},
		"first sign-in, too many":      {nil, signIn(true, manyGroups(MaxGroups+1)...), groupsSaid(anyOf(manyGroups(MaxGroups))...).incomplete()},
		"first sign-in, off":           {nil, signIn(false), unknown},
		"unknown, then none":           {active(nil, false), signIn(true), groupsSaid()},
		"groups, then none":            {some, signIn(true), groupsSaid()},
		"none, then groups":            {none, signIn(true, "sre"), groupsSaid("sre")},
		"cut, then complete":           {cut, signIn(true, "devs"), groupsSaid("devs")},
		"complete, then cut":           {some, signIn(true, "devs", tooLongGroup), groupsSaid("devs").incomplete()},
		"none, off at a sign-in":       {none, signIn(false), unknown},
		"cut, off at a sign-in":        {cut, signIn(false, "devs"), unknown},
		"reserved, then signed in":     {&Person{State: Reserved}, signIn(true), groupsSaid()},
		"a sign-in of a blocked one":   {blocked, signIn(true), unknown},
		"the same, with an old object": {oldBlocked, signIn(true), unknown},
		"a step-up keeps none":         {none, func(ctx context.Context, st Store) { rec(st, true).SteppedUp(ctx, "alice", "oidc", "human", at(12, 5)) }, groupsSaid()},
		"a step-up keeps cut":          {cut, func(ctx context.Context, st Store) { rec(st, true).SteppedUp(ctx, "alice", "oidc", "human", at(12, 5)) }, groupsSaid("devs").incomplete()},
		"a step-up keeps unknown":      {active(nil, false), func(ctx context.Context, st Store) { rec(st, true).SteppedUp(ctx, "alice", "oidc", "human", at(12, 5)) }, unknown},
		"a step-up alone":              {nil, func(ctx context.Context, st Store) { rec(st, true).SteppedUp(ctx, "alice", "oidc", "human", at(12, 5)) }, unknown},
		"cut, off at a step-up": {cut, func(ctx context.Context, st Store) {
			rec(st, false).SteppedUp(ctx, "alice", "oidc", "human", at(12, 5))
		}, unknown},
		"a reservation":               {nil, func(ctx context.Context, st Store) { rec(st, true).Reserved(ctx, "alice", "") }, unknown},
		"valid-after keeps none":      {none, func(ctx context.Context, st Store) { _ = NoteValidAfter(ctx, st, "alice", Stamp(at(11, 0)), true) }, groupsSaid()},
		"valid-after keeps cut":       {cut, func(ctx context.Context, st Store) { _ = NoteValidAfter(ctx, st, "alice", Stamp(at(11, 0)), true) }, groupsSaid("devs").incomplete()},
		"blocked with none":           {none, func(ctx context.Context, st Store) { _, _, _ = Block(ctx, st, "alice", Stamp(at(11, 0))) }, unknown},
		"blocked with cut":            {cut, func(ctx context.Context, st Store) { _, _, _ = Block(ctx, st, "alice", Stamp(at(11, 0))) }, unknown},
		"unblocked":                   {blocked, func(ctx context.Context, st Store) { _, _ = Unblock(ctx, st, "alice", true, false) }, unknown},
		"an old object unblocked":     {oldBlocked, func(ctx context.Context, st Store) { _, _ = Unblock(ctx, st, "alice", true, false) }, unknown},
		"an old one back to Reserved": {oldBlocked, func(ctx context.Context, st Store) { _, _ = Unblock(ctx, st, "alice", false, true) }, unknown},
	} {
		t.Run(name, func(t *testing.T) {
			c := newClient()
			st := NewStore(c, ns)
			if tc.before != nil {
				plant(t, st, "alice", *tc.before)
			}
			tc.do(t.Context(), st)
			assert.Equal(t, tc.want, storedGroups(t, c, "alice"))
		})
	}
}

// What a pass makes of an object and a session Secret: written once when they
// differ, and then not again.
func TestReconcileGroups(t *testing.T) {
	const until = "2026-12-23T12:00:00Z"
	// As the reconcile leaves it, so that only the groups can differ.
	object := func(list []string, incomplete bool) *Person {
		return &Person{State: Active, Strategy: "oidc", Principal: "human", CredentialUntil: until, SignInEnded: EndedNo, IssuedGroups: list, GroupsIncomplete: incomplete}
	}
	newer := func(list []string, incomplete bool) *Person {
		p := object(list, incomplete)
		p.CredentialUntil = "2026-12-23T13:00:00Z"
		return p
	}
	blocked := object([]string{}, true)
	blocked.State = Blocked
	secret := func(notAfter string, groups ...string) *corev1.Secret {
		return sessionSecret("alice-clientconfig", "alice", "oidc", append([]string{userinfo.HumanGroup}, groups...), notAfter)
	}
	blockedSecret := secret(until)
	blockedSecret.Annotations[storage.BlockedAnnotation] = blockedAt
	for name, tc := range map[string]struct {
		before *Person
		sec    *corev1.Secret
		off    bool
		want   said
		writes int
	}{
		"no object, none":                       {nil, secret(until), false, groupsSaid(), 1},
		"no object, too long":                   {nil, secret(until, tooLongGroup, "devs"), false, groupsSaid("devs").incomplete(), 1},
		"no object, too many":                   {nil, secret(until, manyGroups(MaxGroups+1)...), false, groupsSaid(anyOf(manyGroups(MaxGroups))...).incomplete(), 1},
		"an older object, none":                 {object(nil, false), secret(until), false, groupsSaid(), 1},
		"an older object, cut":                  {object([]string{"devs"}, false), secret(until, "devs", tooLongGroup), false, groupsSaid("devs").incomplete(), 1},
		"the same, none":                        {object([]string{}, false), secret(until), false, groupsSaid(), 0},
		"the same, cut":                         {object([]string{"devs"}, true), secret(until, "devs", tooLongGroup), false, groupsSaid("devs").incomplete(), 0},
		"none, switched off":                    {object([]string{}, false), secret(until), true, unknown, 1},
		"cut, switched off":                     {object([]string{"devs"}, true), secret(until, "devs", tooLongGroup), true, unknown, 1},
		"unknown, off":                          {object(nil, false), secret(until), true, unknown, 0},
		"a stale Secret, none":                  {newer([]string{"sre"}, true), secret(until), false, groupsSaid("sre").incomplete(), 0},
		"a stale Secret, unknown":               {newer(nil, false), secret(until, "devs"), false, unknown, 0},
		"a stale Secret, off":                   {newer([]string{}, false), secret(until), true, unknown, 1},
		"blocked":                               {blocked, blockedSecret, false, unknown, 1},
		"no object, unreadable certificate":     {nil, secret(""), false, unknown, 1},
		"an object, unreadable certificate":     {object(nil, false), secret("", "devs"), false, unknown, 0},
		"groups kept, unreadable certificate":   {object([]string{"devs"}, true), secret(""), false, groupsSaid("devs").incomplete(), 0},
		"groups gone, unreadable, switched off": {object([]string{"devs"}, true), secret(""), true, unknown, 1},
	} {
		t.Run(name, func(t *testing.T) {
			c := newClient()
			st := NewStore(c, ns)
			if tc.before != nil {
				plant(t, st, "alice", *tc.before)
			}
			o := reconcileOpts(st, secretClient(t, tc.sec))
			o.IncludeGroups = !tc.off
			counter := &fakeStoreClient{c}
			before := writes(counter)
			for pass := range 3 {
				res, err := Reconcile(t.Context(), o)
				require.NoError(t, err)
				if pass > 0 {
					assert.Zero(t, res.Written, "pass %d", pass+1)
				}
			}
			assert.Equal(t, tc.writes, writes(counter)-before)
			assert.Equal(t, tc.want, storedGroups(t, c, "alice"))
		})
	}
}

// A Secret that doesn't list its groups isn't taken for a person's session, so
// nothing is written for it: never an empty list.
func TestReconcileGroupsOfASecretThatDoesNotSayThem(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	plant(t, st, "alice", Person{State: Active, CredentialUntil: "2026-12-23T12:00:00Z"})
	sec := sessionSecret("alice-clientconfig", "alice", "oidc", nil, "2026-12-23T12:00:00Z")
	delete(sec.Annotations, storage.GroupsAnnotation)
	o := reconcileOpts(st, secretClient(t, sec))
	o.IncludeGroups = true
	res, err := Reconcile(t.Context(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{}, res)
	assert.Equal(t, unknown, storedGroups(t, c, "alice"))
}

// Blocked, unblocked and then reconciled; off and on again.
func TestGroupsComeBack(t *testing.T) {
	ctx := t.Context()
	c := newClient()
	st := NewStore(c, ns)
	sec := sessionSecret("alice-clientconfig", "alice", "oidc", onlyMarks, "2026-12-23T12:00:00Z")
	o := reconcileOpts(st, secretClient(t, sec))
	pass := func(on bool, written int, want said, when string) {
		t.Helper()
		o.IncludeGroups = on
		for _, n := range []int{written, 0} {
			res, err := Reconcile(ctx, o)
			require.NoError(t, err)
			assert.Equal(t, n, res.Written, when)
		}
		assert.Equal(t, want, storedGroups(t, c, "alice"), when)
	}
	pass(true, 1, groupsSaid(), "on")
	pass(false, 1, unknown, "off")
	pass(true, 1, groupsSaid(), "on again")

	_, _, err := Block(ctx, st, "alice", "")
	require.NoError(t, err)
	assert.Equal(t, unknown, storedGroups(t, c, "alice"))
	_, err = Unblock(ctx, st, "alice", true, false)
	require.NoError(t, err)
	assert.Equal(t, unknown, storedGroups(t, c, "alice"), "an unblock doesn't bring them back")
	pass(true, 1, groupsSaid(), "after the unblock")
}

// The retry of a failed sign-in writes the three states as the first write
// does, and never goes back behind a later sign-in.
func TestRetryOfASignInAndTheGroups(t *testing.T) {
	for name, tc := range map[string]struct {
		later *Person
		want  said
	}{
		"nobody since":                  {nil, groupsSaid().incomplete()},
		"an earlier one":                {&Person{State: Active, CredentialUntil: Stamp(at(11, 0)), IssuedGroups: []string{"devs"}}, groupsSaid().incomplete()},
		"a later one with none":         {&Person{State: Active, CredentialUntil: Stamp(at(13, 0)), IssuedGroups: []string{}}, groupsSaid()},
		"a later one with groups":       {&Person{State: Active, CredentialUntil: Stamp(at(13, 0)), IssuedGroups: []string{"devs"}}, groupsSaid("devs")},
		"a later one, groups not known": {&Person{State: Active, CredentialUntil: Stamp(at(13, 0))}, unknown},
	} {
		t.Run(name, func(t *testing.T) {
			c := newClient()
			st := NewStore(c, ns)
			gate := make(chan time.Time)
			r := &Recorder{Store: &flaky{Store: st, fails: 1}, IncludeGroups: true, After: func(time.Duration) <-chan time.Time { return gate }, Log: zerolog.Nop()}
			r.SignedIn(t.Context(), "alice", "oidc", "human", signedIn, at(12, 0), []string{userinfo.HumanGroup, tooLongGroup}, "")
			require.Equal(t, 1, r.Pending())
			if tc.later != nil {
				plant(t, st, "alice", *tc.later)
			}
			gate <- time.Time{}
			r.Wait()
			assert.Equal(t, tc.want, storedGroups(t, c, "alice"))
		})
	}
}

// The bound is in characters, as the CRD's is: a name of 256 characters fits,
// however many bytes it has.
func TestTheGroupLengthIsInCharacters(t *testing.T) {
	fits := strings.Repeat("ü", MaxGroupLen)
	got, incomplete := IssuedGroups([]string{fits})
	if incomplete || !slices.Equal(got, []string{fits}) {
		t.Errorf("a group of %d characters is left out", MaxGroupLen)
	}
	if got, incomplete = IssuedGroups([]string{fits + "ü"}); !incomplete || len(got) != 0 {
		t.Errorf("a group of %d characters is kept", MaxGroupLen+1)
	}
}
