package people

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people/peopletest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var listT0 = time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

const listedAt = "2026-12-31T10:00:00Z"

func listOf(api *peopletest.ListAPI, st Store) *BlockedList {
	return NewBlockedList(ListRefuse, api.Client(), ns, st, zerolog.Nop())
}

func storeOf(blocked ...string) *memStore {
	m := newMemStore()
	for _, u := range blocked {
		m.objs[u] = &Person{Username: u, State: Blocked, ValidAfter: blockedAt}
	}
	return m
}

// once makes do run before the first call with verb, and never again.
func once(api *peopletest.ListAPI, verb string, do func()) *bool {
	ran := false
	api.Before = func(v string) {
		if v == verb && !ran {
			ran = true
			do()
		}
	}
	return &ran
}

func TestListModes(t *testing.T) {
	for s, want := range map[string]ListMode{"": ListOff, "off": ListOff, "report": ListReport, "refuse": ListRefuse} {
		got, err := ParseListMode(s)
		require.NoError(t, err, s)
		assert.Equal(t, want, got, s)
	}
	for _, s := range []string{"on", "Refuse", "true", " off"} {
		_, err := ParseListMode(s)
		assert.Error(t, err, s)
	}
	assert.Nil(t, NewBlockedList(ListOff, nil, ns, nil, zerolog.Nop()))
	assert.Nil(t, NewBlockedList("", nil, ns, nil, zerolog.Nop()))
}

// The object an admission policy reads: one name, exact usernames as keys, and
// an empty map when nobody is blocked any more, never a missing one.
//
// okf-feature: blocked-people-policy
func TestFollowWritesTheOneObject(t *testing.T) {
	ctx := t.Context()
	api, st := &peopletest.ListAPI{}, storeOf("alice", "Alice@example.com")
	l := listOf(api, st)
	require.NoError(t, l.Follow(ctx, "alice", listT0))
	require.NoError(t, l.Follow(ctx, "Alice@example.com", listT0.Add(time.Minute)))
	u := api.Object()
	assert.Equal(t, "person.authn.krateo.io/v1alpha1", u.GetAPIVersion())
	assert.Equal(t, "BlockedPeople", u.GetKind())
	assert.Equal(t, "blocked", u.GetName())
	assert.Equal(t, ns, u.GetNamespace())
	assert.Equal(t, map[string]string{"alice": listedAt, "Alice@example.com": "2026-12-31T10:01:00Z"}, api.Entries())

	require.NoError(t, l.Follow(ctx, "alice", listT0.Add(time.Hour)))
	assert.Equal(t, listedAt, api.Entries()["alice"], "a repeat keeps the first time")

	st.objs["alice"].State = Active
	delete(st.objs, "Alice@example.com")
	require.NoError(t, l.Follow(ctx, "alice", listT0))
	require.NoError(t, l.Follow(ctx, "Alice@example.com", listT0))
	entries := api.Entries()
	assert.NotNil(t, entries)
	assert.Empty(t, entries)
}

// Two replicas block different people at the same moment: both are listed,
// whether the object was there or not.
func TestTwoReplicasLoseNoEntry(t *testing.T) {
	for verb, api := range map[string]*peopletest.ListAPI{"create": {}, "update": {}} {
		want := map[string]string{"alice": listedAt, "bob": listedAt}
		if verb == "update" {
			api.Set(map[string]string{"carol": listedAt})
			want["carol"] = listedAt
		}
		st := storeOf("alice", "bob", "carol")
		one, two := listOf(api, st), listOf(api, st)
		ran := once(api, verb, func() { require.NoError(t, two.Follow(t.Context(), "bob", listT0)) })
		require.NoError(t, one.Follow(t.Context(), "alice", listT0))
		assert.True(t, *ran, verb)
		assert.Equal(t, want, api.Entries(), verb)
	}
}

func TestAListThatKeepsChangingIsAnError(t *testing.T) {
	api := &peopletest.ListAPI{}
	api.Set(nil)
	tries := 0
	api.Before = func(verb string) {
		if verb == "update" {
			tries++
		}
	}
	api.Fail = map[string]error{"update": apierrors.NewConflict(BlockedListGVR.GroupResource(), BlockedListName, errors.New("alice"))}
	err := listOf(api, storeOf("alice")).Follow(t.Context(), "alice", listT0)
	require.Error(t, err)
	assert.True(t, apierrors.IsConflict(err))
	assert.Equal(t, listRetry.Steps, tries)
	assert.NotContains(t, err.Error(), "alice")
}

// okf-feature: blocked-people-policy
func TestCompareCorrectsBothDirectionsAndThenWritesNothing(t *testing.T) {
	api := &peopletest.ListAPI{}
	api.Set(map[string]string{"alice": listedAt, "gone": listedAt, "active": listedAt})
	st := storeOf("alice", "bob")
	st.objs["active"] = &Person{Username: "active", State: Active}
	st.objs["held"] = &Person{Username: "held", State: Reserved}
	l := listOf(api, st)
	res, err := l.Compare(t.Context(), true)
	require.NoError(t, err)
	assert.Equal(t, CompareResult{Entries: 2, Added: 1, Removed: 2}, res)
	assert.Equal(t, map[string]string{"alice": listedAt, "bob": blockedAt}, api.Entries())
	assert.Equal(t, 1, api.Writes())

	res, err = l.Compare(t.Context(), true)
	require.NoError(t, err)
	assert.Equal(t, CompareResult{Entries: 2}, res)
	assert.Equal(t, 1, api.Writes(), "nothing differs, nothing is written")
}

// Without the right to remove, what may be a blocked person's entry stays.
func TestCompareOnlyAddsWhenTheReconcileWasNotComplete(t *testing.T) {
	api := &peopletest.ListAPI{}
	api.Set(map[string]string{"alice": listedAt})
	res, err := listOf(api, storeOf("bob")).Compare(t.Context(), false)
	require.NoError(t, err)
	assert.Equal(t, CompareResult{Entries: 2, Added: 1, Kept: 1}, res)
	assert.Contains(t, api.Entries(), "alice")
}

// A block or an unblock runs at the same moment as the comparison, at each of
// its steps: the comparison never undoes it. In both cases the list already says
// what the call wants, so that only a write that is always made is a conflict.
func TestCompareNeverUndoesACallThatRunsAtTheSameMoment(t *testing.T) {
	for name, tc := range map[string]struct {
		before, after State
		listed        bool // before the call, and after it
	}{
		"block":   {Active, Blocked, true},
		"unblock": {Blocked, Active, false},
	} {
		for _, at := range []string{"get", "update"} {
			t.Run(name+" before the "+at, func(t *testing.T) {
				api, st := &peopletest.ListAPI{}, newMemStore()
				entries := map[string]string{"carol": listedAt}
				if tc.listed {
					entries["alice"] = listedAt
				}
				api.Set(entries)
				st.objs["alice"] = &Person{Username: "alice", State: tc.before}
				leader, replica := listOf(api, st), listOf(api, st)
				ran := once(api, at, func() {
					st.objs["alice"] = &Person{Username: "alice", State: tc.after}
					require.NoError(t, replica.Follow(t.Context(), "alice", listT0))
				})
				_, err := leader.Compare(t.Context(), true)
				require.NoError(t, err)
				assert.True(t, *ran)
				_, listed := api.Entries()["alice"]
				assert.Equal(t, tc.after == Blocked, listed)
				assert.NotContains(t, api.Entries(), "carol", "the rest is compared all the same")
			})
		}
	}
}

// The list never grows beyond what can be stored. An entry can always go.
//
// okf-feature: blocked-people-policy
func TestTheListHasALimit(t *testing.T) {
	big := strings.Repeat("x", maxBlockedList-200)
	api, st := &peopletest.ListAPI{}, storeOf(big, "alice")
	api.Set(map[string]string{big: listedAt})
	l := listOf(api, st)
	long := strings.Repeat("y", 300)
	st.objs[long] = &Person{Username: long, State: Blocked, ValidAfter: blockedAt}
	require.ErrorIs(t, l.Follow(t.Context(), long, listT0), ErrListFull)
	assert.Zero(t, api.Writes())
	require.NoError(t, l.Follow(t.Context(), big, listT0), "one that is listed isn't more")

	// The comparison lists who still fits, and counts the others.
	res, err := l.Compare(t.Context(), true)
	require.NoError(t, err)
	assert.Equal(t, CompareResult{Entries: 2, Added: 1, LeftOut: 1}, res)
	assert.Contains(t, api.Entries(), "alice")

	st.objs[big].State = Active
	require.NoError(t, l.Follow(t.Context(), big, listT0))
	require.NoError(t, l.Follow(t.Context(), long, listT0), "room again")
}

// A list of the largest size, with everything around it, stays below 1.5 MiB.
func TestTheLimitCountsTheStoredSize(t *testing.T) {
	api, st := &peopletest.ListAPI{}, storeOf()
	for i := range 6000 {
		u := strings.Repeat("ü<", 60) + time.Duration(i).String()
		st.objs[u] = &Person{Username: u, State: Blocked, ValidAfter: blockedAt}
	}
	res, err := listOf(api, st).Compare(t.Context(), true)
	require.NoError(t, err)
	assert.NotZero(t, res.LeftOut)
	raw, err := api.Object().MarshalJSON()
	require.NoError(t, err)
	assert.Less(t, len(raw), maxBlockedList+1024)
}

// A kind that isn't installed is no empty list: the comparison isn't complete.
func TestAListKindThatIsMissingIsAnError(t *testing.T) {
	api := &peopletest.ListAPI{Fail: map[string]error{"get": &apierrors.StatusError{ErrStatus: metav1.Status{
		Status: metav1.StatusFailure, Code: http.StatusNotFound, Reason: metav1.StatusReasonNotFound, Details: &metav1.StatusDetails{}}}}}
	l := listOf(api, storeOf())
	_, err := l.Compare(t.Context(), true)
	require.ErrorIs(t, err, ErrKindMissing)
	_, err = l.Has(t.Context(), "alice")
	require.ErrorIs(t, err, ErrKindMissing)
}

func listGauges(t *testing.T, r *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, r.Collect(context.Background(), &rm))
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if g, ok := m.Data.(metricdata.Gauge[int64]); ok && len(g.DataPoints) == 1 {
				out[m.Name] = g.DataPoints[0].Value
			}
		}
	}
	return out
}

// onePass runs the leader's work once: the context has ended, so it doesn't wait
// for the next pass.
func onePass(o ReconcileOptions) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	RunReconcile(ctx, o)
}

// The leader's pass: first the Person objects from the Secrets, then the list
// from the objects, one line with counts and no names, and the metrics.
func TestTheLeaderComparesTheListAfterEachReconcile(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	before := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(before) })

	sec := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-31T12:00:00Z")
	sec.Annotations[storage.BlockedAnnotation] = blockedAt
	st, _ := realStore() // alice has no object yet
	api := &peopletest.ListAPI{}
	api.Set(map[string]string{"bob": listedAt})
	var logs logBuf
	o := reconcileOpts(st, fake.NewSimpleClientset(sec))
	o.BlockedList = NewBlockedList(ListReport, api.Client(), ns, st, zerolog.New(&logs))
	onePass(o)
	assert.Contains(t, api.Entries(), "alice")
	assert.NotContains(t, api.Entries(), "bob")
	assert.Equal(t, 1, strings.Count(logs.String(), "\n"), logs.String())
	assert.Contains(t, logs.String(), `"entries":1,"added":1,"removed":1`)
	assert.Contains(t, logs.String(), "list of blocked people compared")
	assert.NotContains(t, logs.String(), "alice")
	assert.NotContains(t, logs.String(), "bob")
	g := listGauges(t, reader)
	assert.EqualValues(t, 1, g["authn.people.blocked.entries"])
	assert.InDelta(t, time.Now().Unix(), g["authn.people.blocked.compared"], 60)
}

// The Secret says blocked, the object doesn't yet, and the Secret can't be read
// again: the entry stays, and the comparison isn't called complete.
func TestAnIncompleteReconcileRemovesNoEntry(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	before := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(before) })

	sec := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-31T12:00:00Z")
	sec.Annotations[storage.BlockedAnnotation] = blockedAt
	kc := fake.NewSimpleClientset(sec)
	kc.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("boom"))
	})
	st, _ := realStore()
	require.NoError(t, st.Upsert(t.Context(), "alice", func(*Person) *Person { return &Person{State: Active, Strategy: "oidc", Principal: "human"} }))
	api := &peopletest.ListAPI{}
	api.Set(map[string]string{"alice": listedAt})
	var logs logBuf
	o := reconcileOpts(st, kc)
	o.BlockedList = NewBlockedList(ListReport, api.Client(), ns, st, zerolog.New(&logs))
	onePass(o)
	assert.Contains(t, api.Entries(), "alice")
	assert.Contains(t, logs.String(), "only in part")
	assert.NotContains(t, listGauges(t, reader), "authn.people.blocked.compared")

	// The listing itself fails: the same.
	kc.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, &corev1.SecretList{}, errors.New("boom")
	})
	onePass(o)
	assert.Contains(t, api.Entries(), "alice")
}
