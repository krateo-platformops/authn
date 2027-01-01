package installations

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// binding is the ClusterRoleBinding that the chart renders for a release in ns,
// age ago. An older chart's is the same.
func binding(release, ns string, age time.Duration, change ...func(*rbacv1.ClusterRoleBinding)) *rbacv1.ClusterRoleBinding {
	b := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:              release + "-" + ns,
			Labels:            map[string]string{"helm.sh/chart": "authn-0.26.0", "app.kubernetes.io/name": "authn"},
			CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: release + "-" + ns},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: release, Namespace: ns}},
	}
	for _, c := range change {
		c(b)
	}
	return b
}

func takesOverFrom(ns string) func(*rbacv1.ClusterRoleBinding) {
	return func(b *rbacv1.ClusterRoleBinding) { b.Annotations = map[string]string{TakeOverAnnotation: ns} }
}

func chart(label string) func(*rbacv1.ClusterRoleBinding) {
	return func(b *rbacv1.ClusterRoleBinding) { b.Labels["helm.sh/chart"] = label }
}

// start starts authn in ns on client, and returns its log.
func start(client *fake.Clientset, ns string, mode Mode) (*Guard, *logtest.Buffer, error) {
	logs, log := logtest.Capture()
	g := New(Options{Client: client, Namespace: ns, Mode: mode, Log: log})
	return g, logs, g.Start(context.Background())
}

const hour = time.Hour

// In a bubble, where the clock stands still: bindings of the same age have the
// same date.
func TestPlaces(t *testing.T) { synctest.Test(t, testPlaces) }

func testPlaces(t *testing.T) {
	type bs = []*rbacv1.ClusterRoleBinding
	for name, tc := range map[string]struct {
		cluster bs
		want    map[string]State
	}{
		"one installation, of a version without the check": {
			bs{binding("authn", "a", hour)}, map[string]State{"a": Only}},
		"the oldest is the first, whatever its name": {
			bs{binding("authn", "a", hour), binding("authn", "b", 2*hour)}, map[string]State{"a": Second, "b": First}},
		"installed in the same second": {
			bs{binding("authn", "b", hour), binding("authn", "a", hour)}, map[string]State{"a": First, "b": Second}},
		"a renamed release in the same namespace, both there": {
			bs{binding("authn", "a", 2*hour), binding("signin", "a", 0)}, map[string]State{"a": Only}},
		"a renamed release keeps the older one's place": {
			bs{binding("authn", "a", 2*hour), binding("signin", "a", 0), binding("authn", "b", hour)}, map[string]State{"a": First, "b": Second}},
		"a handover": {
			bs{binding("authn", "a", 2*hour), binding("authn", "b", 0, takesOverFrom("a"))}, map[string]State{"a": Second, "b": First}},
		"a handover, with an installation in between": {
			bs{binding("authn", "a", 3*hour), binding("authn", "b", hour, takesOverFrom("a")), binding("authn", "c", 2*hour)},
			map[string]State{"a": Second, "b": First, "c": Second}},
		"a handover handed over": {
			bs{binding("authn", "a", 3*hour), binding("authn", "b", hour, takesOverFrom("a")), binding("authn", "c", 0, takesOverFrom("b")), binding("authn", "d", 2*hour)},
			map[string]State{"a": Second, "b": Second, "c": First, "d": Second}},
		"after the handover, the old one gone": {
			bs{binding("authn", "b", hour, takesOverFrom("a"))}, map[string]State{"b": Only}},
		"a handover from one that isn't there changes nothing": {
			bs{binding("authn", "a", hour), binding("authn", "b", 0, takesOverFrom("x"))}, map[string]State{"a": First, "b": Second}},
		"a handover from one that isn't the first": {
			bs{binding("authn", "a", 3*hour), binding("authn", "b", 2*hour), binding("authn", "c", 0, takesOverFrom("b"))},
			map[string]State{"a": First, "b": Second, "c": Second}},
		"a handover from itself": {
			bs{binding("authn", "a", hour, takesOverFrom("a")), binding("authn", "b", 0)}, map[string]State{"a": First, "b": Second}},
		"two that name each other": {
			bs{binding("authn", "a", 2*hour, takesOverFrom("b")), binding("authn", "b", hour, takesOverFrom("a"))}, map[string]State{"a": First, "b": Second}},
		"three in a circle": {
			bs{binding("authn", "a", hour, takesOverFrom("b")), binding("authn", "b", 2*hour, takesOverFrom("c")), binding("authn", "c", 3*hour, takesOverFrom("a"))},
			map[string]State{"a": Second, "b": Second, "c": First}},
		"a handover written on the newest release of the namespace": {
			bs{binding("authn", "a", 2*hour), binding("authn", "b", hour), binding("signin", "b", 0, takesOverFrom("a"))}, map[string]State{"a": Second, "b": First}},
		"no binding of its own": {
			bs{binding("authn", "a", hour)}, map[string]State{"a": Only, "b": Unknown}},
		"bindings that aren't an authn chart's": {
			bs{binding("authn", "a", 0), binding("authn-crds", "b", hour, chart("authn-crds-0.26.0")), binding("authn-agent", "c", hour, chart("authn-agent-0.1.0")),
				binding("x", "d", hour, chart("authn-")), binding("y", "e", hour, chart("")),
				binding("authn-group", "f", hour, func(b *rbacv1.ClusterRoleBinding) { b.Labels = nil })},
			map[string]State{"a": Only}},
		"malformed bindings of others aren't counted": {
			bs{binding("authn", "a", 0),
				binding("authn", "b", hour, func(b *rbacv1.ClusterRoleBinding) { b.Subjects = nil }),
				binding("authn", "c", hour, func(b *rbacv1.ClusterRoleBinding) { b.Subjects[0].Namespace = "" }),
				binding("authn", "d", hour, func(b *rbacv1.ClusterRoleBinding) { b.Subjects[0].Kind = rbacv1.GroupKind }),
				binding("authn", "e", hour, func(b *rbacv1.ClusterRoleBinding) { b.CreationTimestamp = metav1.Time{} })},
			map[string]State{"a": Only}},
		"its own binding is malformed": {
			bs{binding("authn", "a", hour, func(b *rbacv1.ClusterRoleBinding) { b.Subjects[0].Namespace = "" }), binding("authn", "b", 2*hour)},
			map[string]State{"a": Unknown, "b": Only}},
	} {
		var items []rbacv1.ClusterRoleBinding
		for _, b := range tc.cluster {
			items = append(items, *b)
		}
		// The order of the list doesn't matter.
		for range 2 {
			got := map[string]State{}
			for ns := range tc.want {
				got[ns] = find(items, ns).state
			}
			assert.Equal(t, tc.want, got, name)
			slices.Reverse(items)
		}
	}
}

// A second installation doesn't start with refuse, starts with report, and
// neither reads nor says anything with off. The first one always starts.
//
// okf-feature: one-installation
func TestStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cluster := func() *fake.Clientset {
			return fake.NewClientset(binding("authn", "old", 2*hour), binding("authn", "new", hour))
		}

		_, logs, err := start(cluster(), "new", Refuse)
		require.ErrorIs(t, err, ErrSecond)
		assert.Contains(t, err.Error(), `"old"`)
		assert.Contains(t, err.Error(), "oneInstallation.takeOverFrom")
		assert.Contains(t, logs.String(), `"level":"error"`)
		assert.Contains(t, logs.String(), `"installation":"second"`)
		assert.Contains(t, logs.String(), `"first":"old"`)

		_, logs, err = start(cluster(), "new", Report)
		require.NoError(t, err)
		assert.Contains(t, logs.String(), `"installation":"second"`)

		for _, m := range []Mode{Report, Refuse} {
			_, logs, err = start(cluster(), "old", m)
			require.NoError(t, err)
			assert.Contains(t, logs.String(), `"level":"warn"`)
			assert.Contains(t, logs.String(), `"installation":"first"`)
			assert.Contains(t, logs.String(), `"others":["new"]`)
		}

		c := cluster()
		g, logs, err := start(c, "new", Off)
		require.NoError(t, err)
		g.Run(context.Background()) // returns at once
		assert.Empty(t, logs.String())
		assert.Empty(t, c.Actions())
	})
}

// All replicas of one installation, and the pods of an update, start at once.
func TestReplicasStartTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewClientset(binding("authn", "a", 0))
		began := time.Now()
		var wg sync.WaitGroup
		errs := make([]error, 5)
		for i := range errs {
			wg.Go(func() { _, _, errs[i] = start(client, "a", Refuse) })
		}
		wg.Wait()
		for _, err := range errs {
			assert.NoError(t, err)
		}
		assert.Equal(t, settle, time.Since(began), "a new installation waits once")

		began = time.Now()
		_, _, err := start(client, "a", Refuse)
		require.NoError(t, err)
		assert.Zero(t, time.Since(began), "and never again")

		for _, a := range client.Actions() {
			assert.Equal(t, "list", a.GetVerb(), "nothing is written")
		}
	})
}

// Two installed in the same second, and the one that looks first doesn't see the
// other yet: exactly one starts.
//
// okf-feature: one-installation
func TestTwoInstalledAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewClientset(binding("authn", "b", 0))
		other := binding("authn", "a", 0)
		errs := map[string]error{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		run := func(ns string) {
			_, _, err := start(client, ns, Refuse)
			mu.Lock()
			defer mu.Unlock()
			errs[ns] = err
		}
		wg.Go(func() { run("b") })
		wg.Go(func() {
			time.Sleep(3 * time.Second)
			_, err := client.RbacV1().ClusterRoleBindings().Create(context.Background(), other, metav1.CreateOptions{})
			assert.NoError(t, err)
			run("a")
		})
		wg.Wait()
		assert.NoError(t, errs["a"])
		assert.ErrorIs(t, errs["b"], ErrSecond)
	})
}

// A cluster's clock ahead of the pod's doesn't make the start wait longer.
func TestTheWaitIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		_, _, err := start(fake.NewClientset(binding("authn", "a", -hour)), "a", Refuse)
		require.NoError(t, err)
		assert.Equal(t, settle, time.Since(began))
	})
}

// The refused one starts once the first one is uninstalled, or once it has been
// told to take over; the first one doesn't start again then.
//
// okf-feature: one-installation
func TestHandover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		client := fake.NewClientset(binding("authn", "old", 2*hour), binding("authn", "new", hour))
		bindings := client.RbacV1().ClusterRoleBindings()
		_, _, err := start(client, "new", Refuse)
		require.ErrorIs(t, err, ErrSecond)

		_, err = bindings.Update(ctx, binding("authn", "new", hour, takesOverFrom("old")), metav1.UpdateOptions{})
		require.NoError(t, err)
		_, _, err = start(client, "new", Refuse)
		assert.NoError(t, err)
		_, _, err = start(client, "old", Refuse)
		assert.ErrorIs(t, err, ErrSecond)

		_, err = bindings.Update(ctx, binding("authn", "new", hour), metav1.UpdateOptions{})
		require.NoError(t, err)
		require.NoError(t, bindings.Delete(ctx, "authn-old", metav1.DeleteOptions{}))
		_, _, err = start(client, "new", Refuse)
		assert.NoError(t, err)
	})
}

// A restore creates the bindings anew. One installation is still the only one;
// of two, each start gives the same answer.
func TestRestore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, logs, err := start(fake.NewClientset(binding("authn", "a", 0)), "a", Refuse)
		require.NoError(t, err)
		assert.Contains(t, logs.String(), `"installation":"only"`)

		both := fake.NewClientset(binding("authn", "a", 0), binding("authn", "b", 0, takesOverFrom("a")))
		for range 2 {
			_, _, err = start(both, "b", Refuse)
			assert.NoError(t, err)
			_, _, err = start(both, "a", Refuse)
			assert.ErrorIs(t, err, ErrSecond)
		}
	})
}

// failing makes the first n lists fail, all of them when n is negative.
func failing(client *fake.Clientset, n int) *int {
	lists := new(int)
	client.PrependReactor("list", "clusterrolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		*lists++
		if n < 0 || *lists <= n {
			return true, nil, apierrors.NewForbidden(rbacv1.Resource("clusterrolebindings"), "", errors.New(logtest.Marker))
		}
		return false, nil, nil
	})
	return lists
}

// What can't be told never stops authn: not when the list fails, and not when
// its own binding is missing. A failure that passes doesn't let a second one in.
func TestUnknownStarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cluster := func() *fake.Clientset {
			return fake.NewClientset(binding("authn", "old", 2*hour), binding("authn", "new", hour))
		}
		c := cluster()
		lists := failing(c, -1)
		_, logs, err := start(c, "new", Refuse)
		require.NoError(t, err)
		assert.Equal(t, 3, *lists, "three tries, as docs/behavior.md says")
		assert.Contains(t, logs.String(), `"level":"warn"`)
		assert.Contains(t, logs.String(), `"installation":"unknown"`)
		assert.Contains(t, logs.String(), "Forbidden (403)")
		assert.NotContains(t, logs.String(), logtest.Marker, "the cluster's own text isn't repeated")

		c = cluster()
		failing(c, 2)
		_, _, err = start(c, "new", Refuse)
		assert.ErrorIs(t, err, ErrSecond)

		_, logs, err = start(cluster(), "elsewhere", Refuse)
		require.NoError(t, err)
		assert.Contains(t, logs.String(), `"installation":"unknown"`)
		assert.Contains(t, logs.String(), `"others":["new","old"]`)
	})
}

// An authn that runs is never stopped. It says once what changed, and the metric
// has the state of now.
//
// okf-feature: one-installation
func TestRunOnlyReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader := sdkmetric.NewManualReader()
		before := otel.GetMeterProvider()
		otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
		defer otel.SetMeterProvider(before)

		client := fake.NewClientset(binding("authn", "a", hour))
		g, logs, err := start(client, "a", Refuse)
		require.NoError(t, err)
		assert.Equal(t, map[string]int64{"only": 1, "first": 0, "second": 0, "unknown": 0}, gauge(t, reader))

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { g.Run(ctx); close(done) }()
		time.Sleep(3*interval + time.Second)
		require.Equal(t, 1, strings.Count(logs.String(), "\n"), "nothing changed: %s", logs)

		_, err = client.RbacV1().ClusterRoleBindings().Create(ctx, binding("authn", "b", 0, takesOverFrom("a")), metav1.CreateOptions{})
		require.NoError(t, err)
		time.Sleep(3 * interval)
		assert.Equal(t, 2, strings.Count(logs.String(), "\n"), "said once: %s", logs)
		assert.Contains(t, logs.String(), `"installation":"second"`)
		assert.Equal(t, map[string]int64{"only": 0, "first": 0, "second": 1, "unknown": 0}, gauge(t, reader))
		select {
		case <-done:
			t.Error("the check ended while authn runs")
		default:
		}
		cancel()
		<-done
	})
}

func gauge(t *testing.T, r sdkmetric.Reader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, r.Collect(context.Background(), &rm))
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			require.Equal(t, "authn.installation.state", m.Name)
			for _, dp := range m.Data.(metricdata.Gauge[int64]).DataPoints {
				s, _ := dp.Attributes.Value("state")
				out[s.AsString()] = dp.Value
			}
		}
	}
	return out
}

// okf-feature: one-installation
func TestParseMode(t *testing.T) {
	for s, want := range map[string]Mode{"": Off, "off": Off, "report": Report, "refuse": Refuse} {
		m, err := ParseMode(s)
		require.NoError(t, err, s)
		assert.Equal(t, want, m, s)
	}
	for _, s := range []string{"on", "Refuse", "false", " refuse"} {
		_, err := ParseMode(s)
		assert.Error(t, err, s)
	}
}
