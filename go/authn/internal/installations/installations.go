// Package installations says whether this authn is the first one on its cluster.
// One authn per cluster: a second installation reports it and doesn't issue.
//
// An installation is a namespace: its replicas, the old and the new pod of an
// update, and a release under another name in the same namespace are one. The
// others are found by the ClusterRoleBinding every authn chart creates, whatever
// its version and whether or not it has this check on. Nothing is written.
package installations

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Mode is what a second installation does (oneInstallation.mode).
type Mode string

const (
	Off    Mode = "off"    // nothing is checked
	Report Mode = "report" // it says so, and issues
	Refuse Mode = "refuse" // it says so, and doesn't start
)

// ParseMode is the Mode s names; "" is Off.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case "":
		return Off, nil
	case Off, Report, Refuse:
		return m, nil
	}
	return Off, errors.New("the mode must be off, report or refuse")
}

// State is what a check found.
type State string

const (
	Only    State = "only"    // no other installation
	First   State = "first"   // there is another one, and this is the first
	Second  State = "second"  // another one is the first
	Unknown State = "unknown" // it can't be told
)

var states = []State{Only, First, Second, Unknown}

const (
	// TakeOverAnnotation, on an installation's ClusterRoleBinding, is the
	// namespace of the installation it takes over from (the chart's
	// oneInstallation.takeOverFrom).
	TakeOverAnnotation = "authn.krateo.io/take-over-from"

	chartLabel  = "helm.sh/chart"
	chartPrefix = "authn-"

	interval    = 5 * time.Minute
	readTimeout = 5 * time.Second
	readTries   = 3
	readPause   = 2 * time.Second
	// settle is how old an installation is before it takes itself for the first:
	// another one, installed in the same moment, is in the list by then.
	settle = 10 * time.Second
)

// ErrSecond is Start's error for an installation that must not start.
var ErrSecond = errors.New("another authn installation is the first on this cluster")

type Options struct {
	Client kubernetes.Interface
	// Namespace is this installation's.
	Namespace string
	Mode      Mode
	Log       zerolog.Logger
}

// Guard checks at the start, and then every interval. Call New after
// telemetry.Setup.
type Guard struct {
	o     Options
	gauge metric.Int64Gauge
	last  string
}

func New(o Options) *Guard {
	g := &Guard{o: o}
	g.gauge, _ = otel.Meter("github.com/krateo-platformops/authn").Int64Gauge(
		"authn.installation.state",
		metric.WithDescription("1 for the state of this installation among those on the cluster (only, first, second, unknown), 0 for the others."),
	)
	return g
}

// Start checks before anything is issued. It returns an error, ErrSecond, only
// when this installation isn't the first and the mode is Refuse. When it can't
// be told, authn starts: the check must not be what keeps people from signing in.
func (g *Guard) Start(ctx context.Context) error {
	if g.o.Mode == Off {
		return nil
	}
	var f finding
	for try := 1; ; try++ {
		if f = g.check(ctx); f.err == nil || try == readTries || !pause(ctx, readPause) {
			break
		}
	}
	if young := settle - time.Since(f.since); (f.state == Only || f.state == First) && young > 0 {
		pause(ctx, min(young, settle))
		f = g.check(ctx)
	}
	g.report(ctx, f)
	if g.o.Mode == Refuse && f.state == Second {
		return fmt.Errorf("%w: the one in namespace %q. Uninstall one of the two, or set oneInstallation.takeOverFrom to that namespace here", ErrSecond, f.first)
	}
	return nil
}

// Run checks every interval until ctx is done. It only reports: an authn that
// runs is never stopped.
func (g *Guard) Run(ctx context.Context) {
	if g.o.Mode == Off {
		return
	}
	for pause(ctx, interval) {
		g.report(ctx, g.check(ctx))
	}
}

// pause waits for d, and is false when ctx ended first.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type finding struct {
	state State
	// first is the namespace of the first installation, others those of all but
	// this one, sorted.
	first  string
	others []string
	// since is when this installation was installed.
	since time.Time
	// err is why the installations couldn't be read.
	err error
}

func (g *Guard) check(ctx context.Context) finding {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	list, err := g.o.Client.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		return finding{state: Unknown, err: kerr.Wrap("listing the ClusterRoleBindings", err)}
	}
	return find(list.Items, g.o.Namespace)
}

// report sets the metric, and writes a line when something changed.
func (g *Guard) report(ctx context.Context, f finding) {
	for _, s := range states {
		var v int64
		if s == f.state {
			v = 1
		}
		g.gauge.Record(ctx, v, metric.WithAttributes(attribute.String("state", string(s))))
	}
	now := fmt.Sprint(f.state, f.first, f.others)
	if now == g.last {
		return
	}
	g.last = now

	level, msg := zerolog.InfoLevel, "the only authn installation on this cluster"
	switch f.state {
	case First:
		level, msg = zerolog.WarnLevel, "another authn installation is on this cluster: this one is the first"
	case Second:
		level, msg = zerolog.ErrorLevel, "another authn installation is the first on this cluster"
	case Unknown:
		level, msg = zerolog.WarnLevel, "can't tell whether this is the first authn installation on this cluster: going on"
	}
	e := g.o.Log.WithLevel(level).Str("installation", string(f.state)).Str("mode", string(g.o.Mode))
	if f.first != "" {
		e = e.Str("first", f.first)
	}
	if len(f.others) > 0 {
		e = e.Strs("others", f.others)
	}
	if f.err != nil {
		e = e.Err(f.err)
	}
	e.Msg(msg)
}

// installation is what the bindings of one namespace say.
type installation struct {
	namespace string
	since     time.Time // the oldest binding's
	newest    time.Time
	from      string // TakeOverAnnotation, as the newest binding has it
}

// find tells own's place from the ClusterRoleBindings of the cluster.
func find(bindings []rbacv1.ClusterRoleBinding, own string) finding {
	all := map[string]*installation{}
	for i := range bindings {
		b := &bindings[i]
		created := b.CreationTimestamp.Time
		if !ofTheChart(b) || created.IsZero() {
			continue
		}
		for _, s := range b.Subjects {
			if s.Kind != rbacv1.ServiceAccountKind || s.Namespace == "" {
				continue
			}
			in := all[s.Namespace]
			if in == nil {
				in = &installation{namespace: s.Namespace, since: created}
				all[s.Namespace] = in
			}
			if created.Before(in.since) {
				in.since = created
			}
			if !created.Before(in.newest) {
				in.newest, in.from = created, b.Annotations[TakeOverAnnotation]
			}
		}
	}

	var others []string
	for ns := range all {
		if ns != own {
			others = append(others, ns)
		}
	}
	slices.Sort(others)
	me := all[own]
	if me == nil {
		return finding{state: Unknown, others: others, err: errors.New("this installation has no ClusterRoleBinding of the authn chart")}
	}
	f := finding{state: Second, first: first(all), others: others, since: me.since}
	switch {
	case len(others) == 0:
		f.state = Only
	case f.first == own:
		f.state = First
	}
	return f
}

// ofTheChart is whether b is the ClusterRoleBinding of an authn chart, of any
// version ("authn-0.26.0", not "authn-crds-0.26.0").
func ofTheChart(b *rbacv1.ClusterRoleBinding) bool {
	version, ok := strings.CutPrefix(b.Labels[chartLabel], chartPrefix)
	return ok && version != "" && version[0] >= '0' && version[0] <= '9'
}

// first is the namespace of the one installation that is the first: the oldest.
// One that takes over from another has its place; two that name each other don't
// take over. Every installation gets the same answer from the same bindings.
func first(all map[string]*installation) string {
	from := func(in *installation) *installation {
		old := all[in.from]
		if old == nil || old.from == in.namespace {
			return nil // not there, itself, or each other
		}
		return old
	}
	replaced := map[string]bool{}
	for _, in := range all {
		if old := from(in); old != nil {
			replaced[old.namespace] = true
		}
	}
	type place struct {
		*installation
		at time.Time
	}
	var places []place
	for _, in := range all {
		// When all are replaced, they name each other in a circle: age decides.
		if replaced[in.namespace] && len(replaced) < len(all) {
			continue
		}
		p := place{in, in.since}
		// At most len(all) steps, so that a circle ends too.
		for old, n := from(in), 0; old != nil && len(replaced) < len(all) && n < len(all); old, n = from(old), n+1 {
			if old.since.Before(p.at) {
				p.at = old.since
			}
		}
		places = append(places, p)
	}
	return slices.MinFunc(places, func(a, b place) int {
		return cmp.Or(a.at.Compare(b.at), a.since.Compare(b.since), strings.Compare(a.namespace, b.namespace))
	}).namespace
}
