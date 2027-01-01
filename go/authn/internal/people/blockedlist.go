package people

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/util/retry"
)

// The one object that lists the blocked usernames.
const (
	BlockedListResource = "blockedpeople"
	BlockedListKind     = "BlockedPeople"
	BlockedListName     = "blocked"

	// maxBlockedList is how large the entries may get, as JSON. The API server
	// stores an object of at most about 1.5 MiB.
	maxBlockedList = 1 << 20

	// changedAtAnnotation makes every write of Follow a change of the object.
	changedAtAnnotation = "authn.krateo.io/changed-at"
)

// BlockedListGVR is the resource the list is read and written through.
var BlockedListGVR = schema.GroupVersionResource{Group: Group, Version: Version, Resource: BlockedListResource}

// ErrListFull: one more username would make the list too large to be stored.
var ErrListFull = errors.New("the list of blocked people is full")

// listRetry is how a write that lost a race is repeated: everybody who is
// blocked at the same moment is written to the same object. About a second.
var listRetry = wait.Backoff{Steps: 10, Duration: 10 * time.Millisecond, Factor: 1.5, Jitter: 1}

// ListMode is what is done with the list.
type ListMode string

const (
	ListOff    ListMode = "off"    // it is neither read nor written
	ListReport ListMode = "report" // a failed write is logged
	ListRefuse ListMode = "refuse" // a failed write fails the call
)

// ParseListMode is the ListMode s names; "" is ListOff.
func ParseListMode(s string) (ListMode, error) {
	switch m := ListMode(s); m {
	case "":
		return ListOff, nil
	case ListOff, ListReport, ListRefuse:
		return m, nil
	}
	return ListOff, errors.New("the mode must be off, report or refuse")
}

// BlockedList writes the list of the blocked usernames. It is a copy: the
// Person objects say who is blocked. A retired username isn't in it.
//
// Every write reads the list first, then the Person objects, and names the list's
// resourceVersion when it writes. Who blocks or unblocks changes the Person
// first and then always changes the list (Follow). So whoever read a Person from
// before that change also read the list from before it: the write is a conflict,
// and everything is read again. That is why the comparison can't undo a block or
// an unblock that runs at the same moment, whatever the order of the two.
type BlockedList struct {
	Mode ListMode

	client dynamic.Interface
	ns     string
	people Store
	log    zerolog.Logger

	entries, compared metric.Int64Gauge
}

// NewBlockedList is the list in namespace, of the blocked ones among people; nil
// when mode is off. Call it after telemetry.Setup.
func NewBlockedList(mode ListMode, client dynamic.Interface, namespace string, people Store, log zerolog.Logger) *BlockedList {
	if mode != ListReport && mode != ListRefuse {
		return nil
	}
	l := &BlockedList{Mode: mode, client: client, ns: namespace, people: people, log: log}
	meter := otel.Meter("github.com/krateo-platformops/authn")
	l.entries, _ = meter.Int64Gauge(
		"authn.people.blocked.entries",
		metric.WithDescription("Number of usernames in the list of blocked people, at the leader's last comparison."),
		metric.WithUnit("{person}"),
	)
	l.compared, _ = meter.Int64Gauge(
		"authn.people.blocked.compared",
		metric.WithDescription("Unix time of the leader's last complete comparison of the list of blocked people with the Person objects."),
		metric.WithUnit("s"),
	)
	return l
}

func (l *BlockedList) res() dynamic.ResourceInterface {
	return l.client.Resource(BlockedListGVR).Namespace(l.ns)
}

// read returns the list and a copy of its entries; a nil object when there is none.
func (l *BlockedList) read(ctx context.Context) (*unstructured.Unstructured, map[string]string, error) {
	u, err := l.res().Get(ctx, BlockedListName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if kindMissing(err) {
			return nil, nil, kerr.Described("reading the list of blocked people: its kind is not installed", ErrKindMissing)
		}
		return nil, map[string]string{}, nil
	}
	if err != nil {
		return nil, nil, kerr.Wrap("reading the list of blocked people", err)
	}
	entries, _, err := unstructured.NestedStringMap(u.Object, "spec", "usernames")
	if err != nil {
		return nil, nil, kerr.Described("reading the list of blocked people: the object is malformed", err)
	}
	if entries == nil {
		entries = map[string]string{}
	}
	return u, entries, nil
}

// write reads the list, asks change to correct its entries, and writes them
// unless change says that there is nothing to write. A write that lost a race
// starts again from the read.
func (l *BlockedList) write(ctx context.Context, change func(entries map[string]string) (bool, error)) error {
	lost := func(err error) bool { return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) }
	return retry.OnError(listRetry, lost, func() error {
		cur, entries, err := l.read(ctx)
		if err != nil {
			return err
		}
		if do, err := change(entries); err != nil || !do {
			return err
		}
		u := &unstructured.Unstructured{Object: map[string]any{}}
		if cur != nil {
			u = cur.DeepCopy()
		}
		u.SetAPIVersion(Group + "/" + Version)
		u.SetKind(BlockedListKind)
		u.SetName(BlockedListName)
		u.SetNamespace(l.ns)
		labels := u.GetLabels()
		if labels == nil {
			labels = map[string]string{}
		}
		labels["app.kubernetes.io/managed-by"] = managedBy
		u.SetLabels(labels)
		ann := u.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
		}
		ann[changedAtAnnotation] = time.Now().UTC().Format(time.RFC3339Nano)
		u.SetAnnotations(ann)
		if err := unstructured.SetNestedStringMap(u.Object, entries, "spec", "usernames"); err != nil {
			return kerr.Described("writing the list of blocked people: the object is malformed", err)
		}
		wctx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		if cur == nil {
			_, err = l.res().Create(wctx, u, metav1.CreateOptions{})
		} else {
			_, err = l.res().Update(wctx, u, metav1.UpdateOptions{})
		}
		return kerr.Wrap("writing the list of blocked people", err)
	})
}

// Has reports whether username is in the list.
func (l *BlockedList) Has(ctx context.Context, username string) (bool, error) {
	_, entries, err := l.read(ctx)
	_, ok := entries[username]
	return ok, err
}

// Follow makes the list say of username what the Person object says now: listed
// when it is Blocked and not retired (since at, when it wasn't listed yet), else not. It always
// writes, also when the entry is right already (see BlockedList).
func (l *BlockedList) Follow(ctx context.Context, username string, at time.Time) error {
	return l.write(ctx, func(entries map[string]string) (bool, error) {
		p, err := l.people.Get(ctx, username)
		if err != nil {
			return false, err
		}
		if p == nil || p.State != Blocked || p.Retired() {
			delete(entries, username)
			return true, nil
		}
		if _, ok := entries[username]; !ok {
			if listSize(entries)+entrySize(username, Stamp(at)) > maxBlockedList {
				return false, ErrListFull
			}
			entries[username] = Stamp(at)
		}
		return true, nil
	})
}

// CompareResult counts what a comparison found and did.
type CompareResult struct {
	Entries int // usernames in the list afterwards
	Added   int // blocked, and weren't listed
	Removed int // listed, and aren't blocked
	LeftOut int // blocked and not listed: the list is full
	Kept    int // listed, and maybe not blocked: mayRemove was false
}

// Compare makes the list say what the Person objects say, in both directions,
// and writes only a difference. Without mayRemove it only adds: the caller
// can't tell that every blocked person's object is there.
func (l *BlockedList) Compare(ctx context.Context, mayRemove bool) (CompareResult, error) {
	var res CompareResult
	err := l.write(ctx, func(entries map[string]string) (bool, error) {
		res = CompareResult{}
		// After the list was read, never before (see BlockedList).
		all, err := l.people.List(ctx)
		if err != nil {
			return false, err
		}
		blocked := map[string]string{}
		for _, p := range all {
			if p.State != Blocked || p.Retired() {
				continue
			}
			// The object doesn't say when it was blocked: valid-after is the
			// nearest there is.
			if blocked[p.Username] = p.ValidAfter; p.ValidAfter == "" {
				blocked[p.Username] = Stamp(time.Now())
			}
		}
		for username := range entries {
			if _, ok := blocked[username]; ok {
				continue
			}
			if !mayRemove {
				res.Kept++
				continue
			}
			delete(entries, username)
			res.Removed++
		}
		size := listSize(entries)
		for _, username := range slices.Sorted(maps.Keys(blocked)) {
			if _, ok := entries[username]; ok {
				continue
			}
			n := entrySize(username, blocked[username])
			if size+n > maxBlockedList {
				res.LeftOut++
				continue
			}
			entries[username] = blocked[username]
			size += n
			res.Added++
		}
		res.Entries = len(entries)
		return res.Added+res.Removed > 0, nil
	})
	return res, err
}

// compareAfter is the leader's comparison after a reconcile, which reconciled
// says was complete: only then does every blocked person have a Blocked object.
func (l *BlockedList) compareAfter(ctx context.Context, reconciled bool) {
	res, err := l.Compare(ctx, reconciled)
	if err != nil {
		l.log.Warn().Err(err).Msg("comparing the list of blocked people failed; the next pass tries again")
		return
	}
	l.entries.Record(ctx, int64(res.Entries))
	level, msg := zerolog.InfoLevel, "list of blocked people compared"
	switch {
	case res.LeftOut > 0:
		level, msg = zerolog.ErrorLevel, "the list of blocked people is full: not every blocked person is in it"
	case !reconciled:
		level, msg = zerolog.WarnLevel, "list of blocked people compared only in part; the next pass tries again"
	default:
		l.compared.Record(ctx, time.Now().Unix())
	}
	l.log.WithLevel(level).Int("entries", res.Entries).Int("added", res.Added).Int("removed", res.Removed).
		Int("leftOut", res.LeftOut).Int("kept", res.Kept).Msg(msg)
}

// listSize is the size of the entries in the stored object.
func listSize(entries map[string]string) int {
	n := 0
	for k, v := range entries {
		n += entrySize(k, v)
	}
	return n
}

// entrySize is the size of "k":"v", as JSON.
func entrySize(k, v string) int {
	jk, _ := json.Marshal(k)
	jv, _ := json.Marshal(v)
	return len(jk) + len(jv) + 2
}
