package resolvers

import (
	"context"
	"fmt"
	"sync"

	"github.com/go-logr/logr"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/rs/zerolog"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

// MappingIndex knows the names of the ServiceAccount mappings by the
// ServiceAccount they reference, kept up to date by a watch (Run). It holds
// names and references only.
//
// It is a hint and never the decision: ServiceAccountForSA reads the mapping it
// names from the apiserver, and lists the mappings whenever the index has no
// single name. So the index answers only while its watch is open: without one it
// can't know of a second mapping for the same ServiceAccount.
//
// A nil index, or one that isn't running, has no names.
type MappingIndex struct {
	log zerolog.Logger

	mu sync.RWMutex
	// watching is whether a watch that follows the last list is open.
	watching bool
	refs     map[string]core.ObjectRef
	names    map[core.ObjectRef]map[string]struct{}

	// What was last said in the log. Only the reflector uses these, one call at a time.
	started, failing bool
}

// NewMappingIndex returns an index without names; Run fills it.
func NewMappingIndex(log zerolog.Logger) *MappingIndex {
	x := &MappingIndex{log: log}
	x.reset()
	return x
}

// Run keeps the index up to date until ctx is done. It never gives up: while the
// mappings can't be listed or watched, it tries again with a growing pause and
// the index has no names.
func (x *MappingIndex) Run(ctx context.Context, rc *rest.Config) {
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		x.log.Warn().Err(err).Msg("ServiceAccount mapping index off: resolving the operator namespace")
		return
	}
	cli, err := mappingWatchClient(rc)
	if err != nil {
		x.log.Warn().Err(kerr.Wrap("building the client", err)).Msg("ServiceAccount mapping index off")
		return
	}
	source := mappingSource{
		ListWatch: cache.NewListWatchFromClient(cli, "serviceaccounts", ns, fields.Everything()),
		index:     x,
	}
	reflector := cache.NewReflectorWithOptions(source, &sav1alpha1.ServiceAccount{}, x,
		cache.ReflectorOptions{Name: "serviceaccount-mappings"})
	// The reflector's own lines aren't authn's: mappingSource says what matters.
	reflector.RunWithContext(logr.NewContext(ctx, logr.Discard()))
}

// mappingWatchClient is a client that can decode a watch's events, which name
// their own type, so the types must be registered (client.New needs none: each
// of its callers says what it reads).
func mappingWatchClient(rc *rest.Config) (*rest.RESTClient, error) {
	scheme := runtime.NewScheme()
	if err := sav1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		return nil, err
	}
	gv := sav1alpha1.SchemeGroupVersion
	config := rest.CopyConfig(rc)
	config.GroupVersion = &gv
	config.APIPath = "/apis"
	config.NegotiatedSerializer = serializer.NewCodecFactory(scheme).WithoutConversion()
	config.UserAgent = rest.DefaultKubernetesUserAgent()
	// It would end the watch too.
	config.Timeout = 0
	return rest.RESTClientFor(config)
}

// nameFor is the name of the only mapping known to reference the ServiceAccount;
// false when the index can't tell, or knows none or several.
func (x *MappingIndex) nameFor(saNamespace, saName string) (string, bool) {
	if x == nil {
		return "", false
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	names := x.names[core.ObjectRef{Namespace: saNamespace, Name: saName}]
	if !x.watching || len(names) != 1 {
		return "", false
	}
	for name := range names {
		return name, true
	}
	return "", false
}

func (x *MappingIndex) setWatching(on bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.watching = on
}

// reset, set and unset are called with mu held (or before x is shared).
func (x *MappingIndex) reset() {
	x.refs = map[string]core.ObjectRef{}
	x.names = map[core.ObjectRef]map[string]struct{}{}
}

func (x *MappingIndex) unset(name string) {
	ref, ok := x.refs[name]
	if !ok {
		return
	}
	delete(x.refs, name)
	delete(x.names[ref], name)
	if len(x.names[ref]) == 0 {
		delete(x.names, ref)
	}
}

func (x *MappingIndex) set(m *sav1alpha1.ServiceAccount) {
	x.unset(m.Name)
	if m.Spec.ServiceAccountRef == nil {
		return
	}
	ref := *m.Spec.ServiceAccountRef
	x.refs[m.Name] = ref
	if x.names[ref] == nil {
		x.names[ref] = map[string]struct{}{}
	}
	x.names[ref][m.Name] = struct{}{}
}

// The methods of cache.ReflectorStore, which the reflector calls.
var _ cache.ReflectorStore = (*MappingIndex)(nil)

// Add records a mapping that was created.
func (x *MappingIndex) Add(obj any) error { return x.Update(obj) }

// Update records a mapping as it is now.
func (x *MappingIndex) Update(obj any) error {
	m, ok := obj.(*sav1alpha1.ServiceAccount)
	if !ok {
		return fmt.Errorf("not a ServiceAccount mapping: %T", obj)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.set(m)
	return nil
}

// Delete forgets a mapping.
func (x *MappingIndex) Delete(obj any) error {
	m, ok := obj.(*sav1alpha1.ServiceAccount)
	if !ok {
		return fmt.Errorf("not a ServiceAccount mapping: %T", obj)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.unset(m.Name)
	return nil
}

// Replace forgets every mapping and records those of a list.
func (x *MappingIndex) Replace(objs []any, _ string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.reset()
	for _, obj := range objs {
		m, ok := obj.(*sav1alpha1.ServiceAccount)
		if !ok {
			return fmt.Errorf("not a ServiceAccount mapping: %T", obj)
		}
		x.set(m)
	}
	return nil
}

// Resync has nothing to do: the index has no queue behind it.
func (x *MappingIndex) Resync() error { return nil }

// mappingSource lists and watches for the reflector, and tells the index when a
// watch opens and ends.
type mappingSource struct {
	*cache.ListWatch
	index *MappingIndex
}

// IsWatchListSemanticsUnSupported keeps the reflector to a list followed by a
// watch: with a stream that brings the list too, an open watch wouldn't mean that
// the index holds the list.
func (s mappingSource) IsWatchListSemanticsUnSupported() bool { return true }

func (s mappingSource) ListWithContext(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
	list, err := s.ListWatch.ListWithContext(ctx, options)
	if err != nil {
		s.index.failed(ctx, "listing the ServiceAccount mappings", err)
	}
	return list, err
}

func (s mappingSource) WatchWithContext(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
	w, err := s.ListWatch.WatchWithContext(ctx, options)
	if err != nil {
		s.index.failed(ctx, "watching the ServiceAccount mappings", err)
		return nil, err
	}
	s.index.opened()
	return mappingWatch{Interface: w, index: s.index}, nil
}

// mappingWatch is a watch the reflector stops as soon as it ends, for whatever
// reason.
type mappingWatch struct {
	watch.Interface
	index *MappingIndex
}

func (w mappingWatch) Stop() {
	w.index.setWatching(false)
	w.Interface.Stop()
}

// opened and failed write a line when the state changes, not at every try.
func (x *MappingIndex) opened() {
	x.setWatching(true)
	if !x.started || x.failing {
		x.log.Info().Msg("ServiceAccount mapping index ready")
	}
	x.started, x.failing = true, false
}

func (x *MappingIndex) failed(ctx context.Context, op string, err error) {
	// A watch too old to be continued is followed by a new list, as intended.
	if x.failing || ctx.Err() != nil || apierrors.IsResourceExpired(err) || apierrors.IsGone(err) {
		return
	}
	x.failing = true
	x.log.Warn().Err(kerr.Wrap(op, err)).
		Msg("ServiceAccount mapping index not ready: the mappings are listed at each call with a ServiceAccount token until it is")
}
