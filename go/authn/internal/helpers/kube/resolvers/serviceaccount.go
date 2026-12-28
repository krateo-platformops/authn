package resolvers

import (
	"context"
	"errors"
	"fmt"

	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/kube/client"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
)

// ErrNoMapping and ErrAmbiguousMapping are returned (wrapped) by
// ServiceAccountForSA so callers can tell an allowlist miss from an ambiguous
// allowlist and from a failed lookup.
var (
	ErrNoMapping        = errors.New("no ServiceAccount mapping")
	ErrAmbiguousMapping = errors.New("ambiguous ServiceAccount mapping")
)

// ServiceAccountForSA returns the ServiceAccount mapping whose spec.serviceAccountRef
// matches the given Kubernetes ServiceAccount (namespace/name). The CR's existence is the
// exchange allowlist: not-found means that SA may not exchange its token. A CR's name is
// the issued username, which need not equal the SA name, so it is found by its ref.
//
// index (nil for none) is asked for the mapping's name. The mapping is then read by that
// name, which is always current, and must still reference the ServiceAccount, so one that
// was deleted or changed counts at once. In every other case a list of the operator
// namespace decides.
func ServiceAccountForSA(rc *rest.Config, index *MappingIndex, saNamespace, saName string) (*sav1alpha1.ServiceAccount, error) {
	references := func(m *sav1alpha1.ServiceAccount) bool {
		ref := m.Spec.ServiceAccountRef
		return ref != nil && ref.Namespace == saNamespace && ref.Name == saName
	}
	if name, ok := index.nameFor(saNamespace, saName); ok {
		// Why the read failed doesn't matter: the list says what is so.
		if m, err := ServiceAccountMappingGet(rc, name); err == nil && references(m) {
			return m, nil
		}
	}

	items, err := ServiceAccountMappings(context.Background(), rc)
	if err != nil {
		return nil, err
	}
	var match *sav1alpha1.ServiceAccount
	for i := range items {
		if references(&items[i]) {
			if match != nil {
				return nil, fmt.Errorf("%w: several ServiceAccount mappings reference the caller's ServiceAccount", ErrAmbiguousMapping)
			}
			match = &items[i]
		}
	}
	if match == nil {
		return nil, fmt.Errorf("%w for the caller's ServiceAccount (not in the exchange allowlist)", ErrNoMapping)
	}
	return match, nil
}

// ServiceAccountMappingGet returns the ServiceAccount mapping named name in the
// operator namespace. The mapping's name is the identity's username.
func ServiceAccountMappingGet(rc *rest.Config, name string) (*sav1alpha1.ServiceAccount, error) {
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		return nil, fmt.Errorf("unable to resolve service namespace: %w", err)
	}

	cli, err := client.New(rc, schema.GroupVersion{
		Group:   sav1alpha1.Group,
		Version: sav1alpha1.Version,
	})
	if err != nil {
		return nil, err
	}

	res := &sav1alpha1.ServiceAccount{}
	err = cli.Get().Resource("serviceaccounts").
		Namespace(ns).Name(name).
		Do(context.Background()).Into(res)
	// A mapping is named after its identity: the error's text names neither.
	return res, kerr.Wrap("reading the ServiceAccount mapping", err)
}

// ServiceAccountMappings lists every ServiceAccount mapping in the operator
// namespace as stored: for a login whose mapping the index doesn't tell
// (ServiceAccountForSA), and for the one check at start (a reserved prefix a
// mapping's group already falls under).
func ServiceAccountMappings(ctx context.Context, rc *rest.Config) ([]sav1alpha1.ServiceAccount, error) {
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		return nil, fmt.Errorf("unable to resolve service namespace: %w", err)
	}
	cli, err := client.New(rc, schema.GroupVersion{
		Group:   sav1alpha1.Group,
		Version: sav1alpha1.Version,
	})
	if err != nil {
		return nil, err
	}
	res := &sav1alpha1.ServiceAccountList{}
	if err := cli.Get().Resource("serviceaccounts").Namespace(ns).Do(ctx).Into(res); err != nil {
		return nil, kerr.Wrap("listing the ServiceAccount mappings", err)
	}
	return res.Items, nil
}
