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
// The list that finds it may be a moment old (resourceVersion 0, answered from the
// apiserver's memory): a list that must be current makes the apiserver wait for up to 100 ms
// when many are asked for. The one mapping found is then read by its name, which is always
// current, so a mapping that was deleted or changed counts at once. Whenever that doesn't
// give exactly one mapping that names the caller, a current list decides.
func ServiceAccountForSA(rc *rest.Config, saNamespace, saName string) (*sav1alpha1.ServiceAccount, error) {
	names := func(m *sav1alpha1.ServiceAccount) bool {
		ref := m.Spec.ServiceAccountRef
		return ref != nil && ref.Namespace == saNamespace && ref.Name == saName
	}
	if recent, err := listMappings(context.Background(), rc, "0"); err == nil {
		if match, err := oneMapping(recent, names); err == nil {
			if current, err := ServiceAccountMappingGet(rc, match.Name); err == nil && names(current) {
				return current, nil
			}
		}
	}
	current, err := listMappings(context.Background(), rc, "")
	if err != nil {
		return nil, err
	}
	return oneMapping(current, names)
}

// oneMapping is the one of items that names the caller.
func oneMapping(items []sav1alpha1.ServiceAccount, names func(*sav1alpha1.ServiceAccount) bool) (*sav1alpha1.ServiceAccount, error) {
	var match *sav1alpha1.ServiceAccount
	for i := range items {
		if names(&items[i]) {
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
// namespace as stored. authn reads them per login; this is for the one check
// at start (a reserved prefix a mapping's group already falls under).
func ServiceAccountMappings(ctx context.Context, rc *rest.Config) ([]sav1alpha1.ServiceAccount, error) {
	return listMappings(ctx, rc, "")
}

// listMappings lists the mappings in the operator namespace: "" for the current
// ones, "0" for whatever the apiserver has at hand.
func listMappings(ctx context.Context, rc *rest.Config, resourceVersion string) ([]sav1alpha1.ServiceAccount, error) {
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
	req := cli.Get().Resource("serviceaccounts").Namespace(ns)
	if resourceVersion != "" {
		req = req.Param("resourceVersion", resourceVersion)
	}
	res := &sav1alpha1.ServiceAccountList{}
	if err := req.Do(ctx).Into(res); err != nil {
		return nil, kerr.Wrap("listing the ServiceAccount mappings", err)
	}
	return res.Items, nil
}
