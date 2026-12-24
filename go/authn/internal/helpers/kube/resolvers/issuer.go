package resolvers

import (
	"context"
	"errors"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
)

// IssuerResolver tells whether authn is configured to sign people in from an
// identity source, named as a claim's issuer names it.
type IssuerResolver struct {
	rc   *rest.Config
	oidc *DiscoveryCache
}

// NewIssuerResolver returns an IssuerResolver reading the configs with rc.
func NewIssuerResolver(rc *rest.Config) *IssuerResolver {
	return &IssuerResolver{rc: rc, oidc: NewDiscoveryCache(rc)}
}

// Configured reports whether a config of strategy signs people in from issuer:
// for oidc the issuer of its ID tokens, spec.issuer or else the discovered one;
// for ldap and oauth the config's name. An error means that it can't be told: a
// config can't be read, or the one that could be the issuer's can't be
// discovered.
func (r *IssuerResolver) Configured(ctx context.Context, strategy storage.Strategy, issuer string) (bool, error) {
	switch strategy {
	case storage.StrategyOIDC:
		return r.oidcIssuer(ctx, issuer)
	case storage.StrategyLDAP:
		return named(issuer, func() error { _, err := LDAPConfigGet(r.rc, issuer); return err })
	case storage.StrategyOAuth:
		return named(issuer, func() error { _, err := GetOAuthConfig(r.rc, issuer); return err })
	}
	return false, nil
}

func (r *IssuerResolver) oidcIssuer(ctx context.Context, issuer string) (bool, error) {
	all, err := listOIDCConfigs(ctx, r.rc)
	if err != nil {
		return false, err
	}
	var unknown []error
	for i := range all.Items {
		spec := &all.Items[i].Spec
		if spec.Issuer != "" {
			if spec.Issuer == issuer {
				return true, nil
			}
			continue
		}
		if spec.DiscoveryURL == "" {
			continue // no issuer at all: its sign-ins are refused
		}
		doc, err := r.oidc.document(ctx, &all.Items[i])
		if err != nil {
			unknown = append(unknown, err)
			continue
		}
		if doc.Issuer == issuer {
			return true, nil
		}
	}
	return false, errors.Join(unknown...)
}

// named reports whether get finds the config called name. A name that no
// object can have isn't asked for.
func named(name string, get func() error) (bool, error) {
	if len(validation.IsDNS1123Subdomain(name)) > 0 {
		return false, nil
	}
	err := get()
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}
