// Package connectionstatus says on each OIDCConfig, OAuthConfig and LDAPConfig
// whether authn talks to the server over an encrypted connection (condition
// ConnectionEncrypted).
//
// It is information only: nothing is refused, and no sign-in reads it. Only what
// the object's spec holds is looked at, without calling anybody, so addresses
// that come from an OIDC discovery document don't count. An address that only the
// browser opens doesn't count either: authn sends nothing there.
//
// One pass a minute runs on the replica that holds the renewal Lease, like the
// one over the basic Users (internal/userstatus).
package connectionstatus

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	ldapv1alpha1 "github.com/krateo-platformops/authn/apis/authn/ldap/v1alpha1"
	oauthv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oauth/v1alpha1"
	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/rs/zerolog"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/utils/ptr"
)

// DefaultInterval is how often the configurations are looked at.
const DefaultInterval = time.Minute

// The resources that carry the condition.
var (
	OIDCConfigs  = schema.GroupVersionResource{Group: oidcv1alpha1.Group, Version: oidcv1alpha1.Version, Resource: "oidcconfigs"}
	OAuthConfigs = schema.GroupVersionResource{Group: oauthv1alpha1.Group, Version: oauthv1alpha1.Version, Resource: "oauthconfigs"}
	LDAPConfigs  = schema.GroupVersionResource{Group: ldapv1alpha1.Group, Version: ldapv1alpha1.Version, Resource: "ldapconfigs"}
)

type Options struct {
	Client dynamic.Interface
	// Namespace is where the configurations are: authn's own.
	Namespace string
	Interval  time.Duration
	Log       zerolog.Logger
}

// Result counts what a pass found, for the log line and for tests.
type Result struct {
	Configs      int
	NotEncrypted int
	Unknown      int // an address that isn't recognized, or none
	Written      int
	Failed       int // couldn't be read or written; the next pass tries again
	NoStatus     int // kinds whose status can't be written: an older authn-crds
}

// schemes are a protocol's URL schemes.
type schemes struct{ plain, encrypted string }

var (
	web       = schemes{"http", "https"}
	directory = schemes{"ldap", "ldaps"}
)

// address is one that authn calls, by the name of its field.
type address struct {
	field, url string
	schemes    schemes
	// upgraded: StartTLS encrypts the connection before anything is sent.
	upgraded bool
}

// kinds are the resources and what to read of each.
var kinds = []struct {
	gvr  schema.GroupVersionResource
	read func(obj map[string]any) ([]address, []metav1.Condition, error)
}{
	{OIDCConfigs, readOIDC},
	{OAuthConfigs, readOAuth},
	{LDAPConfigs, readLDAP},
}

func readOIDC(obj map[string]any) ([]address, []metav1.Condition, error) {
	var c oidcv1alpha1.OIDCConfig
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj, &c)
	calls := []address{
		{field: "spec.discoveryURL", url: c.Spec.DiscoveryURL, schemes: web},
		{field: "spec.tokenURL", url: c.Spec.TokenURL, schemes: web},
		{field: "spec.userInfoURL", url: c.Spec.UserInfoURL, schemes: web},
	}
	// The browser opens it, and with providerSignOut authn calls it too
	// (internal/routes/auth/oidc/logout.go).
	if c.Spec.ProviderSignOut != nil {
		calls = append(calls, address{field: "spec.endSessionURL", url: c.Spec.EndSessionURL, schemes: web})
	}
	return calls, c.Status.Conditions, err
}

func readOAuth(obj map[string]any) ([]address, []metav1.Condition, error) {
	var c oauthv1alpha1.OAuthConfig
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj, &c)
	return []address{{field: "spec.tokenURL", url: c.Spec.TokenURL, schemes: web}}, c.Status.Conditions, err
}

func readLDAP(obj map[string]any) ([]address, []metav1.Condition, error) {
	var c ldapv1alpha1.LDAPConfig
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj, &c)
	return []address{{field: "spec.dialURL", url: c.Spec.DialURL, schemes: directory, upgraded: ptr.Deref(c.Spec.TLS, false)}}, c.Status.Conditions, err
}

// encrypted is whether a is, Unknown when a isn't an address authn knows.
func (a address) encrypted() metav1.ConditionStatus {
	u, err := url.Parse(a.url)
	if err != nil || u.Hostname() == "" {
		return metav1.ConditionUnknown
	}
	switch {
	case u.Scheme == a.schemes.encrypted, u.Scheme == a.schemes.plain && a.upgraded:
		return metav1.ConditionTrue
	case u.Scheme == a.schemes.plain:
		return metav1.ConditionFalse
	}
	return metav1.ConditionUnknown
}

// condition names fields, never what they hold: an address may carry user info.
func condition(calls []address, generation int64) metav1.Condition {
	fields := map[metav1.ConditionStatus][]string{}
	for _, a := range calls {
		if a.url != "" {
			s := a.encrypted()
			fields[s] = append(fields[s], a.field)
		}
	}
	plain, unknown := fields[metav1.ConditionFalse], fields[metav1.ConditionUnknown]
	c := metav1.Condition{Type: core.ConditionConnectionEncrypted, ObservedGeneration: generation}
	switch {
	case len(plain) > 0:
		c.Status, c.Reason = metav1.ConditionFalse, core.ReasonNotEncrypted
		c.Message = "authn connects without encryption: " + strings.Join(plain, ", ") + ". For information: nothing is refused"
	case len(unknown) > 0:
		c.Status, c.Reason = metav1.ConditionUnknown, core.ReasonAddressNotRecognized
		c.Message = "not an address of a known kind: " + strings.Join(unknown, ", ")
	case len(fields) == 0:
		c.Status, c.Reason = metav1.ConditionUnknown, core.ReasonNoAddress
		c.Message = "the spec holds no address that authn calls"
	default:
		c.Status, c.Reason = metav1.ConditionTrue, core.ReasonEncrypted
		c.Message = "authn connects with TLS: " + strings.Join(fields[metav1.ConditionTrue], ", ")
	}
	return c
}

// Pass looks at every configuration once and writes the conditions that
// changed. A kind that can't be listed doesn't stop the others.
func Pass(ctx context.Context, o Options) (Result, error) {
	var res Result
	var errs []error
	for _, k := range kinds {
		configs := o.Client.Resource(k.gvr).Namespace(o.Namespace)
		list, err := configs.List(ctx, metav1.ListOptions{})
		if err != nil {
			errs = append(errs, kerr.Wrap("listing the "+k.gvr.Resource, err))
			continue
		}
		noStatus := false
		for i := range list.Items {
			obj := &list.Items[i]
			if obj.GetDeletionTimestamp() != nil {
				continue
			}
			res.Configs++
			calls, conditions, err := k.read(obj.Object)
			if err != nil {
				res.Failed++
				continue
			}
			c := condition(calls, obj.GetGeneration())
			switch c.Status {
			case metav1.ConditionFalse:
				res.NotEncrypted++
			case metav1.ConditionUnknown:
				res.Unknown++
			}
			if noStatus || !meta.SetStatusCondition(&conditions, c) {
				continue
			}
			status, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&core.ConnectionStatus{Conditions: conditions})
			if err == nil {
				err = unstructured.SetNestedField(obj.Object, status["conditions"], "status", "conditions")
			}
			if err == nil {
				_, err = configs.UpdateStatus(ctx, obj, metav1.UpdateOptions{})
			}
			switch {
			case err == nil:
				res.Written++
			case apierrors.IsConflict(err): // changed meanwhile: the next pass reads it again
			case apierrors.IsNotFound(err):
				// No status subresource (or the object is gone): one request a
				// pass finds out, not one per object.
				noStatus = true
				res.NoStatus++
			default:
				res.Failed++
			}
		}
	}
	return res, errors.Join(errs...)
}

// Run looks at the configurations at once, then every Interval, until ctx is
// done.
func Run(ctx context.Context, o Options) {
	interval := o.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	var last Result
	failing := false
	for {
		res, err := Pass(ctx, o)
		written := res.Written
		res.Written = 0
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			// Once per outage, not once a minute.
			if !failing {
				o.Log.Warn().Err(err).Msg("sign-in configurations not checked for encryption; every pass tries again")
			}
		case written > 0 || res != last:
			o.Log.Info().Int("configs", res.Configs).Int("notEncrypted", res.NotEncrypted).Int("unknown", res.Unknown).
				Int("written", written).Int("failed", res.Failed).Int("kindsWithoutStatus", res.NoStatus).
				Msg("sign-in configurations checked for encryption")
		}
		failing = err != nil
		if err == nil {
			last = res
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
