// Package userstatus says on each basic User whether its name is its own
// (condition NameAvailable, authn#275).
//
// An administrator may create a User whose name belongs to somebody else, for
// example a person who signs in through OIDC, and somebody else may take a name
// before its User first signs in. authn refuses that User's sign-in, so nobody
// gets another person's rights, but the object looked usable.
//
// The condition is for people and tools to read; a sign-in decides for itself.
// It never says who holds the name. One pass a minute covers both orders, which a
// check at the User's creation would not. It runs on the replica that holds the
// renewal Lease, like authn's other work of that kind.
package userstatus

import (
	"context"
	"time"

	basicv1alpha1 "github.com/krateo-platformops/authn/apis/authn/basic/v1alpha1"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/rs/zerolog"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

// DefaultInterval is how often the Users are looked at.
const DefaultInterval = time.Minute

// GVR is the basic User's resource.
var GVR = schema.GroupVersionResource{Group: basicv1alpha1.Group, Version: basicv1alpha1.Version, Resource: "users"}

type Options struct {
	Client dynamic.Interface
	// Namespace is where the Users are: authn's own.
	Namespace string
	Lookup    kubeconfig.NameLookup
	Naming    storage.Naming
	// RefusedNames is the installation's rule about names nobody holds.
	RefusedNames kubeconfig.RefusedNames
	Interval     time.Duration
	Log          zerolog.Logger
}

// Result counts what a pass found, for the log line and for tests.
type Result struct {
	Users   int
	Taken   int // whose name belongs to somebody else, or is refused by the installation
	Written int
	Failed  int // couldn't be told or written; the next pass tries again
}

// Pass looks at every User once and writes the conditions that changed.
func Pass(ctx context.Context, o Options) (Result, error) {
	var res Result
	users := o.Client.Resource(GVR).Namespace(o.Namespace)
	list, err := users.List(ctx, metav1.ListOptions{})
	if err != nil {
		return res, kerr.Wrap("listing the basic Users", err)
	}
	for i := range list.Items {
		obj := &list.Items[i]
		if obj.GetDeletionTimestamp() != nil {
			continue
		}
		res.Users++
		var user basicv1alpha1.User
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &user); err != nil {
			res.Failed++
			continue
		}
		// The identity a sign-in of this User has (internal/routes/auth/basic).
		who := kubeconfig.Claimant{Strategy: storage.StrategyBasic, Issuer: user.Namespace, Subject: user.Name}
		why, err := kubeconfig.NameRefusal(ctx, o.Lookup, o.Naming, o.RefusedNames, who, user.Name)
		if err != nil {
			res.Failed++
			continue
		}
		if why != "" {
			res.Taken++
		}
		if !meta.SetStatusCondition(&user.Status.Conditions, condition(why, user.Generation)) {
			continue
		}
		status, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&user.Status)
		if err == nil {
			err = unstructured.SetNestedMap(obj.Object, status, "status")
		}
		if err == nil {
			_, err = users.UpdateStatus(ctx, obj, metav1.UpdateOptions{})
		}
		switch {
		case err == nil:
			res.Written++
		case apierrors.IsConflict(err): // changed meanwhile: the next pass reads it again
		default:
			res.Failed++
		}
	}
	return res, nil
}

func condition(why kubeconfig.Refusal, generation int64) metav1.Condition {
	c := metav1.Condition{Type: basicv1alpha1.ConditionNameAvailable, ObservedGeneration: generation}
	switch why {
	case "":
		c.Status, c.Reason = metav1.ConditionTrue, basicv1alpha1.ReasonNameAvailable
		c.Message = "nobody else holds this name"
	case kubeconfig.RefusalHeldLegacy:
		c.Status, c.Reason = metav1.ConditionFalse, basicv1alpha1.ReasonNameHeldByEarlierCredential
		c.Message = "an earlier credential that isn't this User's holds the name: this User can't sign in"
	case kubeconfig.RefusalReserved:
		c.Status, c.Reason = metav1.ConditionFalse, basicv1alpha1.ReasonNameReserved
		c.Message = "this installation gives names of this form to nobody new: this User can't sign in. Create one with another name"
	default:
		c.Status, c.Reason = metav1.ConditionFalse, basicv1alpha1.ReasonNameHeldByAnother
		c.Message = "the name belongs to another identity: this User can't sign in. Create one with another name"
	}
	return c
}

// Run looks at the Users at once, then every Interval, until ctx is done.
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
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			// Once per outage, not once a minute.
			if !failing {
				o.Log.Warn().Err(err).Msg("basic User names not checked; every pass tries again")
			}
		case res.Written > 0 || res.Failed != last.Failed || res.Taken != last.Taken:
			o.Log.Info().Int("users", res.Users).Int("taken", res.Taken).Int("written", res.Written).Int("failed", res.Failed).
				Msg("basic User names checked")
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
