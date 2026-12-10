// Package credentialstrip removes the expired credential from a person's
// session Secret, and keeps the Secret.
//
// A person's session Secret, <user>-clientconfig, holds two things: the
// credential (a client certificate and its key), which dies with the
// certificate, and the person's name claim (storage.ClaimAnnotation), which
// must outlive it. The name guard decides a returning person from that claim:
// delete the Secret and the claim is released, the next sign-in is a first
// claim, and an identity source's name that tenant RoleBindings already name
// is refused as name_bound. So an expired credential is stripped, never
// deleted: the Secret keeps its claim, labels, annotations and
// ownerReferences, and the person's next sign-in rewrites it through the
// normal update path with a fresh certificate.
//
// It is conservative:
//   - only session Secrets (<user>-clientconfig) are considered; step-up and
//     delegated credentials are the step-up sweep's, and are deleted there;
//   - only a person's: strategy basic, ldap, oauth or oidc. A service
//     identity's, authn's own and one of unknown origin are never touched;
//   - expiry is read from the stored certificate, and only once it has been
//     expired for Grace; an unreadable certificate leaves the Secret alone;
//   - only a Secret whose ownership survives the strip: it must carry a claim
//     (the name guard's rule 2) and, with exact naming, the username
//     annotation too, since endpoints.OwnsSecret can no longer read the
//     certificate's CN. Any other is kept as it is;
//   - the write carries the resourceVersion read, so a login that rewrote the
//     Secret meanwhile wins with a conflict, which is a skip.
package credentialstrip

import (
	"context"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// EnvStrip turns the strip on. The chart renders it from
// expiredCredentials.strip, false by default.
const EnvStrip = "AUTHN_STRIP_EXPIRED_CREDENTIALS"

const (
	// DefaultInterval is how often a pass runs: the step-up sweep's.
	DefaultInterval = 5 * time.Minute
	// DefaultGrace is how long a certificate must have been expired before
	// its Secret is stripped (clock skew), the step-up sweep's.
	DefaultGrace = 5 * time.Minute
)

type Options struct {
	Client kubernetes.Interface
	// Namespaces to scan; duplicates and empty entries are ignored.
	Namespaces []string
	Interval   time.Duration
	Grace      time.Duration
	// Naming is how session Secrets are named. With Exact, a Secret is
	// stripped only if it also carries the username annotation.
	Naming storage.Naming
	// Now defaults to time.Now.
	Now func() time.Time
	Log zerolog.Logger
	// Update replaces one Secret and returns the apiserver's HTTP status (0
	// when it isn't known). Default: Client's typed update. Production passes
	// RESTUpdate, so each audit record carries the status the apiserver
	// answered.
	Update func(ctx context.Context, sec *corev1.Secret) (int, error)
	// Audit records each write (AUDIT-4). Nil records nothing.
	Audit *auditlog.Controller
}

// RESTUpdate updates a Secret through rc and reports the apiserver's status.
func RESTUpdate(rc rest.Interface) func(context.Context, *corev1.Secret) (int, error) {
	return func(ctx context.Context, sec *corev1.Secret) (int, error) {
		var code int
		res := rc.Put().Namespace(sec.Namespace).Resource("secrets").Name(sec.Name).Body(sec).Do(ctx)
		res.StatusCode(&code)
		return code, res.Error()
	}
}

// Result counts what a pass did, for the log line and for tests.
type Result struct {
	Scanned   int // a person's session Secrets seen
	Stripped  int
	Done      int // already stripped: nothing to do
	Kept      int // can't be stripped safely, or its certificate is unreadable
	Refused   int // the apiserver refused the update (an admission policy, RBAC)
	Conflicts int // rewritten or deleted since the list, left to the login
}

// persons are the strategies whose credential is a person's.
func person(s storage.Strategy) bool {
	switch s {
	case storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC:
		return true
	}
	return false
}

// nonCredential are the keys of a session Secret that grant nothing: where the
// cluster is. Every other key is credential material and is removed (the
// certificate, the key, and any kubeconfig or token a Secret might hold).
var nonCredential = map[string]bool{
	storage.CALabel:        true,
	storage.ServerUrlLabel: true,
	storage.ProxyUrlLabel:  true,
}

// HasCredential reports whether sec still holds credential material.
func HasCredential(sec *corev1.Secret) bool {
	for k := range sec.Data {
		if !nonCredential[k] {
			return true
		}
	}
	return len(sec.StringData) > 0
}

// Stripped reports whether sec has the shape of a stripped session Secret: a
// person's, its claim and strategy kept, no credential in it.
func Stripped(sec *corev1.Secret) bool {
	ann := sec.GetAnnotations()
	return ann[storage.ClaimAnnotation] != "" && ann[storage.StrategyAnnotation] != "" && !HasCredential(sec)
}

// survivesStrip reports whether ownership of sec can still be proven once its
// certificate is gone: by its claim, and with exact naming by the username
// annotation too (endpoints.OwnsSecret reads the annotation when there is no
// certificate).
func survivesStrip(sec *corev1.Secret, naming storage.Naming) bool {
	ann := sec.GetAnnotations()
	if ann[storage.ClaimAnnotation] == "" {
		return false
	}
	if naming.Exact && ann[storage.UsernameAnnotation] == "" {
		return false
	}
	return true
}

// Strip makes one pass and strips the expired credentials it finds.
func Strip(ctx context.Context, o Options) (Result, error) {
	var res Result
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	grace := o.Grace
	if grace <= 0 {
		grace = DefaultGrace
	}
	update := o.Update
	if update == nil {
		update = func(ctx context.Context, sec *corev1.Secret) (int, error) {
			_, err := o.Client.CoreV1().Secrets(sec.Namespace).Update(ctx, sec, metav1.UpdateOptions{})
			return 0, err
		}
	}

	seen := map[string]bool{}
	for _, ns := range o.Namespaces {
		if ns == "" || seen[ns] {
			continue
		}
		seen[ns] = true

		list, err := o.Client.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return res, kerr.Wrap("listing the session Secrets", err)
		}
		for i := range list.Items {
			sec := &list.Items[i]
			// A session Secret only: not a step-up or a delegated one.
			if !isSession(sec.Name) {
				continue
			}
			if !person(storage.Strategy(sec.GetAnnotations()[storage.StrategyAnnotation])) {
				continue
			}
			res.Scanned++
			// The Secret is named after its user: every line names it by uid.
			log := o.Log.With().Str("namespace", ns).Str("secret.uid", string(sec.UID)).Logger()

			if !HasCredential(sec) {
				res.Done++
				continue
			}
			crt, err := kube.ParseCertificateBase64(string(sec.Data[storage.ClientCertLabel]))
			if err != nil {
				res.Kept++
				log.Warn().Err(err).Msg("credential strip: certificate unreadable, left in place")
				continue
			}
			if now().Before(crt.NotAfter.Add(grace)) {
				continue
			}
			if !survivesStrip(sec, o.Naming) {
				res.Kept++
				log.Warn().Bool("exact", o.Naming.Exact).
					Msg("credential strip: the Secret's owner couldn't be proven without its certificate (no claim, or no username annotation); left in place")
				continue
			}

			next := sec.DeepCopy()
			for k := range next.Data {
				if !nonCredential[k] {
					delete(next.Data, k)
				}
			}
			next.StringData = nil
			// next carries the resourceVersion read: a login that rewrote the
			// Secret since the list wins with a conflict.
			code, err := update(ctx, next)
			ref := auditlog.SecretRef{Namespace: ns, Name: sec.Name, UID: string(sec.UID), ResourceVersion: sec.ResourceVersion}
			if err == nil {
				ref.ResourceVersion = next.ResourceVersion
			}
			o.Audit.CredentialStripped(ctx, ref, code, err)
			switch {
			case err == nil:
				res.Stripped++
				log.Info().Time("notAfter", crt.NotAfter).Msg("credential strip: expired credential removed, Secret and claim kept")
			case apierrors.IsConflict(err) || apierrors.IsNotFound(err):
				res.Conflicts++
			default:
				// An admission policy, RBAC or the apiserver said no. The
				// class names no object; the pass goes on.
				res.Refused++
				log.Warn().Str("class", kerr.Class(err)).Err(kerr.Wrap("stripping an expired credential", err)).
					Msg("credential strip: update refused")
			}
		}
	}
	return res, nil
}

// isSession reports whether name is a session Secret's: <user>-clientconfig,
// not a step-up's or a delegated credential's.
func isSession(name string) bool {
	return len(name) > len(endpoints.ClientConfigSuffix) &&
		name[len(name)-len(endpoints.ClientConfigSuffix):] == endpoints.ClientConfigSuffix &&
		!storage.IsStepUpSecretName(name) && !storage.IsDelegatedSecretName(name)
}

// Run strips at once, then every Interval, until ctx is done. A failed pass is
// logged and retried at the next tick.
func Run(ctx context.Context, o Options) {
	interval := o.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		res, err := Strip(ctx, o)
		if err != nil {
			o.Log.Err(err).Msg("credential strip")
		} else if res.Stripped > 0 || res.Kept > 0 || res.Refused > 0 || res.Conflicts > 0 {
			o.Log.Info().Int("scanned", res.Scanned).Int("stripped", res.Stripped).
				Int("kept", res.Kept).Int("refused", res.Refused).Int("conflicts", res.Conflicts).
				Msg("credential strip done")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
