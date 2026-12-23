package storage

import (
	"time"

	corev1 "k8s.io/api/core/v1"
)

// nonCredential are the keys of a session Secret that grant nothing: where the
// cluster is. Every other key is credential material and is removed by
// StripCredential (the certificate, the key, and any kubeconfig or token a
// Secret might hold).
var nonCredential = map[string]bool{
	CALabel:        true,
	ServerUrlLabel: true,
	ProxyUrlLabel:  true,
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

// StripCredential is a copy of sec with its credential removed and the strip's
// marker (CredentialStrippedAtAnnotation, at in RFC 3339 UTC) set: the Secret
// keeps its claim, labels, other annotations and ownerReferences. The copy
// carries the resourceVersion read, so an update of it that lost a race fails
// with a conflict. It is the one strip: the expired-credential strip, "end this
// sign-in" and the credential taken back from a sign-in that met a block all
// use it.
func StripCredential(sec *corev1.Secret, at time.Time) *corev1.Secret {
	next := sec.DeepCopy()
	for k := range next.Data {
		if !nonCredential[k] {
			delete(next.Data, k)
		}
	}
	next.StringData = nil
	if next.Annotations == nil {
		next.Annotations = map[string]string{}
	}
	next.Annotations[CredentialStrippedAtAnnotation] = at.UTC().Format(time.RFC3339)
	return next
}
