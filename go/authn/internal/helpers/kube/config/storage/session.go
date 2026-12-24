package storage

import (
	"strings"

	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/plumbing/endpoints"
	corev1 "k8s.io/api/core/v1"
)

// IsSessionSecretName reports whether name is a session Secret's: neither a
// step-up's nor a delegated credential's.
func IsSessionSecretName(name string) bool {
	return strings.HasSuffix(name, endpoints.ClientConfigSuffix) && len(name) > len(endpoints.ClientConfigSuffix) &&
		!IsStepUpSecretName(name) && !IsDelegatedSecretName(name)
}

// IssuedTo is the username sec says it was issued to: its annotation, else its
// certificate's CommonName (the identity backfill reads it the same way), else
// "". Never the Secret's name: that is a lossy rewrite (john.doe's is
// johndoe-clientconfig).
func IssuedTo(sec *corev1.Secret) string {
	if u := sec.GetAnnotations()[UsernameAnnotation]; u != "" {
		return u
	}
	if crt, err := kube.ParseCertificateBase64(string(sec.Data[ClientCertLabel])); err == nil {
		return crt.Subject.CommonName
	}
	return ""
}
