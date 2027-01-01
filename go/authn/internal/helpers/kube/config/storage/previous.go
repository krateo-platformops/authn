package storage

import (
	"crypto/tls"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/plumbing/jwtutil"
	corev1 "k8s.io/api/core/v1"
)

// PreviousState is what became of the session credential a person had before the
// one a sign-in stores.
type PreviousState string

const (
	// PreviousNone: there was none. No Secret, or a reservation.
	PreviousNone PreviousState = "none"
	// PreviousEnded: it expired, was taken out of its Secret, or the sign-in it
	// came from was ended after it was issued.
	PreviousEnded PreviousState = "ended"
	// PreviousChanged: still valid, and not what this sign-in would be issued:
	// another username, other groups, another strategy, claim, CA, server or proxy.
	PreviousChanged PreviousState = "changed"
	// PreviousValid: still valid, and the same but for its key and its expiry.
	PreviousValid PreviousState = "valid"
	// PreviousUnknown: what is stored doesn't say.
	PreviousUnknown PreviousState = "unknown"
)

// Previous is the state of a person's previous session credential at the moment
// of a sign-in, and how long a valid one had left. It names nobody. The zero
// value is that of a write that is no person's sign-in.
type Previous struct {
	State PreviousState
	// Left is set with PreviousValid only.
	Left time.Duration
}

// previousCredential says what the session credential was that username had
// before the sign-in nfo stores, from Secrets the write has read: the one under
// the name it writes (have) or, when no sign-in has written that one, the
// person's other session Secret (other). Either can be nil. validAfter is the
// latest of the person's, "" for none, and groups are the new credential's. It
// reads nothing and has no error.
func previousCredential(have, other *corev1.Secret, username, validAfter string, groups []string, nfo *AuthInfo) Previous {
	if p, _ := PrincipalFor(nfo.Strategy, ""); nfo.StepUp || p != string(jwtutil.PrincipalHuman) {
		return Previous{}
	}
	sec := have
	if !signedInTo(sec) {
		sec = other
	}
	if !signedInTo(sec) {
		return Previous{State: PreviousNone}
	}

	ann := sec.GetAnnotations()
	if _, stripped := ann[CredentialStrippedAtAnnotation]; stripped {
		return Previous{State: PreviousEnded}
	}
	crt, err := kube.ParseCertificateBase64(string(sec.Data[ClientCertLabel]))
	if err != nil {
		return Previous{State: PreviousUnknown}
	}
	at := now()
	left := crt.NotAfter.Sub(at)
	if left <= 0 {
		return Previous{State: PreviousEnded}
	}
	// Compared with valid-after is when authn issued it, never the certificate's
	// NotBefore, which the signer sets back.
	issuedAt := IssuedAtOf(sec)
	if issuedAt.IsZero() || at.Before(crt.NotBefore) || !KeyMatches(sec) {
		return Previous{State: PreviousUnknown}
	}
	if validAfter != "" {
		limit, err := time.Parse(time.RFC3339, validAfter)
		if err != nil {
			return Previous{State: PreviousUnknown}
		}
		if issuedAt.Before(limit) {
			return Previous{State: PreviousEnded}
		}
	}

	claim := ann[ClaimAnnotation]
	if crt.Subject.CommonName != username || !sameGroups(crt.Subject.Organization, groups) ||
		ann[StrategyAnnotation] != string(nfo.Strategy) ||
		claim != nfo.Claim && !SameClaim(claim, nfo.Claim) ||
		!SameCluster(sec, nfo.CAData, nfo.Server, nfo.ProxyURL) {
		return Previous{State: PreviousChanged}
	}
	return Previous{State: PreviousValid, Left: left}
}

// signedInTo reports whether a sign-in has written sec, whatever is left of it. A
// reservation, blocked or not, has neither a credential nor a strategy.
func signedInTo(sec *corev1.Secret) bool {
	if sec == nil {
		return false
	}
	ann := sec.GetAnnotations()
	_, stripped := ann[CredentialStrippedAtAnnotation]
	return stripped || ann[StrategyAnnotation] != "" || HasCredential(sec)
}

// sameGroups reports whether a and b hold the same groups: a certificate's are a
// set, and their order says nothing.
func sameGroups(a, b []string) bool {
	set := func(s []string) []string { return slices.Compact(slices.Sorted(slices.Values(s))) }
	return slices.Equal(set(a), set(b))
}

// SameCluster reports whether sec says where the cluster is as a credential
// stored with this CA, server and proxy would.
func SameCluster(sec *corev1.Secret, caData, server, proxyURL string) bool {
	return string(sec.Data[CALabel]) == caData &&
		string(sec.Data[ServerUrlLabel]) == server &&
		string(sec.Data[ProxyUrlLabel]) == proxyURL
}

// KeyMatches reports whether sec's private key is its certificate's.
func KeyMatches(sec *corev1.Secret) bool {
	var pair [2][]byte
	for i, k := range []string{ClientCertLabel, ClientKeyLabel} {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sec.Data[k])))
		if err != nil {
			return false
		}
		pair[i] = raw
	}
	_, err := tls.X509KeyPair(pair[0], pair[1])
	return err == nil
}
