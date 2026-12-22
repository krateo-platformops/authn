package storage

import (
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
)

// ReservedAtAnnotation marks a session Secret that is only a reservation (POST
// /usernames/reserve): a shell holding a username's claim before its first
// sign-in. Its value is when it was reserved, RFC 3339 in UTC. The first
// sign-in's write replaces the Secret's annotations, so the marker is gone
// from any Secret a person has used; one that still carries it was never
// signed in under.
const ReservedAtAnnotation = "authn.krateo.io/reserved-at"

// IsReservation reports whether sec is a reservation: it carries the marker
// and holds no credential material, no stripped-credential marker and no
// strategy. That is the shape authn writes for one, and nothing a sign-in
// leaves behind.
func IsReservation(sec *corev1.Secret) bool {
	if sec == nil {
		return false
	}
	ann := sec.GetAnnotations()
	if _, ok := ann[ReservedAtAnnotation]; !ok {
		return false
	}
	if _, ok := ann[CredentialStrippedAtAnnotation]; ok {
		return false
	}
	if ann[StrategyAnnotation] != "" {
		return false
	}
	return len(sec.Data) == 0 && len(sec.StringData) == 0
}

// ParseClaim parses a claim as an identity: a JSON array of exactly three
// strings, the strategy, the issuer and the subject's id. Spacing and escaping
// don't matter to what it means; anything that isn't such an array isn't a
// claim.
func ParseClaim(claim string) (parts [3]string, ok bool) {
	var raw []json.RawMessage
	if err := json.Unmarshal([]byte(claim), &raw); err != nil || len(raw) != 3 {
		return parts, false
	}
	for i, r := range raw {
		// json.Unmarshal into a string accepts null (leaving ""); a claim's
		// element is a JSON string, nothing else.
		if len(r) == 0 || r[0] != '"' {
			return parts, false
		}
		if err := json.Unmarshal(r, &parts[i]); err != nil {
			return parts, false
		}
	}
	return parts, true
}

// SameClaim reports whether a and b name the same identity: both parse
// (ParseClaim) and their three strings are equal, in order. A claim that
// doesn't parse is never the same as any, itself included. It is the one
// comparison of claims, whatever wrote them: authn writes its own compact
// form (EncodeClaim), an administrator who reserves a name may space or escape
// it as they like.
func SameClaim(a, b string) bool {
	pa, ok := ParseClaim(a)
	if !ok {
		return false
	}
	pb, ok := ParseClaim(b)
	return ok && pa == pb
}
