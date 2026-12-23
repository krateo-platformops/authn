package storage

import (
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
)

// ReservedAtAnnotation records when a reservation (POST /usernames/reserve)
// was written, RFC 3339 in UTC. It is information: a reservation is told by
// its shape (IsReservation), so one made by hand without it behaves the same.
// The first sign-in's write replaces the Secret's annotations, so it is gone
// from any Secret a person has used.
const ReservedAtAnnotation = "authn.krateo.io/reserved-at"

// IsReservation reports whether sec is a reservation, by its shape and not by
// the marker: it carries a claim, no credential material (no Data or
// StringData), no stripped-credential marker and no strategy. That is the shape
// POST /usernames/reserve writes and the one an administrator writes by hand
// (the username and the claim only), and nothing a sign-in leaves behind: a
// sign-in records a strategy, and a stripped session keeps its strategy and has
// the marker. A Secret with no claim (written before claims) is no
// reservation. ReservedAtAnnotation is information only: who reads the Secret
// sees when it was reserved.
func IsReservation(sec *corev1.Secret) bool {
	if sec == nil {
		return false
	}
	ann := sec.GetAnnotations()
	if ann[ClaimAnnotation] == "" || ann[StrategyAnnotation] != "" {
		return false
	}
	// A blocked reservation is no plain reservation any more: release leaves it.
	if _, ok := ann[BlockedAnnotation]; ok {
		return false
	}
	if _, ok := ann[CredentialStrippedAtAnnotation]; ok {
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
