package config

import (
	"context"
	"errors"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/plumbing/usernames"
	corev1 "k8s.io/api/core/v1"
)

// Unavailable is why a username can't be given to a new identity (POST
// /usernames/check): the reasons a sign-in's name guard refuses, plus a name
// authn would never issue.
type Unavailable string

const (
	// UnavailableInvalid: not a username authn issues (empty, too long, or
	// not in the DNS-1123 form; plumbing usernames.Check).
	UnavailableInvalid Unavailable = "invalid"
	// UnavailableReserved: a name reserved to Kubernetes or the platform, or
	// one nobody holds that the installation refuses (RefusedNames).
	UnavailableReserved Unavailable = "reserved"
	// UnavailableClaimed: an identity holds the name's claim.
	UnavailableClaimed Unavailable = "name_claimed"
	// UnavailableHeldLegacy: a Secret written before claims existed holds the
	// name.
	UnavailableHeldLegacy Unavailable = "name_held_legacy"
	// UnavailableProvisioned: an administrator provisioned the name as a basic
	// User or ServiceAccount mapping.
	UnavailableProvisioned Unavailable = "name_provisioned"
	// UnavailableBound: a RoleBinding or ClusterRoleBinding names it as a User.
	UnavailableBound Unavailable = "name_bound"
)

// Unavailables lists every Unavailable, for a caller that maps them.
var Unavailables = []Unavailable{UnavailableInvalid, UnavailableReserved, UnavailableClaimed,
	UnavailableHeldLegacy, UnavailableProvisioned, UnavailableBound}

// CheckUsername reports whether username could be given to a new identity
// from an identity source, which doesn't exist yet: "" when it is available,
// else why not. It reads what the name guard reads, in the guard's order, and
// writes nothing. A name without a Secret of its own is asked of its Person object
// by the guard's rule (storage.OwnerWithout): one that is somebody's is claimed.
//
// It is stricter than a sign-in on one point, deliberately: with no identity
// to compare, ANY existing <username>-clientconfig makes the name unavailable.
// A sign-in would admit the identity whose claim it carries, or let the
// strategy that wrote a pre-claims Secret adopt it; neither is a new person,
// and an access request must never hand an existing user's name to someone
// else.
//
// An error is a lookup that failed: the caller can't know, so it must treat
// the name as unavailable and retry.
func CheckUsername(ctx context.Context, lookup NameLookup, username string) (Unavailable, error) {
	return CheckUsernameWith(ctx, lookup, storage.Naming{}, username)
}

// CheckUsernameWith is CheckUsername under naming, for a caller that expects
// no particular identity (CheckUsernameFor with expected "").
func CheckUsernameWith(ctx context.Context, lookup NameLookup, naming storage.Naming, username string) (Unavailable, error) {
	why, _, err := CheckUsernameFor(ctx, lookup, naming, username, "")
	return why, err
}

// ClaimedBy is whose claim holds a name, as CheckUsernameFor compares it with
// the claim a caller expects. It names no identity: only whether it is the
// expected one.
type ClaimedBy string

const (
	// ClaimedByYou: the name's claim is the expected one.
	ClaimedByYou ClaimedBy = "you"
	// ClaimedByAnother: the name's claim is someone else's.
	ClaimedByAnother ClaimedBy = "another"
)

// NameCheck is what CheckUsernameDetail found.
type NameCheck struct {
	// Unavailable is why the name can't be given to a new identity, "" when it
	// can.
	Unavailable Unavailable
	// ClaimedBy is whether the name's claim is the expected identity's. Set
	// only with UnavailableClaimed and an expected claim.
	ClaimedBy ClaimedBy
	// SignedIn is set only with ClaimedByYou: whether the expected identity
	// has signed in under the name (a Secret that carries its claim and is no
	// reservation, storage.IsReservation), or only holds a reservation of it.
	// Nil otherwise: nothing about another's name, or about no expected
	// identity, is said.
	SignedIn *bool
}

// CheckUsernameFor is CheckUsername under naming, for a caller that expects a
// given identity to hold the name: expected is that identity's claim
// (storage.EncodeClaim), "" for none. When the name is claimed
// (UnavailableClaimed) and expected is set, it also reports whether the claim
// is expected's, without learning who else holds a name it doesn't (whether
// the person has signed in is CheckUsernameDetail's SignedIn: a claim alone
// may be a reservation nobody has used).
// With expected "", or for any other answer, ClaimedBy is "". A name authn
// wouldn't issue is claimed too when it is expected's own (ownOr).
//
// With exact naming (authn#140) a name is invalid when its Secret can't be
// named after it exactly (endpoints.ExactSecretName), as a sign-in from an
// identity source is refused (name_not_issued), and every name the session
// Secret may have is read, exact first (storage.Naming.SessionNames). Still
// stricter than a sign-in: a Secret under EITHER name makes the name
// unavailable, even a legacy one that is another username's (john.doe's legacy
// name is johndoe-clientconfig, which may be johndoe's), which a sign-in
// passes over. The first Secret found says why: name_claimed when it carries a
// claim and is the name's own (endpoints.OwnsSecret) or sits under the name
// authn would write; name_held_legacy otherwise. Only a name_claimed answer is
// compared with expected.
func CheckUsernameFor(ctx context.Context, lookup NameLookup, naming storage.Naming, username, expected string) (Unavailable, ClaimedBy, error) {
	c, err := CheckUsernameDetail(ctx, lookup, naming, RefusedNames{}, username, expected)
	return c.Unavailable, c.ClaimedBy, err
}

// CheckUsernameDetail is CheckUsernameFor with whether the expected identity
// has signed in (NameCheck.SignedIn), for a name its claim holds. With exact
// naming every name the session Secret may have is read (SessionNames), as the
// guard and SessionIdentity do: an own session under any of them is a sign-in,
// even when a reservation sits under the first. names is the installation's rule
// about names nobody holds: one it matches is UnavailableReserved, after every
// answer about who holds the name. The shorter forms above apply no such rule.
func CheckUsernameDetail(ctx context.Context, lookup NameLookup, naming storage.Naming, names RefusedNames, username, expected string) (NameCheck, error) {
	why, by, err := checkUsernameFor(ctx, lookup, naming, names, username, expected)
	c := NameCheck{Unavailable: why, ClaimedBy: by}
	if err != nil || by != ClaimedByYou {
		return c, err
	}
	in, err := signedInUnder(ctx, lookup, naming, username, expected)
	if err != nil {
		return NameCheck{}, err
	}
	c.SignedIn = &in
	return c, nil
}

// signedInUnder reports whether a Secret of username's names carries expected's
// claim and is no reservation: the person has signed in. A stripped session
// counts (it carries its strategy), and so does the Person object of a name that
// is expected's (people.keepOwner): the session's Secret can be gone.
func signedInUnder(ctx context.Context, lookup NameLookup, naming storage.Naming, username, expected string) (bool, error) {
	own := func(sec *corev1.Secret) bool {
		return sec != nil && storage.SameClaim(sec.GetAnnotations()[storage.ClaimAnnotation], expected) && !storage.IsReservation(sec)
	}
	if !naming.Exact {
		sec, err := lookup.SessionSecret(ctx, username)
		if err != nil || own(sec) {
			return err == nil, err
		}
	} else {
		for i, name := range naming.SessionNames(username) {
			sec, err := lookup.Secret(ctx, name)
			if err != nil {
				return false, err
			}
			if own(sec) && (i == 0 || naming.Owns(sec, username)) {
				return true, nil
			}
		}
	}
	owner, err := lookup.Owner(ctx, username)
	return err == nil && owner.Is(expected) && owner.SignedIn, err
}

// ownOr answers a name authn wouldn't issue today (why). An identity can hold
// one all the same: LDAP's uid is issued as it is with legacy naming, and exact
// naming or a longer reserved list can come after the sign-in. So a caller that
// expects the identity is told that the name is its own, as NamesOf lists it:
// the Secret carries expected's claim and was issued to exactly this username
// (its name is a lossy rewrite, and may be another username's), or, with no such
// Secret, the Person object says so. Everybody else is answered why, whoever holds
// the name.
func ownOr(ctx context.Context, lookup NameLookup, naming storage.Naming, username, expected string, why Unavailable) (Unavailable, ClaimedBy, error) {
	if username == "" || expected == "" {
		return why, "", nil
	}
	var secs []*corev1.Secret
	for _, name := range naming.SessionNames(username) {
		sec, err := lookup.Secret(ctx, name)
		if err != nil {
			return "", "", err
		}
		secs = append(secs, sec)
		if sec != nil && storage.SameClaim(sec.GetAnnotations()[storage.ClaimAnnotation], expected) && storage.IssuedTo(sec) == username {
			return UnavailableClaimed, ClaimedByYou, nil
		}
	}
	owner, err := storage.OwnerWithout(ctx, lookup, username, secs...)
	if err != nil {
		return "", "", err
	}
	if owner.Is(expected) {
		return UnavailableClaimed, ClaimedByYou, nil
	}
	return why, "", nil
}

func checkUsernameFor(ctx context.Context, lookup NameLookup, naming storage.Naming, names RefusedNames, username, expected string) (Unavailable, ClaimedBy, error) {
	if lookup == nil {
		return "", "", errors.New("no name lookup")
	}
	// Reserved first, so a reserved name is reported as such and not as an
	// invalid shape (usernames.Check refuses both).
	if username != "" && reservedName(username) {
		return ownOr(ctx, lookup, naming, username, expected, UnavailableReserved)
	}
	// claimed answers a name that somebody holds: whose it is, when the caller
	// expects someone.
	claimed := func(yours bool) (Unavailable, ClaimedBy, error) {
		switch {
		case expected == "":
			return UnavailableClaimed, "", nil
		case yours:
			return UnavailableClaimed, ClaimedByYou, nil
		default:
			return UnavailableClaimed, ClaimedByAnother, nil
		}
	}
	// held answers the name for sec, the first Secret found under its names. own
	// is whether a claim on sec counts for the username.
	held := func(sec *corev1.Secret, own, first bool) (Unavailable, ClaimedBy, error) {
		owner, err := storage.OwnerWithout(ctx, lookup, username, sec)
		if err != nil {
			return "", "", err
		}
		have := sec.GetAnnotations()[storage.ClaimAnnotation]
		switch {
		case have != "" && own:
			return claimed(storage.SameClaim(have, expected) && (!owner.Known() || owner.Is(expected)))
		case owner.Known() && !first:
			// Another username's Secret, which a sign-in passes over.
			return claimed(owner.Is(expected))
		}
		return UnavailableHeldLegacy, "", nil
	}
	if naming.Exact {
		if !naming.Issuable(username) {
			return ownOr(ctx, lookup, naming, username, expected, UnavailableInvalid)
		}
		for i, name := range naming.SessionNames(username) {
			sec, err := lookup.Secret(ctx, name)
			if err != nil {
				return "", "", err
			}
			if sec == nil {
				continue
			}
			return held(sec, i == 0 || naming.Owns(sec, username), i == 0)
		}
	} else {
		if err := usernames.Check(username); err != nil {
			return ownOr(ctx, lookup, naming, username, expected, UnavailableInvalid)
		}
		sec, err := lookup.SessionSecret(ctx, username)
		if err != nil {
			return "", "", err
		}
		if sec != nil {
			return held(sec, true, true)
		}
	}
	// No Secret at all.
	owner, err := storage.OwnerWithout(ctx, lookup, username)
	if err != nil {
		return "", "", err
	}
	if owner.Known() {
		return claimed(owner.Is(expected))
	}
	if names.Refuses(username) {
		return UnavailableReserved, "", nil
	}
	provisioned, err := lookup.Provisioned(ctx, username)
	if err != nil {
		return "", "", err
	}
	if provisioned {
		return UnavailableProvisioned, "", nil
	}
	bound, err := lookup.BoundAsUser(ctx, username)
	if err != nil {
		return "", "", err
	}
	if bound {
		return UnavailableBound, "", nil
	}
	return "", "", nil
}
