package config

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/usernames"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
)

// systemGroupPrefix is Kubernetes' reserved group prefix.
const systemGroupPrefix = "system:"

// NameLookup reads the cluster facts the name guard decides from.
type NameLookup interface {
	// SessionSecret returns username's session credential Secret, or nil
	// when there is none.
	SessionSecret(ctx context.Context, username string) (*corev1.Secret, error)
	// Secret returns the Secret named name in authn's namespace, or nil when
	// there is none. It tells a refused or failed issuance which write it
	// would have sent (AUDIT-4).
	Secret(ctx context.Context, name string) (*corev1.Secret, error)
	// Provisioned reports whether an administrator created an identity with
	// this name in authn's namespace: a basic User or a ServiceAccount
	// mapping.
	Provisioned(ctx context.Context, username string) (bool, error)
	// BoundAsUser reports whether any RoleBinding or ClusterRoleBinding in
	// the cluster names username as a User subject.
	BoundAsUser(ctx context.Context, username string) (bool, error)
	// Owner is whose username is, as its Person object says; the zero Owner when
	// people.keepOwner is off.
	Owner(ctx context.Context, username string) (storage.Owner, error)
}

// nameGuard decides whether a username may be issued to an identity. A
// username grants whatever the cluster grants to that name, so it must never
// reach an identity it wasn't meant for:
//   - A username issued before is issued again only to the identity recorded
//     in its claim (storage.ClaimAnnotation).
//   - A Secret written before claims existed goes only to the username its
//     client certificate was issued to (endpoints.OwnsSecret), since its name
//     is a lossy rewrite of the username. Given that, it is adopted by the first
//     login of the strategy that wrote it; an administrator-provisioned
//     identity (basic, serviceaccount) also adopts one whose strategy is
//     unknown: the administrator chose its name.
//   - An identity source (ldap, oauth, oidc) chooses its own usernames, so
//     it may not take a reserved name, a name an administrator provisioned,
//     or a name any RBAC binding already grants rights to, unless the name is
//     already claimed by this same identity.
//   - A name nobody holds that the installation refuses (RefusedNames) goes to
//     no person, whether an identity source or an administrator chose it. A
//     ServiceAccount mapping isn't a person, and may have it.
//   - A name with no Secret of its own whose Person object says whose it is
//     (people.keepOwner) is issued only to that identity. Where there is a Secret,
//     it decides and the object isn't asked.
//
// With exact naming (storage.Naming.Exact, authn#140) the guard reads every
// name the username's session Secret may have, exact first, and decides only
// from the Secrets that are the username's own (endpoints.OwnsSecret): see
// admitExact.
type nameGuard struct {
	lookup NameLookup
	log    zerolog.Logger
	naming storage.Naming
	// refused is the operator's rule about names nobody holds.
	refused RefusedNames
	// validAfter is set by admit: the owner's valid-after, from their Person
	// object, when that is what admitted them. What is written for them carries it.
	validAfter string
}

// holder is who holds a username: its session Secrets, and what its Person object
// says when none of them is its own (storage.OwnerWithout).
type holder struct {
	secrets []*corev1.Secret
	owner   storage.Owner
}

// anybody is whether somebody holds the name.
func (h holder) anybody() bool { return len(h.secrets) > 0 || h.owner.Known() }

// fromIdentitySource reports whether the strategy's usernames come from an
// identity source rather than from an administrator.
func fromIdentitySource(strategy storage.Strategy) bool {
	switch strategy {
	case storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC:
		return true
	}
	return false
}

// reservedName reports whether username is one an identity source may not
// take. The rules are plumbing's usernames package, the one definition every
// component checks names against (an access-request form, an approval
// controller): the names Kubernetes and the managed platforms give their own
// components, administrator names, and the `krateo:` platform identities authn
// never issues.
func reservedName(username string) bool { return usernames.Reserved(username) }

// systemUsernamePrefix marks Kubernetes' own users (system:anonymous,
// system:serviceaccount:..., system:kube-scheduler).
const systemUsernamePrefix = "system:"

// systemUsername says whether username is one Kubernetes reserves for itself.
// No strategy may be issued one (the name guard refuses it before anything
// else): snowplow evaluates RBAC with a token's groups plus
// system:authenticated unless its username is system:anonymous, which is
// safe only because authn never issues a system: identity. An identity
// source's names are refused more broadly by reservedName; a basic or
// ServiceAccount name is a Kubernetes object name, which can't hold a colon,
// so this is the explicit guard for what the apiserver already rules out.
func systemUsername(username string) bool { return strings.HasPrefix(username, systemUsernamePrefix) }

// errUsernameUnavailable answers every refusal of a username. It names no
// username: the error is logged as well as answered.
var errUsernameUnavailable = errors.New("the username isn't available to this identity")

// platformGroupPrefix marks the platform's own groups (krateo:services,
// krateo:cdc:...): granted by administrator-provisioned identities only.
const platformGroupPrefix = "krateo:"

// checkPlatformGroups refuses an identity source's identity carrying a
// `krateo:` group: an IdP, a directory or a RESTAction may not grant itself the
// platform's rights. authn's own step-up group (userinfo.ReservedGroupPrefix)
// is authn's, never the source's: the source's are stripped before this.
//
// A full-path group (Keycloak's group mapper with full path on sends "/admins"
// and "/team/dev") is matched with its one leading slash trimmed: "/krateo:x"
// is refused as "krateo:x" is. A migration to full paths rewrites every binding
// that names a group to its "/..." form, and one that also catches a binding to
// a platform group would otherwise match an IdP group of that name with no guard
// in the way. A nested path such as "/team/krateo:x" is a name no such rewrite
// produces for a platform group, and passes.
func checkPlatformGroups(strategy storage.Strategy, user userinfo.Info) error {
	if !fromIdentitySource(strategy) {
		return nil
	}
	for _, g := range user.GetGroups() {
		if strings.HasPrefix(Unslash(g), platformGroupPrefix) && !userinfo.IsReserved(g) {
			return refused(RefusalPlatformGroup, status.Refused(status.CausePlatformGroupNotAllowed,
				fmt.Errorf("a group carries the %s prefix, which an identity source can't assert: it is the platform's", platformGroupPrefix)))
		}
	}
	return nil
}

// Unslash trims the one leading slash of a full-path group, so the reserved
// prefixes match "/krateo:pam:x" as they match "krateo:pam:x".
func Unslash(group string) string { return strings.TrimPrefix(group, "/") }

// checkSystemGroups refuses an identity carrying a `system:` group, whatever
// the strategy: such a group would grant what Kubernetes reserves for itself.
func checkSystemGroups(user userinfo.Info) error {
	for _, g := range user.GetGroups() {
		if strings.HasPrefix(Unslash(g), systemGroupPrefix) {
			return refused(RefusalSystemGroup, status.Refused(status.CauseSystemGroupNotAllowed,
				fmt.Errorf("a group carries the %s prefix, which is reserved to Kubernetes", systemGroupPrefix)))
		}
	}
	return nil
}

// NameRefusal says why a sign-in of strategy as who.Subject at who.Issuer
// under username would be refused for its name: RefusalClaimed or
// RefusalHeldLegacy when it isn't its own, RefusalReserved when nobody holds it
// and names refuses it, or "". It asks the guard itself, so the answer and a
// sign-in agree. It only reads, and logs nothing. Whatever else refuses a
// sign-in (a block, a disabled User) isn't looked at.
func NameRefusal(ctx context.Context, lookup NameLookup, naming storage.Naming, names RefusedNames, who Claimant, username string) (Refusal, error) {
	g := nameGuard{lookup: lookup, log: zerolog.Nop(), naming: naming, refused: names}
	external := fromIdentitySource(who.Strategy)
	refuse := func(why Refusal, _ string, _ ...any) error { return refused(why, errUsernameUnavailable) }
	held, err := g.held(ctx, username, external, refuse, func(err error) error { return err })
	switch {
	case err != nil:
	case held.anybody():
		_, err = g.decideHeld(held, who.Strategy, who.Claim(), external, refuse)
	default:
		err = g.checkRefused(who.Strategy, username, refuse)
	}
	if why := RefusalOf(err); why != "" {
		return why, nil
	}
	return "", err
}

// admit returns the claim to record for user, or the refusal. It reads the
// cluster, so it runs after every check that doesn't.
func (g *nameGuard) admit(ctx context.Context, strategy storage.Strategy, user userinfo.Info) (string, error) {
	username := user.GetUserName()
	subject := user.GetSubject()
	if username == "" {
		return "", refused(RefusalNameMissing, status.Refused(status.CauseUsernameUnavailable, errors.New("the identity has no username")))
	}
	if subject.ID == "" {
		// Every login sets the subject. One that didn't can't be told apart
		// from any other identity, so nothing is issued.
		return "", status.Failed(status.CauseIssuanceFailed, fmt.Errorf("the %s login set no subject for the identity", strategy))
	}
	claim := verifiedClaim(strategy, user)
	external := fromIdentitySource(strategy)

	// Neither the log line nor the errors name the username or the claim: no
	// log line carries an identity. The audit record of the refusal does.
	refuse := func(why Refusal, reason string, args ...any) error {
		private := fmt.Errorf("the username "+reason, args...)
		g.log.Warn().Str("strategy", string(strategy)).Str("refusal", string(why)).
			Str("reason", private.Error()).Msg("username refused")
		return refused(why, status.RefusedPrivately(status.CauseUsernameUnavailable, errUsernameUnavailable, private))
	}
	failed := func(err error) error {
		return status.Failed(status.CauseIssuanceFailed, fmt.Errorf("checking the username: %w", err))
	}

	if systemUsername(username) || external && reservedName(username) {
		return "", refuse(RefusalReserved, "is reserved")
	}

	held, err := g.held(ctx, username, external, refuse, failed)
	if err != nil {
		return "", err
	}
	// authn#260: the block on a Secret refuses before anything is decided from it.
	if isPersonStrategy(strategy) && secretsBlocked(held.secrets) {
		return "", refused(RefusalAccountBlocked, status.Refused(status.CauseAccountBlocked, errAccountBlocked))
	}
	if held.anybody() {
		got, err := g.decideHeld(held, strategy, claim, external, refuse)
		if err == nil && held.owner.Known() {
			g.validAfter = held.owner.ValidAfter
		}
		return got, err
	}

	if err := g.checkRefused(strategy, username, refuse); err != nil {
		return "", err
	}
	if !external {
		return claim, nil
	}
	provisioned, err := g.lookup.Provisioned(ctx, username)
	if err != nil {
		return "", failed(err)
	}
	if provisioned {
		return "", refuse(RefusalProvisioned, "was provisioned by an administrator as a basic User or ServiceAccount mapping")
	}
	bound, err := g.lookup.BoundAsUser(ctx, username)
	if err != nil {
		return "", failed(err)
	}
	if bound {
		return "", refuse(RefusalBound, "is already granted rights by a RoleBinding or ClusterRoleBinding")
	}
	return claim, nil
}

// checkRefused refuses a person a name the installation refuses (RefusedNames).
// The caller has read that nobody holds it.
func (g *nameGuard) checkRefused(strategy storage.Strategy, username string, refuse func(Refusal, string, ...any) error) error {
	if isPersonStrategy(strategy) && g.refused.Refuses(username) {
		return refuse(RefusalReserved, "matches usernames.refusedPrefixes or usernames.refusedParts")
	}
	return nil
}

// held is the one answer to whose a username is: the session Secrets the guard
// decides from and, when none of them is the username's own, what its Person
// object says. It
// reads every name the username's session Secret may have, in the order they
// are tried (storage.Naming.SessionNames: one with legacy naming, exact then
// legacy with exact naming), and keeps what heldBy counts. With exact naming,
// an identity source's name its Secret can't be named after exactly is
// refused before any read (authn#140); an administrator chose a provisioned
// name, which keeps its legacy name.
func (g *nameGuard) held(ctx context.Context, username string, external bool, refuse func(Refusal, string, ...any) error, failed func(error) error) (holder, error) {
	var found []*corev1.Secret
	if g.naming.Exact {
		if external && !g.naming.Issuable(username) {
			return holder{}, refuse(RefusalNotIssued, "can't name its Secret exactly")
		}
		for _, name := range g.naming.SessionNames(username) {
			sec, err := g.lookup.Secret(ctx, name)
			if err != nil {
				return holder{}, failed(err)
			}
			found = append(found, sec)
		}
	} else {
		sec, err := g.lookup.SessionSecret(ctx, username)
		if err != nil {
			return holder{}, failed(err)
		}
		found = []*corev1.Secret{sec}
	}
	own, err := g.heldBy(found, username, refuse)
	if err != nil {
		return holder{}, err
	}
	// After the Secrets: a release deletes the Secret before the object.
	owner, err := storage.OwnerWithout(ctx, g.lookup, username, own...)
	if err != nil {
		g.log.Warn().Err(err).Msg("refused: whose the username is couldn't be read from its Person object")
		return holder{}, unreadableSession(err)
	}
	return holder{secrets: own, owner: owner}, nil
}

// heldBy returns, of the Secrets found under the username's names (nil
// where a name has none; the first is the name authn writes), the ones the
// guard decides from (decideHeld). It is the one place ownership
// (endpoints.OwnsSecret: the username annotation, else the certificate's CN)
// is decided:
//   - a Secret the username owns counts;
//   - a claimed Secret it doesn't own counts with legacy naming, as authn has
//     always decided from a claim alone; with exact naming (authn#140) it
//     doesn't, and neither admits nor refuses the username by its claim;
//   - another username's Secret under the legacy name is passed over (exact
//     naming: john.doe's legacy johndoe-clientconfig is johndoe's), so the
//     username is judged on its own name only;
//   - under the name authn would write, a Secret that doesn't count refuses:
//     writing would replace another username's credential (name_claimed when
//     it carries a claim, name_held_legacy when it carries none). With legacy
//     naming that is an unclaimed Secret from before claims whose certificate
//     wasn't issued to this username (authn#148: its name is a lossy rewrite,
//     so john.doe's is johndoe-clientconfig), or one with no certificate authn
//     can read, which is no one's.
//
// Nothing read is ever written here, and the legacy Secret is never touched.
func (g *nameGuard) heldBy(found []*corev1.Secret, username string, refuse func(Refusal, string, ...any) error) ([]*corev1.Secret, error) {
	var own []*corev1.Secret
	for i, sec := range found {
		if sec == nil {
			continue
		}
		claimed := sec.GetAnnotations()[storage.ClaimAnnotation] != ""
		switch {
		case g.naming.Owns(sec, username), claimed && !g.naming.Exact:
			own = append(own, sec)
		case i > 0:
		case claimed:
			return nil, refuse(RefusalClaimed, "is the name of a Secret holding another username's credential")
		default:
			return nil, refuse(RefusalHeldLegacy, "has a Secret written before claims existed whose certificate wasn't issued to it")
		}
	}
	return own, nil
}

// decideHeld decides from who holds the username: its existing session Secrets
// (one with legacy naming; up to two, exact and legacy, with exact naming), and
// the owner its Person object names, asked when no Secret is its own. A claim on
// any, or that owner, decides: another identity's refuses, and this identity's admits. With
// no claim, each was written before claims existed, and is adopted by the
// first login of the strategy that wrote it, or, for an administrator-
// provisioned identity, one whose strategy is unknown. The claim returned is
// the one the write records, so this identity's claim on its legacy Secret is
// carried over to its exact one.
func (g *nameGuard) decideHeld(held holder, strategy storage.Strategy, claim string, external bool, refuse func(Refusal, string, ...any) error) (string, error) {
	claimed := held.owner.Known()
	if claimed && !held.owner.Is(claim) {
		return "", refuse(RefusalClaimed, "belongs to another identity, as its Person object says")
	}
	for _, sec := range held.secrets {
		if have := sec.GetAnnotations()[storage.ClaimAnnotation]; have != "" {
			if !storage.SameClaim(have, claim) {
				return "", refuse(RefusalClaimed, "is claimed by another identity")
			}
			claimed = true
		}
	}
	if claimed {
		return claim, nil
	}
	for _, sec := range held.secrets {
		// Written before claims existed: the strategy that wrote it adopts it.
		wrote := storage.Strategy(sec.GetAnnotations()[storage.StrategyAnnotation])
		switch {
		case wrote == strategy:
			g.log.Info().Str("strategy", string(strategy)).
				Msg("username claimed by its first login since claims exist")
		case !external && (wrote == "" || wrote == storage.StrategyUnknown):
			g.log.Info().Str("strategy", string(strategy)).
				Msg("username claimed by its provisioned identity")
		default:
			return "", refuse(RefusalHeldLegacy, "has a Secret written by %q, not by a %s login", wrote, strategy)
		}
	}
	return claim, nil
}
