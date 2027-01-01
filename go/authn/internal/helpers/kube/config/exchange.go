package config

import (
	"context"
	"errors"
	"fmt"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
)

// VouchForExchange decides whether user, a person an identity provider
// verified through strategy and whom a service now exchanges for an authn
// token (/delegate, authn#155), may be issued that token. It runs what a
// sign-in runs before it would mint, and writes nothing:
//   - the identity's own groups: no system: group, and no krateo: group from
//     an identity source, and the installation's rule about group names
//     (GroupNames);
//   - opts' admission checks (an OIDCConfig's allowedGroups);
//   - secondFactor.requiredGroups: the identity provider's access token must
//     prove a second factor (WithSecondFactorProof), checked after the
//     provider's allowedGroups and before the name;
//   - the username: present, not reserved, and, with exact naming, one its
//     Secret can be named after;
//   - the claim-first rule (Diego, 2026-11-13). An exchange writes no
//     Secret, so unlike a sign-in it can never claim a name: the username's
//     credential Secret must already carry exactly this identity's claim,
//     written by the person's portal sign-in. Otherwise two identities could
//     each be exchanged as the same unclaimed name.
//
// It decides from the same Secrets a sign-in does (nameGuard.held). The
// claim-first refusals are:
//   - RefusalNotSignedIn: no Secret counts (the person never signed in),
//     403 SubjectNotSignedIn, which says what to do;
//   - RefusalClaimed: a Secret carries another identity's claim, the opaque
//     403 UsernameUnavailable;
//   - RefusalHeldLegacy: the Secrets carry no claim (written before claims),
//     the opaque 403 UsernameUnavailable.
//
// It returns the identity's claim.
func VouchForExchange(ctx context.Context, lookup NameLookup, naming storage.Naming, names GroupNames, log zerolog.Logger,
	strategy storage.Strategy, user userinfo.Info, opts ...IssueOption) (string, error) {
	if err := storage.ValidateGroups(user.GetGroups()); err != nil {
		return "", err
	}
	if err := refuseGroups(names, strategy, user); err != nil {
		return "", err
	}
	o := NewIssueOptions(opts...)
	if err := o.CheckAdmit(user); err != nil {
		return "", err
	}
	if err := names.checkSecondFactor(strategy, user, o.Proof); err != nil {
		return "", err
	}

	username := user.GetUserName()
	subject := user.GetSubject()
	if username == "" {
		return "", refused(RefusalNameMissing, status.Refused(status.CauseUsernameUnavailable, errors.New("the identity has no username")))
	}
	if subject.ID == "" {
		return "", status.Failed(status.CauseIssuanceFailed, fmt.Errorf("the %s identity has no subject", strategy))
	}
	if lookup == nil {
		return "", status.Failed(status.CauseIssuanceFailed, errors.New("no name lookup to check the username's claim"))
	}
	claim := verifiedClaim(strategy, user)
	external := fromIdentitySource(strategy)

	g := nameGuard{lookup: lookup, log: log, naming: naming}
	// Neither the log line nor the errors name the username or the claim:
	// the audit record of the refusal does.
	refuse := func(why Refusal, reason string, args ...any) error {
		private := fmt.Errorf("the username "+reason, args...)
		log.Warn().Str("strategy", string(strategy)).Str("refusal", string(why)).
			Str("reason", private.Error()).Msg("exchange refused")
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
	// authn#260: the block on a Secret refuses before anything else is decided
	// from it (the Person object's is read by the route).
	if secretsBlocked(held.secrets) {
		log.Warn().Str("refusal", string(RefusalAccountBlocked)).Msg("exchange refused: the account is blocked")
		return "", refused(RefusalAccountBlocked, status.Refused(status.CauseAccountBlocked, errAccountBlocked))
	}
	claim, err = claimFirst(held, claim, refuse)
	if err != nil {
		return "", err
	}
	// authn#260: a token issued before the person's sign-in was ended counts for nothing.
	if o.CheckIat {
		if err := checkHeld(held.secrets, o.Iat); err != nil {
			return "", err
		}
	}
	return claim, nil
}

// claimFirst decides an exchange from who holds the username: another
// identity's claim on any Secret, or another owner on the Person object, refuses,
// as at a sign-in; this identity's claim
// admits; Secrets with no claim are held, not claimed; and none at all means
// the person never signed in.
func claimFirst(held holder, claim string, refuse func(Refusal, string, ...any) error) (string, error) {
	if held.owner.Known() && !held.owner.Is(claim) {
		return "", refuse(RefusalClaimed, "belongs to another identity, as its Person object says")
	}
	if len(held.secrets) == 0 {
		return "", refused(RefusalNotSignedIn, status.Refused(status.CauseSubjectNotSignedIn,
			errors.New("the person has no credential yet: sign in to the portal once, then retry")))
	}
	mine, reserved := false, false
	for _, sec := range held.secrets {
		switch have := sec.GetAnnotations()[storage.ClaimAnnotation]; {
		case have == "":
		case storage.SameClaim(have, claim) && storage.IsReservation(sec):
			// A reserved name (POST /usernames/reserve) holds the identity's
			// claim and no credential: the person hasn't signed in, and a
			// reservation is not a sign-in an exchange can rest on.
			reserved = true
		case storage.SameClaim(have, claim):
			mine = true
		default:
			return "", refuse(RefusalClaimed, "is claimed by another identity")
		}
	}
	if !mine && reserved {
		return "", refused(RefusalNotSignedIn, status.Refused(status.CauseSubjectNotSignedIn,
			errors.New("the person has no credential yet: sign in to the portal once, then retry")))
	}
	if !mine {
		return "", refuse(RefusalHeldLegacy, "has a credential written before claims existed, which no exchange adopts")
	}
	return claim, nil
}

// SessionIdentity is the identity recorded on username's session credential:
// the strategy that issued it and its claim, "" when it carries none (written
// before claims). An exchange of an authn token (/delegate) records it on the
// delegated credential it issues (authn#167). The token names the username,
// and the session Secret names who holds it. It writes nothing, and decides
// from the Secrets a sign-in does (nameGuard.held), the name authn writes
// first. The refusals are:
//   - RefusalNotSignedIn: no session Secret is the username's, so the
//     credential the token was issued with is gone. 403 SubjectNotSignedIn:
//     sign in again;
//   - RefusalClaimed, RefusalHeldLegacy: as at a sign-in, the opaque 403
//     UsernameUnavailable;
//   - RefusalHeldLegacy as well for a session Secret that records no
//     strategy (written before identities were recorded, and not
//     backfilled).
func SessionIdentity(ctx context.Context, lookup NameLookup, naming storage.Naming, log zerolog.Logger, username string, opts ...IssueOption) (storage.Strategy, string, error) {
	if username == "" {
		return "", "", refused(RefusalNameMissing, status.Refused(status.CauseUsernameUnavailable, errors.New("the identity has no username")))
	}
	if lookup == nil {
		return "", "", status.Failed(status.CauseIssuanceFailed, errors.New("no name lookup to read the username's session credential"))
	}
	g := nameGuard{lookup: lookup, log: log, naming: naming}
	refuse := func(why Refusal, reason string, args ...any) error {
		private := fmt.Errorf("the username "+reason, args...)
		log.Warn().Str("refusal", string(why)).Str("reason", private.Error()).Msg("exchange refused")
		return refused(why, status.RefusedPrivately(status.CauseUsernameUnavailable, errUsernameUnavailable, private))
	}
	failed := func(err error) error {
		return status.Failed(status.CauseIssuanceFailed, fmt.Errorf("reading the username's session credential: %w", err))
	}
	held, err := g.held(ctx, username, false, refuse, failed)
	if err != nil {
		return "", "", err
	}
	if len(held.secrets) == 0 {
		return "", "", refused(RefusalNotSignedIn, status.Refused(status.CauseSubjectNotSignedIn,
			errors.New("the person has no credential: sign in to the portal again, then retry")))
	}
	ann := held.secrets[0].GetAnnotations()
	if held.owner.Known() && !held.owner.Is(ann[storage.ClaimAnnotation]) {
		return "", "", refuse(RefusalClaimed, "belongs to another identity, as its Person object says")
	}
	if storage.IsReservation(held.secrets[0]) {
		// Reserved for an identity that hasn't signed in: no credential was
		// issued under the name, so nothing to exchange.
		return "", "", refused(RefusalNotSignedIn, status.Refused(status.CauseSubjectNotSignedIn,
			errors.New("the person has no credential: sign in to the portal again, then retry")))
	}
	if o := NewIssueOptions(opts...); o.CheckIat {
		if err := checkHeld(held.secrets, o.Iat); err != nil {
			return "", "", err
		}
	}
	strategy := storage.Strategy(ann[storage.StrategyAnnotation])
	if strategy == "" {
		return "", "", refuse(RefusalHeldLegacy, "has a credential that records no strategy")
	}
	return strategy, ann[storage.ClaimAnnotation], nil
}
