package config

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/secrets"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
)

// errSessionEnded is the whole text answered for a sign-in that was ended
// while it was under way (authn#260). It names no one.
var errSessionEnded = errors.New("this sign-in was ended while you were signing in: sign in again")

// errAccountBlocked is the whole text answered for a blocked person.
var errAccountBlocked = errors.New("this account is blocked: no sign-in is accepted until it is lifted")

// endedWhileUnderWay is the refusal of a sign-in that was ended (valid-after
// limit) after its request arrived. Somebody who signed out and straight back in
// can still be ahead of the limit: Retry-After says when a new sign-in is
// accepted.
func endedWhileUnderWay(strategy storage.Strategy, limit time.Time, log zerolog.Logger) error {
	log.Warn().Str("strategy", string(strategy)).Str("refusal", string(RefusalSessionEnded)).Msg("sign-in ended while under way")
	return refused(RefusalSessionEnded, status.CauseError{Code: http.StatusUnauthorized, Cause: status.CauseSessionEnded,
		Err: errSessionEnded, RetryAfter: max(0, time.Until(limit))})
}

// checkBlocked refuses a blocked person, before anything is minted. Only a
// person is looked up for a block; a retired username (Retired) is refused to a
// service identity too. A read that
// fails is refused 503 (fail closed): a person who may be blocked is not signed
// in on a guess.
func (g *kubeconfigGenerator) checkBlocked(strategy storage.Strategy, user userinfo.Info, log zerolog.Logger) error {
	if !isPersonStrategy(strategy) {
		return g.checkRetired(strategy, user, log)
	}
	// The block has two homes: the Person object (people.namespace), read here,
	// and the annotation on the person's session Secrets, read by the name guard
	// (decide) from the Secrets it reads anyway. Either says blocked.
	blocked, err := false, error(nil)
	if g.blocks != nil {
		blocked, err = g.blocks.Blocked(context.Background(), user.GetUserName())
	}
	switch {
	case err != nil:
		log.Warn().Str("strategy", string(strategy)).Err(err).Msg("sign-in refused: the person's block couldn't be read")
		return status.CauseError{Code: http.StatusServiceUnavailable, Cause: status.CauseIssuanceFailed,
			Err: errors.New("the sign-in can't be completed now: try again"), Private: err, RetryAfter: 2 * time.Second}
	case blocked:
		log.Warn().Str("strategy", string(strategy)).Str("refusal", string(RefusalAccountBlocked)).Msg("sign-in refused: the account is blocked")
		return refused(RefusalAccountBlocked, status.Refused(status.CauseAccountBlocked, errAccountBlocked))
	}
	return nil
}

// checkRetired refuses a retired username to an identity that isn't a person:
// nobody gets it. The answer is the one of any name that can't be had.
func (g *kubeconfigGenerator) checkRetired(strategy storage.Strategy, user userinfo.Info, log zerolog.Logger) error {
	if g.retired == nil {
		return nil
	}
	retired, err := g.retired.Retired(context.Background(), user.GetUserName())
	switch {
	case err != nil:
		log.Warn().Str("strategy", string(strategy)).Err(err).Msg("sign-in refused: whether the username is retired couldn't be read")
		return status.CauseError{Code: http.StatusServiceUnavailable, Cause: status.CauseIssuanceFailed,
			Err: errors.New("the sign-in can't be completed now: try again"), Private: err, RetryAfter: 2 * time.Second}
	case retired:
		log.Warn().Str("strategy", string(strategy)).Str("refusal", string(RefusalClaimed)).Msg("sign-in refused: the username is retired")
		return refused(RefusalClaimed, status.Refused(status.CauseUsernameUnavailable, errUsernameUnavailable))
	}
	return nil
}

// checkAfterWrite is the last check of a sign-in or step-up, once the credential
// is written: a block set, or an "end" that ran, since the request arrived
// refuses it and takes the credential back (the strip). If the strip of a
// blocked person's credential fails the sign-in is refused all the same, as a
// failure the caller of "end" repeats.
//
// The token is signed right after it, with nothing slow in between: an "end"
// sets valid-after a second or two ahead, so a token signed at once is older
// than an end this check just missed. That is why the sign-in is recorded only
// then (Issued.Record).
func (g *kubeconfigGenerator) checkAfterWrite(strategy storage.Strategy, user userinfo.Info, arrived time.Time, w storage.Written, log zerolog.Logger) error {
	err := g.checkBlocked(strategy, user, log)
	if err == nil && w.Blocked {
		// The Secret was blocked between the guard's read and the write.
		err = refused(RefusalAccountBlocked, status.Refused(status.CauseAccountBlocked, errAccountBlocked))
	}
	if err == nil {
		// Last: a slow answer about the block must not come after it.
		err = g.checkEndedSince(strategy, user, arrived, w, log)
	}
	if err == nil {
		return nil
	}
	if RefusalOf(err) == "" {
		// Unreadable: the credential is written and nobody knows whether the
		// person is blocked or the sign-in ended: take it back, and refuse.
		log.Warn().Msg("the credential is taken back: the person's block or session couldn't be read after it was written")
	}
	ended := RefusalOf(err) == RefusalSessionEnded
	if terr := g.takeBack(context.Background(), user.GetUserName(), w, ended); terr != nil {
		if ended {
			// No token is issued for it, and a repeat of the "end" takes it out.
			log.Error().Err(terr).Msg("the credential of an ended sign-in couldn't be taken back")
			return err
		}
		log.Error().Err(terr).Msg("the credential of a blocked sign-in couldn't be taken back")
		return status.CauseError{Code: http.StatusServiceUnavailable, Cause: status.CauseIssuanceFailed,
			Err: errors.New("the sign-in can't be completed now: try again"), Private: terr, RetryAfter: 2 * time.Second}
	}
	return err
}

// checkEndedSince refuses a person's sign-in that was ended, or the person
// blocked, after it arrived, by what the person's session Secrets and the Secret
// w just written say now. It is the rule Put applies before it writes: a
// valid-after later than the arrival. A read that fails is refused 503, as an
// unreadable block is; a valid-after that can't be read counts as an end. Only a
// person's: a service's sign-in is not ended.
func (g *kubeconfigGenerator) checkEndedSince(strategy storage.Strategy, user userinfo.Info, arrived time.Time, w storage.Written, log zerolog.Logger) error {
	if !isPersonStrategy(strategy) {
		return nil
	}
	names := g.naming.SessionNames(user.GetUserName())
	if !slices.Contains(names, w.Name) {
		names = append(slices.Clone(names), w.Name) // a step-up's
	}
	var held []*corev1.Secret
	for _, n := range names {
		sec, err := g.lookup.Secret(context.Background(), n)
		if err != nil {
			log.Warn().Str("strategy", string(strategy)).Err(err).Msg("sign-in refused: the person's session couldn't be read")
			return status.CauseError{Code: http.StatusServiceUnavailable, Cause: status.CauseIssuanceFailed,
				Err: errors.New("the sign-in can't be completed now: try again"), Private: err, RetryAfter: 2 * time.Second}
		}
		if sec != nil && g.naming.Owns(sec, user.GetUserName()) {
			held = append(held, sec)
		}
	}
	if secretsBlocked(held) {
		log.Warn().Str("strategy", string(strategy)).Str("refusal", string(RefusalAccountBlocked)).Msg("sign-in refused: the account is blocked")
		return refused(RefusalAccountBlocked, status.Refused(status.CauseAccountBlocked, errAccountBlocked))
	}
	ended, until := false, time.Time{}
	for _, sec := range held {
		switch endpoints.CheckValidAfter(sec, arrived) {
		case endpoints.ValidAfterEnded, endpoints.ValidAfterUnreadable:
			ended = true
			// The zero time for one that can't be read: no Retry-After.
			if limit, _ := time.Parse(time.RFC3339, sec.GetAnnotations()[endpoints.ValidAfterAnnotation]); limit.After(until) {
				until = limit
			}
		}
	}
	if ended {
		return endedWhileUnderWay(strategy, until, log)
	}
	return nil
}

// takeBack strips the credential just written for username
// (storage.StripCredential), with the Secret's own resourceVersion read, retried
// after a conflict. The username goes on the Secret with it: without the
// certificate, and with legacy naming, nothing else says whose it is. With
// unchanged it takes back only the Secret as w wrote it: after an "end", what was
// written since is the end itself or a newer sign-in, which checks for itself.
func (g *kubeconfigGenerator) takeBack(ctx context.Context, username string, w storage.Written, unchanged bool) error {
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		var have *corev1.Secret
		have, err = secrets.Get(ctx, g.restconfig, &core.SecretKeySelector{Name: w.Name, Namespace: w.Namespace})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return kerr.Wrap("reading the credential Secret to take it back", err)
		}
		if w.UID != "" && string(have.UID) != w.UID {
			return nil // another Secret since: not the one written here
		}
		if unchanged && have.ResourceVersion != w.ResourceVersion {
			return nil
		}
		if !storage.HasCredential(have) {
			return nil
		}
		if !g.naming.Owns(have, username) {
			return nil // another's by now: not the one written here
		}
		next := storage.StripCredential(have, time.Now())
		next.Annotations[storage.UsernameAnnotation] = username
		_, err = secrets.Update(ctx, g.restconfig, next)
		if apierrors.IsConflict(err) {
			continue
		}
		return kerr.Wrap("taking the credential back", err)
	}
	return kerr.Wrap("taking the credential back", err)
}

// RefuseIfBlocked is nil for a person r says is not blocked, the 403
// AccountBlocked refusal for one it says is, and a 503 when it can't tell
// (fail closed). A nil r blocks nobody.
func RefuseIfBlocked(ctx context.Context, r BlockReader, username string, log zerolog.Logger) error {
	if r == nil {
		return nil
	}
	blocked, err := r.Blocked(ctx, username)
	switch {
	case err != nil:
		log.Warn().Err(err).Msg("refused: the person's block couldn't be read")
		return status.CauseError{Code: http.StatusServiceUnavailable, Cause: status.CauseIssuanceFailed,
			Err: errors.New("the request can't be completed now: try again"), Private: err, RetryAfter: 2 * time.Second}
	case blocked:
		log.Warn().Str("refusal", string(RefusalAccountBlocked)).Msg("refused: the account is blocked")
		return refused(RefusalAccountBlocked, status.Refused(status.CauseAccountBlocked, errAccountBlocked))
	}
	return nil
}

// TokenIssuedAt tells VouchForExchange and SessionIdentity when the token they
// vouch for was issued: it counts only if that is not before the person's
// valid-after (authn#260). A token without an iat passes the zero time, which a
// limit voids. Without this option nothing is compared.
func TokenIssuedAt(iat time.Time) IssueOption {
	return func(o *IssueOptions) { o.Iat, o.CheckIat = iat, true }
}

// sessionEnded is the refusal of a token, or sign-in, that valid-after voids.
func sessionEnded() error {
	return refused(RefusalSessionEnded, status.CauseError{Code: http.StatusUnauthorized, Cause: status.CauseSessionEnded,
		Err: errors.New("this sign-in was ended: sign in again")})
}

// checkHeld compares a token issued at iat with the valid-after of each of the
// person's Secrets (endpoints.CheckValidAfter): ended, or a limit that can't be
// read, refuses 401 SessionEnded.
func checkHeld(held []*corev1.Secret, iat time.Time) error {
	for _, sec := range held {
		switch endpoints.CheckValidAfter(sec, iat) {
		case endpoints.ValidAfterEnded, endpoints.ValidAfterUnreadable:
			return sessionEnded()
		}
	}
	return nil
}

// CheckTokenEnded says whether a token issued at iat to username still counts,
// by what the username's session Secrets say (authn#260): nil, 401 SessionEnded,
// or 503 when they can't be read. Which Secrets is the guard's rule (heldBy): the
// ones the username owns, and with legacy naming a claimed one too. With none, the
// valid-after of the Person object counts (people.keepOwner); with that off, no
// Secret is no limit.
func CheckTokenEnded(ctx context.Context, lookup NameLookup, naming storage.Naming, username string, iat time.Time) error {
	_, err := CheckTokenAndCredentialEnded(ctx, lookup, naming, username, iat, time.Time{})
	return err
}

// CheckTokenAndCredentialEnded is CheckTokenEnded, and from the same read whether
// the stored credential that would serve the token, issued at issuedAt, was ended
// (authn#321). The two can differ: an "end" with a before that lies between them
// voids the older one only. One that doesn't say when it was issued (the zero
// time) counts as ended. When the Secrets can't be read, credentialEnded is
// false and says nothing.
func CheckTokenAndCredentialEnded(ctx context.Context, lookup NameLookup, naming storage.Naming, username string, iat, issuedAt time.Time) (credentialEnded bool, err error) {
	if lookup == nil {
		return false, status.CauseError{Code: http.StatusServiceUnavailable, Cause: status.CauseIssuanceFailed,
			Err: errors.New("the request can't be completed now: try again"), Private: errors.New("no lookup to read the person's session")}
	}
	own, err := ownSessionSecrets(ctx, lookup, naming, username)
	if err != nil {
		return false, unreadableSession(err)
	}
	// Without a Secret of their own, what was ended is on their Person object.
	person, err := storage.OwnerWithout(ctx, lookup, username, own...)
	if err != nil {
		return false, unreadableSession(err)
	}
	ended := func(at time.Time) error {
		if person.ValidAfter != "" {
			if limit, err := time.Parse(time.RFC3339, person.ValidAfter); err != nil || at.Before(limit) {
				return sessionEnded()
			}
		}
		return checkHeld(own, at)
	}
	return issuedAt.IsZero() || ended(issuedAt) != nil, ended(iat)
}

// ownSessionSecrets are the username's session Secrets under every name it
// may have: only those it owns (storage.Naming.Owns). A claimed Secret under a
// lossy legacy name may be another person's (johndoe-clientconfig, john.doe's),
// whose limits say nothing about this one. A Secret whose credential authn took
// out carries the username, so it is told without its certificate.
func ownSessionSecrets(ctx context.Context, lookup NameLookup, naming storage.Naming, username string) ([]*corev1.Secret, error) {
	var found []*corev1.Secret
	if naming.Exact {
		for _, n := range naming.SessionNames(username) {
			sec, err := lookup.Secret(ctx, n)
			if err != nil {
				return nil, err
			}
			found = append(found, sec)
		}
	} else {
		sec, err := lookup.SessionSecret(ctx, username)
		if err != nil {
			return nil, err
		}
		found = []*corev1.Secret{sec}
	}
	var own []*corev1.Secret
	for _, sec := range found {
		if sec == nil {
			continue
		}
		if naming.Owns(sec, username) {
			own = append(own, sec)
		}
	}
	return own, nil
}

// secretsBlocked reports whether any of the Secrets carries the block
// (storage.BlockedAnnotation).
func secretsBlocked(secs []*corev1.Secret) bool {
	for _, sec := range secs {
		if sec != nil && sec.GetAnnotations()[storage.BlockedAnnotation] != "" {
			return true
		}
	}
	return false
}

func unreadableSession(err error) error {
	return status.CauseError{Code: http.StatusServiceUnavailable, Cause: status.CauseIssuanceFailed,
		Err: errors.New("the request can't be completed now: try again"), Private: err, RetryAfter: 2 * time.Second}
}

// DiscardDelegated deletes the delegated credential Secret w describes, only if
// it still is the object written: one replaced since is another exchange's,
// which checks for itself. One already gone is fine.
func DiscardDelegated(ctx context.Context, rc *rest.Config, w storage.Written) error {
	if !storage.IsDelegatedSecretName(w.Name) || w.UID == "" || w.ResourceVersion == "" {
		return errors.New("not a delegated credential Secret that was written")
	}
	store, err := NewReservationStore(rc)
	if err != nil {
		return kerr.Wrap("deleting a delegated Secret", err)
	}
	err = store.Delete(ctx, w.Name, w.UID, w.ResourceVersion)
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	return kerr.Wrap("deleting a delegated Secret", err)
}
