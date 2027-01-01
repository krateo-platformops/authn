package config

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/usernames"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// Claimant is the identity a username is reserved for: what its claim
// (storage.EncodeClaim) is made of.
type Claimant struct {
	Strategy storage.Strategy
	Issuer   string
	Subject  string
}

// Claim is the claim authn writes for c.
func (c Claimant) Claim() string { return storage.EncodeClaim(c.Strategy, c.Issuer, c.Subject) }

// Reservable reports whether a name can be reserved for an identity of
// strategy: the identity sources, whose usernames come from outside. A name an
// administrator provisions is the administrator's to give, and needs none.
func Reservable(strategy storage.Strategy) bool { return fromIdentitySource(strategy) }

// ReservationStore creates and deletes the Secrets that hold reservations, in
// authn's namespace.
type ReservationStore interface {
	// Create stores sec and returns it as stored. It is create only: a Secret
	// that exists is an apierrors.IsAlreadyExists error, never replaced.
	Create(ctx context.Context, sec *corev1.Secret) (*corev1.Secret, error)
	// Delete deletes the Secret name only if it still is the object with this
	// uid at this resourceVersion.
	Delete(ctx context.Context, name, uid, resourceVersion string) error
}

// NewReservationStore is the store in a cluster.
func NewReservationStore(rc *rest.Config) (ReservationStore, error) {
	cli, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, err
	}
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		return nil, fmt.Errorf("unable to resolve service namespace: %w", err)
	}
	return clusterStore{cli: cli, ns: ns}, nil
}

type clusterStore struct {
	cli kubernetes.Interface
	ns  string
}

func (s clusterStore) Create(ctx context.Context, sec *corev1.Secret) (*corev1.Secret, error) {
	sec.Namespace = s.ns
	return s.cli.CoreV1().Secrets(s.ns).Create(ctx, sec, metav1.CreateOptions{})
}

func (s clusterStore) Delete(ctx context.Context, name, uid, resourceVersion string) error {
	u := k8stypes.UID(uid)
	return s.cli.CoreV1().Secrets(s.ns).Delete(ctx, name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &u, ResourceVersion: &resourceVersion},
	})
}

// Reservation is what a reserve or a release did, and the Secret it was about:
// the audit record's target. UID and ResourceVersion are the stored
// Secret's, when one was written or deleted.
type Reservation struct {
	// Changed is whether a Secret was written (reserve) or deleted (release).
	Changed bool
	// Namespace and Name are the session Secret the name is held in.
	Namespace, Name string
	// UID and ResourceVersion are the Secret written, or the one deleted.
	UID, ResourceVersion string
	// StatusCode is the apiserver's answer to the write, 0 when none was sent.
	StatusCode int
	// Freed is whether a release found the name held by its Person object alone,
	// which the caller deletes (people.keepOwner): no Secret was deleted.
	Freed bool
	// Held is whether, after a reserve, the Secret under the name is a
	// reservation of this identity: one just created, or one found. A person who
	// has signed in is not (Held false, Changed false).
	Held bool
}

// Why a release was refused, beside the Refusal that names its audit reason
// (RefusalClaimed in each case: the name is held, and not by a reservation of
// this identity's).
var (
	// ErrInUse: the name's Secret carries this identity's claim but isn't a
	// reservation: the identity signed in, and the Secret is its session.
	ErrInUse = errors.New("the identity has signed in under the name")
	// ErrChanged: the reservation changed between the read and the delete (a failure, not an answer: the caller retries).
	ErrChanged = errors.New("the reservation changed while it was released")
)

// NameTaken is the refusal of a name that is taken without a Secret that says
// whose it is: the one of a name another identity holds.
func NameTaken() error { return refused(RefusalClaimed, errUsernameUnavailable) }

// ReserveUsername reserves username for who before who's first sign-in: the
// session Secret's shell, created and nothing else, so the name's claim is
// who's from now on. The name guard decides, as at a first sign-in of an
// identity source (nameGuard.admit): a reserved name, one names refuses and
// nobody holds, a name the exact naming can't issue, a provisioned name, one
// another claim holds, a legacy Secret of somebody else, and a name an RBAC
// binding already grants rights to are refused.
//
// The shell is the Secret under naming.SessionName: type Opaque, no data, no
// labels, the username annotation (storage.UsernameAnnotation), the claim, and
// storage.ReservedAtAnnotation. The first sign-in's write replaces the
// Secret's annotations and drops the marker. The same identity again changes
// nothing (Changed false), the race with another reservation or a sign-in
// included: a Secret that appears under the name is read again and decided. A
// name whose Secret is gone and that is who's, as its Person object says, gets the
// Secret again.
func ReserveUsername(ctx context.Context, lookup NameLookup, store ReservationStore, naming storage.Naming, names RefusedNames, log zerolog.Logger, username string, who Claimant, now time.Time) (Reservation, error) {
	out := Reservation{Name: naming.SessionName(username)}
	if ns, err := util.GetOperatorNamespace(); err == nil {
		out.Namespace = ns
	}
	if lookup == nil || store == nil {
		return out, errors.New("no name lookup or store to reserve with")
	}
	if !Reservable(who.Strategy) {
		return out, errors.New("a name is reserved for an identity source's identity only")
	}
	// With legacy naming the guard issues any name, and the Secret's name is a
	// lossy rewrite of it: a name /usernames/check calls invalid isn't reserved
	// (with exact naming the guard refuses what the exact name can't hold).
	if !naming.Exact && username != "" && !systemUsername(username) && !reservedName(username) && usernames.Check(username) != nil {
		return out, refused(RefusalNotIssued, errors.New("the username isn't one authn issues"))
	}
	claim := who.Claim()
	g := nameGuard{lookup: lookup, log: log, naming: naming, refused: names}
	user := &userinfo.DefaultUser{Name: username, Subject: userinfo.Subject{Issuer: who.Issuer, ID: who.Subject}}
	if _, err := g.admit(ctx, who.Strategy, user); err != nil {
		return out, err
	}

	// admit passes a name the identity's claim already holds, and adopts an
	// unclaimed pre-claims Secret its strategy wrote: a reservation does the
	// first and never the second.
	for _, name := range naming.SessionNames(username) {
		sec, err := lookup.Secret(ctx, name)
		if err != nil {
			return out, kerr.Wrap("reading the credential Secret", err)
		}
		if sec == nil {
			continue
		}
		switch decideReserved(sec, name == out.Name, claim) {
		case reservedSame:
			out.Held = storage.IsReservation(sec)
			return out, nil
		case reservedOther:
			return out, claimedRefusal(g.log, who.Strategy)
		case reservedLegacy:
			return out, legacyRefusal(g.log, who.Strategy)
		}
	}

	shell := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: out.Name,
			Annotations: map[string]string{
				storage.UsernameAnnotation:   username,
				storage.ClaimAnnotation:      claim,
				storage.ReservedAtAnnotation: now.UTC().Format(time.RFC3339),
			},
		},
		Type: corev1.SecretTypeOpaque,
	}
	if g.validAfter != "" {
		// The person has signed in before: what was ended then stays ended.
		shell.Annotations[endpoints.ValidAfterAnnotation] = g.validAfter
	}
	stored, err := store.Create(ctx, shell)
	switch {
	case err == nil:
		out.Changed, out.Held, out.StatusCode = true, true, 201
		out.UID, out.ResourceVersion = string(stored.UID), stored.ResourceVersion
		return out, nil
	case !apierrors.IsAlreadyExists(err):
		out.StatusCode = statusOf(err)
		return out, kerr.Wrap("creating the reservation", err)
	}

	// Another writer created the name between the read and the create: read it
	// again and decide, as the read would have.
	out.StatusCode = statusOf(err)
	sec, err := lookup.Secret(ctx, out.Name)
	if err != nil {
		return out, kerr.Wrap("reading the credential Secret", err)
	}
	switch {
	case sec == nil:
		return out, kerr.Wrap("creating the reservation", errors.New("the Secret vanished"))
	case decideReserved(sec, true, claim) == reservedSame:
		out.Held = storage.IsReservation(sec)
		return out, nil
	case decideReserved(sec, true, claim) == reservedLegacy:
		return out, legacyRefusal(g.log, who.Strategy)
	default:
		return out, claimedRefusal(g.log, who.Strategy)
	}
}

type reservedDecision int

const (
	reservedNone reservedDecision = iota
	// reservedSame: the Secret carries the identity's claim.
	reservedSame
	// reservedOther: it carries another identity's claim.
	reservedOther
	// reservedLegacy: it carries none, and holds the name.
	reservedLegacy
)

// decideReserved is what a Secret found under one of the username's names
// means for a reservation. first is whether it is the name authn writes
// (naming.SessionName). A Secret under another of its names (with exact naming,
// the legacy one) counts only when it carries the identity's claim: otherwise
// the guard (admit) already decided whether it concerns this username.
func decideReserved(sec *corev1.Secret, first bool, claim string) reservedDecision {
	have := sec.GetAnnotations()[storage.ClaimAnnotation]
	switch {
	case have != "" && storage.SameClaim(have, claim):
		return reservedSame
	case !first:
		return reservedNone
	case have != "":
		return reservedOther
	default:
		return reservedLegacy
	}
}

func claimedRefusal(log zerolog.Logger, strategy storage.Strategy) error {
	log.Warn().Str("strategy", string(strategy)).Str("refusal", string(RefusalClaimed)).Msg("reservation refused")
	return refused(RefusalClaimed, errors.New("the username is claimed by another identity"))
}

func legacyRefusal(log zerolog.Logger, strategy storage.Strategy) error {
	log.Warn().Str("strategy", string(strategy)).Str("refusal", string(RefusalHeldLegacy)).Msg("reservation refused")
	return refused(RefusalHeldLegacy, errors.New("a Secret written before claims existed holds the username"))
}

// ReleaseUsername deletes the reservation of username for who, if it is one
// and nobody signed in under it: the Secret under naming.SessionName carries
// who's claim and is a reservation (storage.IsReservation: the marker, no
// credential, no stripped marker). It is deleted with the Secret's uid and
// resourceVersion as preconditions, so a sign-in that wrote it in between
// wins. A session Secret is never deleted: one with who's claim that isn't a
// reservation is ErrInUse (beside RefusalClaimed); another claim, none, or
// nothing there is Changed false and nothing is revealed; a lost race is the
// failure ErrChanged.
//
// A name without a Secret of its own that is who's, as its Person object says
// (people.keepOwner), is Freed when it is reserved, and ErrInUse otherwise: the
// object holds it, and the caller deletes it after this.
func ReleaseUsername(ctx context.Context, lookup NameLookup, store ReservationStore, naming storage.Naming, username string, who Claimant) (Reservation, error) {
	out := Reservation{Name: naming.SessionName(username)}
	if ns, err := util.GetOperatorNamespace(); err == nil {
		out.Namespace = ns
	}
	if lookup == nil || store == nil {
		return out, errors.New("no name lookup or store to release with")
	}
	sec, err := lookup.Secret(ctx, out.Name)
	if err != nil {
		return out, kerr.Wrap("reading the credential Secret", err)
	}
	owner, err := storage.OwnerWithout(ctx, lookup, username, sec)
	if err != nil {
		return out, err
	}
	if owner.Known() {
		return releaseNoted(ctx, lookup, naming, username, who.Claim(), owner, out)
	}
	if sec == nil {
		return out, nil
	}
	out.UID, out.ResourceVersion = string(sec.UID), sec.ResourceVersion
	have := sec.GetAnnotations()[storage.ClaimAnnotation]
	switch {
	case !storage.SameClaim(have, who.Claim()):
		// Another account's, or a pre-claims Secret: nothing of this account's
		// to release, and nothing touched or revealed.
		out.UID, out.ResourceVersion = "", ""
		return out, nil
	case !storage.IsReservation(sec):
		return out, refused(RefusalClaimed, ErrInUse)
	case !naming.Owns(sec, username):
		// The right claim on a Secret that is another username's: with legacy
		// naming two usernames can share one Secret name. Not this name's
		// reservation, so nothing to release.
		out.UID, out.ResourceVersion = "", ""
		return out, nil
	}
	// A reservation made anew for a person who has signed in: the object keeps
	// the name, so it isn't released.
	if owner, err = lookup.Owner(ctx, username); err != nil {
		return out, err
	}
	if owner.Is(who.Claim()) && !owner.Reserved {
		return out, refused(RefusalClaimed, ErrInUse)
	}
	if err := store.Delete(ctx, out.Name, string(sec.UID), sec.ResourceVersion); err != nil {
		out.StatusCode = statusOf(err)
		switch {
		case apierrors.IsNotFound(err):
			// Gone already: what was asked for.
			out.UID, out.ResourceVersion = "", ""
			return out, nil
		case apierrors.IsConflict(err):
			return out, ErrChanged
		}
		return out, kerr.Wrap("deleting the reservation", err)
	}
	out.Changed, out.StatusCode = true, 200
	return out, nil
}

// releaseNoted is ReleaseUsername for a name its Person object holds: no Secret
// under the name authn writes is the username's own. With exact naming it can have
// one under its legacy name, which decides, and isn't released.
func releaseNoted(ctx context.Context, lookup NameLookup, naming storage.Naming, username, claim string, owner storage.Owner, out Reservation) (Reservation, error) {
	for _, name := range naming.SessionNames(username) {
		sec, err := lookup.Secret(ctx, name)
		if err != nil {
			return out, kerr.Wrap("reading the credential Secret", err)
		}
		if sec != nil && naming.Owns(sec, username) {
			return out, nil
		}
	}
	switch {
	case !owner.Is(claim):
		return out, nil
	case !owner.Reserved:
		return out, refused(RefusalClaimed, ErrInUse)
	}
	out.Freed = true
	return out, nil
}

// statusOf is the apiserver's HTTP status in err, 0 when it carries none.
func statusOf(err error) int {
	var s apierrors.APIStatus
	if errors.As(err, &s) {
		return int(s.Status().Code)
	}
	return 0
}
