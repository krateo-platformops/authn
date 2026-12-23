package auditlog

import (
	"errors"
	"net/http"

	"github.com/krateo-platformops/audit"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// The /usernames/reserve and /usernames/release actions: a username reserved
// for an identity before its first sign-in, and the reservation released while
// nobody has signed in under it. They are the audit library's own constants
// (v0.27.0).
const (
	ActionUsernameReserve = audit.ActionAuthnUsernameReserve
	ActionUsernameRelease = audit.ActionAuthnUsernameRelease
)

// The record bodies.
const (
	msgReserved       = "username reserved"
	msgReleased       = "username released"
	msgReserveRefused = "username reservation refused"
	msgReleaseRefused = "username release refused"
	msgReserveFailed  = "username reservation failed"
	msgReleaseFailed  = "username release failed"
)

// ReservationDenial is why a reserve or a release was refused, as the record's
// schema denial reason.
type ReservationDenial string

const (
	// NoReservationDenial: the outcome isn't denied.
	NoReservationDenial ReservationDenial = ""
	// ReservationNotAllowed: the caller's mapping doesn't set
	// spec.usernameReserve.allowed.
	ReservationNotAllowed ReservationDenial = audit.DenialReasonUsernameReserveNotAllowed
	// ReservationInvalidRequest: the body names no username or claimant, or
	// isn't a JSON object within the bound.
	ReservationInvalidRequest ReservationDenial = audit.DenialReasonInvalidRequest
)

// ReservationDenialOf is the denial reason of a refused reserve or release:
// the name guard's refusals' (denialReasons), and, for a release that finds
// the name held by a session the account signed in under (config.ErrInUse),
// name_in_use: a reservation that can no longer be released.
func ReservationDenialOf(err error) ReservationDenial {
	if err == nil {
		return NoReservationDenial
	}
	// ErrInUse travels inside a RefusalClaimed refusal: it is read first.
	if errors.Is(err, config.ErrInUse) {
		return ReservationDenial(audit.DenialReasonNameInUse)
	}
	if why, ok := denialReasons[config.RefusalOf(err)]; ok {
		return ReservationDenial(why)
	}
	return NoReservationDenial
}

// UsernameReservation records one /usernames/reserve (action
// ActionUsernameReserve, verb create) or /usernames/release (ActionUsernameRelease,
// verb delete) decision about a caller whose ServiceAccount mapping was found:
// it completed (success, a nothing-to-do answer included), was refused
// (denied, with why) or failed (a lookup or the write failed, with the
// apiserver's status when one answered).
//
// The actor is the caller's mapping, as on /usernames/check. The target is the
// name's session Secret, with the uid and resourceVersion written or deleted
// when the request changed one. A success that wrote nothing says so
// (krateo.audit.no_change) and carries neither a status code nor a uid.
//
// claim is the account the request names, in authn's claim form
// (storage.EncodeClaim): krateo.audit.reserved_for.claim. It is the REQUESTED
// account's, never the account that holds the name: a name that belongs to
// somebody else, or to nobody, is answered without saying who. "" when the
// request couldn't be read, and the key is then left out. The record names no
// other identity: the username shows in the Secret's name.
// res carries the Secret the request was about; a record with no Secret named
// by the username (a refusal before any lookup, a name that doesn't derive its
// Secret's) names the resource without a name, as /usernames/check does
// (checkedSecret).
func (r *Recorder) UsernameReservation(req *http.Request, action string, caller *sav1alpha1.ServiceAccount, principal jwtutil.Principal, username, outcome string, res config.Reservation, why ReservationDenial, claim string) {
	if r == nil || r.req == nil || caller == nil {
		return
	}
	ctx := req.Context()
	verb, done, refused, failed := "create", msgReserved, msgReserveRefused, msgReserveFailed
	if action == ActionUsernameRelease {
		verb, done, refused, failed = "delete", msgReleased, msgReleaseRefused, msgReleaseFailed
	}
	ev := audit.Event{
		UserName:   caller.Name,
		UserRoles:  caller.Spec.Groups,
		Action:     action,
		Outcome:    outcome,
		Version:    "v1",
		Resource:   "secrets",
		Kind:       "Secret",
		Verb:       verb,
		HTTPMethod: methodOf(verb),
	}
	if ns, err := util.GetOperatorNamespace(); err == nil {
		ev.Namespace = ns
	}
	ev.ObjectName = r.checkedSecret(username)
	if c, ok := audit.ParseClaim(string(principal)); ok {
		ev.ActorClass = c
	}
	ev.ReservedForClaim = claim
	switch outcome {
	case audit.OutcomeSuccess:
		ev.Message = done
		ev.NoChange = !res.Changed
		if res.Changed {
			ev.StatusCode = res.StatusCode
			ev.ObjectUID, ev.ObjectResourceVersion = res.UID, res.ResourceVersion
		}
	case audit.OutcomeDenied:
		ev.Message = refused
		ev.DenialReason = string(why)
	default:
		ev.Message = failed
		if res.StatusCode > 0 {
			ev.StatusCode = res.StatusCode
		}
	}
	ev.Preview = r.previewOf(ctx, ev.Namespace)
	r.request(req, &ev, nil) // the username comes in the body only
	r.req.Emit(ctx, ev)
}

// ReservationUnmapped records a caller the TokenReview verified that authn
// refused, or failed, at the mapping lookup on /usernames/reserve or
// /usernames/release (authn#132), as Unmapped does for the other routes: the
// mapping resource without a name, no verb, and the route's own message. why
// is the reason on a denied record, statusCode the apiserver's answer to a
// failed lookup.
func (r *Recorder) ReservationUnmapped(req *http.Request, action, user, outcome string, why MappingDenial, statusCode int) {
	refused, failed := msgReserveRefused, msgReserveFailed
	if action == ActionUsernameRelease {
		refused, failed = msgReleaseRefused, msgReleaseFailed
	}
	r.unmappedAs(req, action, user, outcome, why, statusCode, refused, failed)
}

// unmappedAs is the record of a verified caller without a usable mapping, with
// the action's own bodies for a refusal and a failure.
func (r *Recorder) unmappedAs(req *http.Request, action, user, outcome string, why MappingDenial, statusCode int, refused, failed string) {
	if r == nil || r.req == nil || user == "" {
		return
	}
	ctx := req.Context()
	ev := audit.Event{
		UserName: user,
		Action:   action,
		Outcome:  outcome,
		Group:    sav1alpha1.Group,
		Version:  sav1alpha1.Version,
		Resource: "serviceaccounts",
		Kind:     sav1alpha1.ServiceAccountKind,
	}
	if ns, err := util.GetOperatorNamespace(); err == nil {
		ev.Namespace = ns
	}
	ev.Message = failed
	if outcome == audit.OutcomeDenied {
		ev.Message, ev.DenialReason = refused, string(why)
	} else if statusCode > 0 {
		ev.StatusCode = statusCode
	}
	ev.Preview = r.previewOf(ctx, ev.Namespace)
	r.request(req, &ev, nil)
	r.req.Emit(ctx, ev)
}
