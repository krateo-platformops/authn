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
// nobody has signed in under it. The audit library (v0.24.0) doesn't constrain
// krateo.action to a closed set, so both are authn's literals; it has no
// denial reason of their own either (see ReservationDenialOf).
const (
	ActionUsernameReserve = "authn.username.reserve"
	ActionUsernameRelease = "authn.username.release"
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
	// spec.usernameReserve.allowed. The library (v0.24.0) has no reason for it
	// of its own: username_check_not_allowed, the sibling opt-in's, is the
	// nearest. Move to a username_reserve_not_allowed when it has one.
	ReservationNotAllowed ReservationDenial = audit.DenialReasonUsernameCheckNotAllowed
	// ReservationInvalidRequest: the body names no username or claimant, or
	// isn't a JSON object within the bound.
	ReservationInvalidRequest ReservationDenial = audit.DenialReasonInvalidRequest
)

// ReservationDenialOf is the denial reason of a refused reserve or release:
// the name guard's refusals' (denialReasons), and, for a release that finds
// the name held by a session or by another identity (config.ErrInUse,
// config.ErrNotYours, config.ErrChanged), name_claimed: the library has no
// reason for "a reservation that can't be released" yet.
func ReservationDenialOf(err error) ReservationDenial {
	if err == nil {
		return NoReservationDenial
	}
	if why, ok := denialReasons[config.RefusalOf(err)]; ok {
		return ReservationDenial(why)
	}
	if errors.Is(err, config.ErrInUse) || errors.Is(err, config.ErrNotYours) || errors.Is(err, config.ErrChanged) {
		return ReservationDenial(audit.DenialReasonNameClaimed)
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
// when the request changed one. The record names no identity beyond that: the
// username shows in the Secret's name, and the claimant only in the Secret.
// res carries the Secret the request was about; a record with no Secret named
// by the username (a refusal before any lookup, a name that doesn't derive its
// Secret's) names the resource without a name, as /usernames/check does
// (checkedSecret).
func (r *Recorder) UsernameReservation(req *http.Request, action string, caller *sav1alpha1.ServiceAccount, principal jwtutil.Principal, username, outcome string, res config.Reservation, why ReservationDenial) {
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
	switch outcome {
	case audit.OutcomeSuccess:
		ev.Message = done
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
	release := action == ActionUsernameRelease
	switch {
	case outcome == audit.OutcomeDenied && release:
		ev.Message = msgReleaseRefused
	case outcome == audit.OutcomeDenied:
		ev.Message = msgReserveRefused
	case release:
		ev.Message = msgReleaseFailed
	default:
		ev.Message = msgReserveFailed
	}
	if outcome == audit.OutcomeDenied {
		ev.DenialReason = string(why)
	} else if statusCode > 0 {
		ev.StatusCode = statusCode
	}
	ev.Preview = r.previewOf(ctx, ev.Namespace)
	r.request(req, &ev, nil)
	r.req.Emit(ctx, ev)
}
