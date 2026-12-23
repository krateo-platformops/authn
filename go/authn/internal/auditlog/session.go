package auditlog

import (
	"net/http"
	"time"

	"github.com/krateo-platformops/audit"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// The /sessions/end and /sessions/unblock actions (authn#260): a service ends a
// person's sign-in, may block the person, and lifts the block. They are the
// audit library's own constants (v0.29.0).
const (
	ActionSessionEnd     = audit.ActionAuthnSessionEnd
	ActionSessionUnblock = audit.ActionAuthnSessionUnblock
)

// The record bodies.
const (
	msgSessionEnded          = "sign-in ended"
	msgSessionEndRefused     = "ending a sign-in refused"
	msgSessionEndFailed      = "ending a sign-in failed"
	msgSessionUnblocked      = "sign-in unblocked"
	msgSessionUnblockRefused = "unblocking a sign-in refused"
	msgSessionUnblockFailed  = "unblocking a sign-in failed"
)

// SessionDenial is why an end or an unblock was refused, as the record's
// schema denial reason.
type SessionDenial string

const (
	// NoSessionDenial: the outcome isn't denied.
	NoSessionDenial SessionDenial = ""
	// SessionEndNotAllowed: the caller's mapping doesn't set
	// spec.sessionEnd.allowed.
	SessionEndNotAllowed SessionDenial = audit.DenialReasonSessionEndNotAllowed
	// SessionInvalidRequest: the body can't be read, lacks a field, or names no
	// person.
	SessionInvalidRequest SessionDenial = audit.DenialReasonInvalidRequest
	// SessionNameClaimed: the username is another identity's than the claimant.
	SessionNameClaimed SessionDenial = audit.DenialReasonNameClaimed
)

// SessionRecord is one decision about ending or unblocking a sign-in.
type SessionRecord struct {
	// Username is the person, "" when the request named none that can be read.
	Username string
	Outcome  string
	// Why is the reason of a denied record.
	Why SessionDenial
	// StatusCode is authn's answer to the caller.
	StatusCode int
	// Claim is the identity on the credentials authn removed or found, never
	// what the caller typed.
	Claim string

	// Blocked, IssuedBefore: an end's (whether it blocked the person, and the
	// moment before which nothing counts).
	Blocked      bool
	IssuedBefore time.Time
	// Counted: Removed and Remaining were counted. A failure before anything
	// was tried counts nothing.
	Counted            bool
	Removed, Remaining int

	// Changed: an unblock lifted something.
	Changed bool

	// Cause is what the caller says caused the call; not verified.
	Cause audit.CauseRef
}

// Session records one /sessions/end (ActionSessionEnd) or /sessions/unblock
// (ActionSessionUnblock) decision about a caller whose ServiceAccount mapping
// was found. The actor is the service; the person is affected_user, required
// on a success and written when known otherwise. The record names no object:
// one call changes several Secrets and the Person object, and the person says
// which. Its target is the endpoint's path.
func (r *Recorder) Session(req *http.Request, action string, caller *sav1alpha1.ServiceAccount, principal jwtutil.Principal, rec SessionRecord) {
	if r == nil || r.req == nil || caller == nil {
		return
	}
	ev := r.sessionEvent(req, action, caller, principal, rec)
	r.req.Emit(req.Context(), ev)
}

// sessionEvent is the event Session emits.
func (r *Recorder) sessionEvent(req *http.Request, action string, caller *sav1alpha1.ServiceAccount, principal jwtutil.Principal, rec SessionRecord) audit.Event {
	end := action == ActionSessionEnd
	ev := audit.Event{
		UserName:      caller.Name,
		UserRoles:     caller.Spec.Groups,
		Action:        action,
		Outcome:       rec.Outcome,
		Verb:          "post",
		HTTPMethod:    http.MethodPost,
		URLPath:       req.URL.Path,
		AffectedUser:  rec.Username,
		AssertedCause: rec.Cause,
		Preview:       audit.PreviewFalse,
	}
	if c, ok := audit.ParseClaim(string(principal)); ok {
		ev.ActorClass = c
	}
	switch rec.Outcome {
	case audit.OutcomeSuccess:
		ev.Message, ev.StatusCode, ev.AffectedUserClaim = msgSessionUnblocked, rec.StatusCode, rec.Claim
		if end {
			blocked, removed := rec.Blocked, int64(rec.Removed)
			ev.Message, ev.SessionSigninBlocked, ev.SessionCredentialsRemoved = msgSessionEnded, &blocked, &removed
			ev.SessionIssuedBefore = rec.IssuedBefore
		} else if !rec.Changed {
			ev.NoChange, ev.StatusCode = true, 0
		}
	case audit.OutcomeDenied:
		// A refusal says nothing about who holds the name: no claim.
		ev.Message, ev.DenialReason = msgSessionUnblockRefused, string(rec.Why)
		if end {
			ev.Message = msgSessionEndRefused
		}
	default:
		ev.Message, ev.StatusCode = msgSessionUnblockFailed, rec.StatusCode
		if end {
			ev.Message = msgSessionEndFailed
			if rec.Counted {
				removed := int64(rec.Removed)
				ev.SessionCredentialsRemoved, ev.AffectedUserClaim = &removed, rec.Claim
				ev.SessionIssuedBefore = rec.IssuedBefore
				if remaining := int64(rec.Remaining); remaining > 0 {
					ev.SessionCredentialsRemaining = &remaining
				}
			}
		}
	}
	r.request(req, &ev, nil) // the username is in the body only
	return ev
}

// SessionUnmapped records a caller the TokenReview verified that authn
// refused, or failed, at the mapping lookup on /sessions/end or
// /sessions/unblock (authn#132), as Unmapped does for the other routes. The
// person is not known: the body isn't read.
func (r *Recorder) SessionUnmapped(req *http.Request, action, user, outcome string, why MappingDenial, statusCode int) {
	refused, failed := msgSessionEndRefused, msgSessionEndFailed
	if action == ActionSessionUnblock {
		refused, failed = msgSessionUnblockRefused, msgSessionUnblockFailed
	}
	r.unmappedAs(req, action, user, outcome, why, statusCode, refused, failed)
}
