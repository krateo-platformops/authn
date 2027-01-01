package auditlog

import (
	"errors"
	"net/http"

	"github.com/krateo-platformops/audit"
	personv1alpha1 "github.com/krateo-platformops/authn/apis/authn/person/v1alpha1"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// PLACEHOLDER: the audit library has no action for POST /usernames/retire yet.
// While actionUsernameRetire is empty, UsernameRetireReady fails and the route
// isn't served. What the library lacks is in this file and nowhere else.
//
// Never put another action here to have it served: the records would say that
// something else happened.
const actionUsernameRetire = ""

// UsernameRetireReady fails while the audit library has no action for the
// retire. A retire that leaves no record must not be possible.
func UsernameRetireReady() error {
	if actionUsernameRetire == "" {
		return errors.New("POST /usernames/retire isn't served: this version of authn has no audit record for it")
	}
	return nil
}

// RetireDenial is why a retire was refused, as the record's denial reason.
type RetireDenial string

const (
	RetireInvalidRequest RetireDenial = audit.DenialReasonInvalidRequest

	// The action's own.
	RetireNotAllowed       RetireDenial = "retire_not_allowed"
	RetireNotAPerson       RetireDenial = "retire_not_a_person"
	RetireNotBlocked       RetireDenial = "retire_not_blocked"
	RetireNotEnded         RetireDenial = "retire_not_ended"
	RetireClaimantMismatch RetireDenial = "retire_claimant_mismatch"
	// RetireIdentityUnknown: a Secret of the name doesn't say whose it is.
	RetireIdentityUnknown RetireDenial = "retire_identity_unknown"
)

// The record bodies.
const (
	msgRetired       = "username retired"
	msgRetireRefused = "retiring a username refused"
	msgRetireFailed  = "retiring a username failed"
)

// RetireRecord is one decision of POST /usernames/retire.
type RetireRecord struct {
	// Caller is the service's mapping, and Principal its kind. A caller without a
	// mapping (nil) has User, the verified ServiceAccount, and Unmapped or
	// MappingStatus instead.
	Caller        *sav1alpha1.ServiceAccount
	Principal     jwtutil.Principal
	User          string
	Unmapped      MappingDenial
	MappingStatus int

	// Username is the name, "" when the request named none that can be read.
	Username string
	Outcome  string
	// Why is set on a denied record only.
	Why RetireDenial
	// StatusCode is authn's answer to the caller.
	StatusCode int
	// Namespace is the Person objects', UID the Person's, "" when none was read.
	Namespace, UID string
	// Claim is the identity authn read on a Secret of the name, never the one the
	// request says; "" when none was read.
	Claim string
	// NoClaim: a success that looked for an identity and found no Secret of the
	// username. Without it an empty Claim means that it isn't known.
	NoClaim bool
	// Counted: the name is retired, and Removed Secrets were deleted. Remaining is
	// what a call that stopped left; 0 isn't on the record, because it can also
	// mean that nobody could count.
	Counted            bool
	Removed, Remaining int
	// NoChange: a success that had nothing to do.
	NoChange bool
	// Cause is what the caller says caused the call; not verified.
	Cause audit.CauseRef
}

// UsernameRetire records one decision of POST /usernames/retire about a caller
// the TokenReview verified. The actor is the service, the person is
// affected_user, and the object their Person.
func (r *Recorder) UsernameRetire(req *http.Request, rec RetireRecord) {
	if r == nil || r.req == nil || UsernameRetireReady() != nil {
		return
	}
	if rec.Caller == nil {
		r.unmappedAs(req, actionUsernameRetire, rec.User, rec.Outcome, rec.Unmapped, rec.MappingStatus, msgRetireRefused, msgRetireFailed)
		return
	}
	r.req.Emit(req.Context(), r.usernameRetireEvent(req, rec))
}

// usernameRetireEvent is the event UsernameRetire emits for a mapped caller. A
// record has one target, the Person, so it has no URLPath.
func (r *Recorder) usernameRetireEvent(req *http.Request, rec RetireRecord) audit.Event {
	ev := audit.Event{
		UserName:      rec.Caller.Name,
		UserRoles:     rec.Caller.Spec.Groups,
		Action:        actionUsernameRetire,
		Outcome:       rec.Outcome,
		Verb:          "update",
		HTTPMethod:    http.MethodPost,
		Group:         personv1alpha1.Group,
		Version:       personv1alpha1.Version,
		Resource:      "people",
		Namespace:     rec.Namespace,
		ObjectName:    rec.Username,
		AffectedUser:  rec.Username,
		AssertedCause: rec.Cause,
		Preview:       audit.PreviewFalse,
	}
	if c, ok := audit.ParseClaim(string(rec.Principal)); ok {
		ev.ActorClass = c
	}
	if rec.Username == rec.Caller.Name {
		ev.AffectedUser = "" // the actor isn't also the person affected
	}
	removed := int64(rec.Removed)
	switch rec.Outcome {
	case audit.OutcomeSuccess:
		ev.Message, ev.SessionCredentialsRemoved = msgRetired, &removed
		if rec.NoChange {
			ev.NoChange = true // nothing was written: no status code, uid or claim
			break
		}
		ev.StatusCode, ev.ObjectUID, ev.AffectedUserClaim = rec.StatusCode, rec.UID, rec.Claim
		// PLACEHOLDER: rec.NoClaim isn't on the event yet.
	case audit.OutcomeDenied:
		ev.Message, ev.DenialReason = msgRetireRefused, string(rec.Why)
		switch rec.Why {
		case RetireNotBlocked, RetireNotEnded, RetireClaimantMismatch:
			ev.AffectedUserClaim = rec.Claim // the refusals made after reading whose the name is
		}
	default:
		ev.Message, ev.StatusCode, ev.AffectedUserClaim = msgRetireFailed, rec.StatusCode, rec.Claim
		if rec.Counted {
			ev.SessionCredentialsRemoved = &removed
			if remaining := int64(rec.Remaining); remaining > 0 {
				ev.SessionCredentialsRemaining = &remaining
			}
		}
	}
	r.request(req, &ev, nil) // the username is in the body only
	return ev
}
