package auditlog

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// PLACEHOLDER (authn#330): everything the audit library doesn't have yet for POST
// /usernames/move is in this file, and nowhere else. The release that has the
// action authn.username.move also has the keys and the denial reasons below. When
// authn's go.mod names it:
//
//  1. actionUsernameMove = audit.ActionAuthnUsernameMove. Until then it is empty,
//     UsernameMoveReady fails, and authn refuses to start with the route on.
//  2. In usernameMoveEvent, set the three new fields: the new identity
//     (rec.NewClaim), the reason (rec.Reason) and the reference (rec.Reference).
//  3. Check that every record says whether it was a dry run, true or false, or is
//     marked where the request couldn't be read.
//  4. Replace the reasons spelled out below with the library's constants.
//  5. Check that a repeat, where the old identity isn't known any more
//     (rec.HeldClaim is empty on a success), is marked as the library wants.
//
// Never put another action here to make it start: the records would say that
// something else happened.
const actionUsernameMove = ""

// UsernameMoveReady fails while the audit library has no action for the move. A
// move that leaves no record must not be possible.
func UsernameMoveReady() error {
	if actionUsernameMove == "" {
		return errors.New("moving a username can't be switched on: this version of authn has no audit record for it")
	}
	return nil
}

// MoveDenial is why a move was refused, as the record's denial reason.
type MoveDenial string

const (
	MoveStepUpMissing  MoveDenial = audit.DenialReasonInsufficientAssurance
	MoveStepUpStale    MoveDenial = audit.DenialReasonStaleAuthentication
	MoveInvalidRequest MoveDenial = audit.DenialReasonInvalidRequest
	// The caller's own sign-in was ended, or the caller is blocked.
	MoveCallerEnded   MoveDenial = audit.DenialReasonSessionEnded
	MoveCallerBlocked MoveDenial = audit.DenialReasonAccountBlocked
	MoveNameReserved  MoveDenial = audit.DenialReasonNameReserved
	MoveNameNotIssued MoveDenial = audit.DenialReasonNameNotIssued
	// The token didn't verify: nobody is known, and the record says nothing of the
	// request.
	MoveTokenExpired MoveDenial = audit.DenialReasonSubjectTokenExpired
	MoveTokenInvalid MoveDenial = audit.DenialReasonSubjectTokenInvalid

	// The action's own.
	MoveNotAllowed  MoveDenial = "move_not_allowed"
	MoveOwnAccount  MoveDenial = "move_own_account"
	MoveUserBlocked MoveDenial = "move_user_blocked"
	// MoveFromMismatch: another identity than the one given holds the name, or a
	// Secret of it doesn't say whose it is.
	MoveFromMismatch MoveDenial = "move_from_mismatch"
	// MoveNotHeld: nobody holds the name, or it is only reserved.
	MoveNotHeld          MoveDenial = "move_not_held"
	MoveToHasName        MoveDenial = "move_to_has_name"
	MoveToNotConfigured  MoveDenial = "move_to_not_configured"
	MoveLookupIncomplete MoveDenial = "move_lookup_incomplete"
	MoveNotAPerson       MoveDenial = "move_not_a_person"
)

// The record bodies.
const (
	msgMoved       = "username moved to a new identity"
	msgMoveRefused = "username move refused"
	msgMoveFailed  = "username move failed"
	msgMoveDryRun  = "username move checked, nothing written"
)

// MoveRecord is one decision of POST /usernames/move.
type MoveRecord struct {
	// Caller, Roles, Principal, AuthTime and Methods are the verified token's.
	Caller    string
	Roles     []string
	Principal jwtutil.Principal
	AuthTime  time.Time
	Methods   []string

	Outcome string
	// Why is set on a denied record only.
	Why MoveDenial
	// StatusCode is authn's answer to the caller.
	StatusCode int
	// DryRun: the call asked for the checks only. A success wrote nothing then.
	DryRun bool
	// DryRunUnknown: the request couldn't be read, so nothing says which it was.
	DryRunUnknown bool

	// Username is whom the call is about, "" when the request named none that
	// is well formed.
	Username string
	// HeldClaim is the identity authn found on the username's Secrets, never the
	// one the request says; "" when none was read or none is left.
	HeldClaim string
	// NewClaim is the identity the request moves the name to, set once its issuer
	// is known to be configured. authn can't tell that it is the same person.
	NewClaim string
	// Reason is one of the closed list, Reference the caller's own ticket number;
	// "" when the request couldn't be read.
	Reason, Reference string

	// Counted: Removed and Remaining were counted.
	Counted            bool
	Removed, Remaining int
	// NoChange: a success that had nothing to do.
	NoChange bool
}

// UsernameMove records one decision of POST /usernames/move: one record for each
// call, moved, refused, failed or only checked. The actor is the administrator, the
// person is affected_user. It names no object: one call changes several Secrets. A
// token that didn't verify goes through the flood limit, as at the exchanges.
func (r *Recorder) UsernameMove(req *http.Request, rec MoveRecord) {
	if r == nil || r.req == nil || UsernameMoveReady() != nil {
		return
	}
	// The work outlives the caller, and so does its record.
	ctx, ev := context.WithoutCancel(req.Context()), r.usernameMoveEvent(req, rec)
	if unverifiedMove(rec) && r.lim != nil && r.wg != nil {
		r.handOff(ctx, ev, string(rec.Why))
		return
	}
	r.req.Emit(ctx, ev)
}

func unverifiedMove(rec MoveRecord) bool {
	return rec.Why == MoveTokenExpired || rec.Why == MoveTokenInvalid
}

// usernameMoveEvent is the event UsernameMove emits.
func (r *Recorder) usernameMoveEvent(req *http.Request, rec MoveRecord) audit.Event {
	if unverifiedMove(rec) {
		// Whoever sent it is unknown, so nothing they say is recorded, whatever
		// the caller of this function filled in.
		rec = MoveRecord{Outcome: rec.Outcome, Why: rec.Why, DryRunUnknown: true}
	}
	ev := audit.Event{
		UserName:              rec.Caller,
		UserRoles:             rec.Roles,
		AuthenticationTime:    rec.AuthTime,
		AuthenticationMethods: rec.Methods,
		Action:                actionUsernameMove,
		Outcome:               rec.Outcome,
		Verb:                  "post",
		HTTPMethod:            http.MethodPost,
		URLPath:               req.URL.Path,
		AffectedUser:          rec.Username,
		AffectedUserClaim:     rec.HeldClaim,
		DryRun:                rec.DryRun,
		DryRunUnknown:         rec.DryRunUnknown,
		Preview:               audit.PreviewFalse,
	}
	// PLACEHOLDER: rec.NewClaim, rec.Reason and rec.Reference have no field yet.
	if c, ok := audit.ParseClaim(string(rec.Principal)); ok && rec.Caller != "" {
		ev.ActorClass = c
	}
	removed := int64(rec.Removed)
	switch rec.Outcome {
	case audit.OutcomeSuccess:
		if rec.DryRun {
			// Nothing was written: no count, no status code, and no no_change.
			ev.Message = msgMoveDryRun
			break
		}
		ev.Message, ev.StatusCode, ev.SessionCredentialsRemoved = msgMoved, rec.StatusCode, &removed
		if rec.NoChange {
			// Nothing was written: no status code either.
			ev.NoChange, ev.StatusCode = true, 0
		}
	case audit.OutcomeDenied:
		ev.Message, ev.DenialReason = msgMoveRefused, string(rec.Why)
	default:
		ev.Message, ev.StatusCode = msgMoveFailed, rec.StatusCode
		if rec.Counted {
			ev.SessionCredentialsRemoved = &removed
			if remaining := int64(rec.Remaining); remaining > 0 {
				ev.SessionCredentialsRemaining = &remaining
			}
		}
	}
	r.request(req, &ev, nil) // everything the caller names is in the body only
	return ev
}
