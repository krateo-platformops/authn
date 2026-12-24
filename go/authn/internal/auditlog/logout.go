package auditlog

import (
	"context"
	"net/http"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// ActionLogout is a person ending all of their own sign-ins (POST /logout,
// authn#192). It is the audit library's own constant.
const ActionLogout = audit.ActionAuthnLogout

// The record bodies.
const (
	msgLogout        = "signed out everywhere"
	msgLogoutRefused = "sign-out refused"
	msgLogoutFailed  = "sign-out failed"
)

// LogoutRecord is one decision about the holder of a verified token who asked
// to sign out.
type LogoutRecord struct {
	// Username, Roles and Principal are the verified token's.
	Username  string
	Roles     []string
	Principal jwtutil.Principal
	Outcome   string
	// StatusCode is authn's answer to the caller.
	StatusCode int

	// Ended: a sign-in was found and ended. A success without it changed
	// nothing.
	Ended bool
	// Removed and Remaining are the credentials taken out, and those that could
	// not be; IssuedBefore is the moment before which nothing counts, the zero
	// time when a failure came before it was set.
	Removed, Remaining int
	IssuedBefore       time.Time
}

// Logout records one /logout decision. The person is the actor and nobody
// else: there is no affected user. The only refusal is of a token that isn't a
// person's own sign-in; one that doesn't verify is nobody's and has no record.
// The record names no object: one call changes several Secrets.
func (r *Recorder) Logout(req *http.Request, rec LogoutRecord) {
	if r == nil || r.req == nil {
		return
	}
	ev := audit.Event{
		UserName:   rec.Username,
		UserRoles:  rec.Roles,
		Action:     ActionLogout,
		Outcome:    rec.Outcome,
		Verb:       "post",
		HTTPMethod: http.MethodPost,
		URLPath:    req.URL.Path,
		Preview:    audit.PreviewFalse,
	}
	if c, ok := audit.ParseClaim(string(rec.Principal)); ok {
		ev.ActorClass = c
	}
	removed := int64(rec.Removed)
	switch rec.Outcome {
	case audit.OutcomeSuccess:
		ev.Message, ev.StatusCode = msgLogout, rec.StatusCode
		ev.SessionCredentialsRemoved, ev.SessionIssuedBefore = &removed, rec.IssuedBefore
		if !rec.Ended {
			// Nothing was written: no status code either.
			ev.NoChange, ev.StatusCode = true, 0
		}
	case audit.OutcomeDenied:
		ev.Message, ev.DenialReason = msgLogoutRefused, audit.DenialReasonSubjectNotAPerson
	default:
		ev.Message, ev.StatusCode = msgLogoutFailed, rec.StatusCode
		if !rec.IssuedBefore.IsZero() {
			ev.SessionCredentialsRemoved, ev.SessionIssuedBefore = &removed, rec.IssuedBefore
			if remaining := int64(rec.Remaining); remaining > 0 {
				ev.SessionCredentialsRemaining = &remaining
			}
		}
	}
	r.request(req, &ev, nil)
	// The caller may be gone already: a page that signs out is often closed.
	r.req.Emit(context.WithoutCancel(req.Context()), ev)
}
