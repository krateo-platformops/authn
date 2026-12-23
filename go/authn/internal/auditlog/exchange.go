package auditlog

import (
	"net/http"

	"github.com/krateo-platformops/audit"
)

// ActionTokenExchange is the krateo.action of one audience exchange: a
// person's own fresh credential exchanged for a short token bound to ONE
// configured audience; no delegation, no mapping object. The literal was
// accepted by the audit owner. It is not /delegate's (ActionDelegate), which
// records an actor acting for a person against its ServiceAccount mapping:
// this record has an exchanging person only and names no object.
const ActionTokenExchange = "token.exchange"

// The audience exchange's record bodies: a closed set. The refusal's cause is
// one more of a closed set, appended; never an error's text, and never the
// requested audience (it rides in token.audience).
const (
	msgExchangeIssued  = "audience token issued"
	msgExchangeRefused = "audience exchange refused: "
	msgExchangeFailed  = "audience exchange failed"
)

// ExchangeRecord is one audience exchange's decision, for its audit record.
type ExchangeRecord struct {
	// Requester is the person whose verified token asked.
	Requester string
	// Roles are the requester's groups from the verified token.
	Roles []string
	// Audience is the audience the request named ("" when the request named
	// none). It is recorded on an issued record and on an audience_not_allowed
	// denial only, in the token.audience key.
	Audience string
	// Outcome is audit.OutcomeSuccess, OutcomeDenied or OutcomeFailure.
	Outcome string
	// Cause is the refusal's cause (the exchange package's enum), on a denial
	// only.
	Cause string
}

// exchangeDenialReasons maps a refusal cause to the closed denial reason
// audit declares for it.
var exchangeDenialReasons = map[string]string{
	"stepup_missing":       audit.DenialReasonStepUpRequired,
	"stepup_stale":         audit.DenialReasonStaleAuthentication,
	"audience_not_allowed": audit.DenialReasonAudienceNotAllowed,
	"invalid_request":      audit.DenialReasonInvalidRequest,
	"session_ended":        audit.DenialReasonSessionEnded,
}

// Exchange records one audience exchange of a verified requester, issued,
// refused or failed (one record per exchange). The record names no object:
// the exchange reads and writes none, and decides itself, so no authority
// answers and it carries no status code. Its url.path is the endpoint's.
func (r *Recorder) Exchange(req *http.Request, rec ExchangeRecord) {
	if r == nil || r.req == nil {
		return
	}
	ev := audit.Event{
		UserName:   rec.Requester,
		UserRoles:  rec.Roles,
		Action:     ActionTokenExchange,
		Outcome:    rec.Outcome,
		Verb:       "create",
		HTTPMethod: http.MethodPost,
		// The record's target is the endpoint's path, no query: the exchange
		// names no object (audit v0.12.0 URLPath).
		URLPath: req.URL.Path,
	}
	if c, ok := audit.ParseClaim("human"); ok {
		ev.ActorClass = c
	}
	switch rec.Outcome {
	case audit.OutcomeSuccess:
		ev.Message = msgExchangeIssued
		ev.TokenAudience = rec.Audience
	case audit.OutcomeDenied:
		ev.Message = msgExchangeRefused + rec.Cause
		ev.DenialReason = audit.DenialReasonInvalidRequest
		if why, ok := exchangeDenialReasons[rec.Cause]; ok {
			ev.DenialReason = why
		}
		if ev.DenialReason == audit.DenialReasonAudienceNotAllowed {
			ev.TokenAudience = rec.Audience
		}
	default:
		ev.Message = msgExchangeFailed
	}
	ev.Preview = audit.PreviewFalse
	r.request(req, &ev, nil) // the form is in the body; no query is kept
	r.req.Emit(req.Context(), ev)
}
