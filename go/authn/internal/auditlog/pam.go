package auditlog

import (
	"net/http"

	"github.com/krateo-platformops/audit"
)

// ActionPAMExchange is the krateo.action of one break-glass exchange: a
// requester's fresh step-up token swapped for the credential of an approved
// Grant.
const ActionPAMExchange = "authn.pam.exchange"

// The break-glass exchange's record bodies: a closed set. The refusal's cause
// is one more of a closed set, appended; never an error's text.
const (
	msgPAMIssued  = "break-glass credential issued"
	msgPAMRefused = "break-glass exchange refused: "
	msgPAMFailed  = "break-glass exchange failed"
)

// PAMExchangeRecord is one break-glass exchange's decision, for its audit
// record.
type PAMExchangeRecord struct {
	// Requester is the person whose verified step-up token asked.
	Requester string
	// Grant is the Grant's name as the request named it; GrantUID its UID, ""
	// when it was not read (or not found).
	Grant    string
	GrantUID string
	// Outcome is audit.OutcomeSuccess, OutcomeDenied or OutcomeFailure.
	Outcome string
	// Cause is the refusal's cause (the pam package's enum), on a denial only.
	Cause string
	// Roles are the requester's groups from the verified token.
	Roles []string
}

// pamDenialReasons maps a refusal cause to the closed denial reason audit
// declares for it. Audit v0.18.0 has no reason of its own for a Grant's
// causes, so each is the nearest declared one and the exact cause rides in the
// record's body (msgPAMRefused): until audit declares them, a consumer reads
// the body.
var pamDenialReasons = map[string]string{
	"stepup_missing": audit.DenialReasonStepUpRequired,
	"stepup_stale":   audit.DenialReasonStaleAuthentication,
}

// PAMExchange records one break-glass exchange of a verified requester, issued,
// refused or failed (one record per exchange). The record is the
// issuance of a credential for the Grant, shaped as Kubernetes' own: verb
// create on the cluster-scoped Grant, subresource credential. authn decides
// itself, so no authority answers and the record carries no status code.
func (r *Recorder) PAMExchange(req *http.Request, rec PAMExchangeRecord) {
	if r == nil || r.req == nil {
		return
	}
	ctx := req.Context()
	ev := audit.Event{
		UserName:   rec.Requester,
		UserRoles:  rec.Roles,
		Action:     ActionPAMExchange,
		Outcome:    rec.Outcome,
		Verb:       "create",
		HTTPMethod: http.MethodPost,

		Group:       "breakglass.krateo.io",
		Version:     "v1alpha1",
		Resource:    "grants",
		Subresource: "credential",
		Kind:        "Grant",
		ObjectName:  rec.Grant,
		ObjectUID:   rec.GrantUID,
	}
	if c, ok := audit.ParseClaim("human"); ok {
		ev.ActorClass = c
	}
	switch rec.Outcome {
	case audit.OutcomeSuccess:
		ev.Message = msgPAMIssued
	case audit.OutcomeDenied:
		ev.Message = msgPAMRefused + rec.Cause
		ev.DenialReason = audit.DenialReasonInvalidRequest
		if why, ok := pamDenialReasons[rec.Cause]; ok {
			ev.DenialReason = why
		}
	default:
		ev.Message = msgPAMFailed
	}
	// The object is cluster-scoped, so it is not in a preview sandbox.
	ev.Preview = audit.PreviewFalse
	r.request(req, &ev, nil)
	r.req.Emit(ctx, ev)
}
