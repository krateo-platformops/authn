package auditlog

import (
	"net/http"

	"github.com/krateo-platformops/audit"
)

// ActionPAMExchange is the krateo.action of one break-glass exchange: a
// requester's fresh step-up token swapped for the credential of an approved
// Grant.
const ActionPAMExchange = "grant.exchange"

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
	// Err is what failed the exchange, on a failure only. The record takes
	// error.type from it (errorTypeOf) and nothing else.
	Err error
	// ApprovedBy is the live Grant's status.approvedBy, "" when the Grant was
	// not read. The record keeps it as the approver on a success, and on a
	// grant_not_approved denial only when it is the requester's own (a
	// self-approval); never on any other outcome.
	ApprovedBy string
	// Roles are the requester's groups from the verified token.
	Roles []string
}

// pamDenialReasons maps a refusal cause to the closed denial reason audit
// (v0.20.0) declares for it on the request writer: one reason per cause, the
// cause's own name. The body no longer carries the cause for lack of a reason,
// but it stays: it is a closed set and tells a reader of the log line apart.
var pamDenialReasons = map[string]string{
	"session_ended":             audit.DenialReasonSessionEnded,
	"stepup_missing":            audit.DenialReasonStepUpRequired,
	"stepup_stale":              audit.DenialReasonStaleAuthentication,
	"invalid_request":           audit.DenialReasonInvalidRequest,
	"grant_not_found":           audit.DenialReasonGrantNotFound,
	"grant_expired":             audit.DenialReasonGrantExpired,
	"grant_revoked":             audit.DenialReasonGrantRevoked,
	"grant_not_active":          audit.DenialReasonGrantNotActive,
	"grant_not_approved":        audit.DenialReasonGrantNotApproved,
	"requester_mismatch":        audit.DenialReasonRequesterMismatch,
	"credential_grant_mismatch": audit.DenialReasonCredentialGrantMismatch,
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
	}
	if rec.Grant != "" {
		ev.Group, ev.Version, ev.Resource = "breakglass.krateo.io", "v1alpha1", "grants"
		ev.Subresource, ev.Kind = "credential", "Grant"
		ev.ObjectName, ev.ObjectUID = rec.Grant, rec.GrantUID
		// The object is cluster-scoped, so it is not in a preview sandbox.
		ev.Preview = audit.PreviewFalse
	} else {
		// A malformed request names no Grant: the record's target is the
		// endpoint's path, no query, and no object or k8s.* key (as the
		// token.exchange record).
		ev.URLPath = req.URL.Path
		ev.Preview = audit.PreviewFalse
	}
	if c, ok := audit.ParseClaim("human"); ok {
		ev.ActorClass = c
	}
	switch rec.Outcome {
	case audit.OutcomeSuccess:
		ev.Message = msgPAMIssued
		ev.ApproverUserName = rec.ApprovedBy
	case audit.OutcomeDenied:
		ev.Message = msgPAMRefused + rec.Cause
		ev.DenialReason = audit.DenialReasonInvalidRequest
		if why, ok := pamDenialReasons[rec.Cause]; ok {
			ev.DenialReason = why
		}
		// Only a self-approval is recorded: nobody approved otherwise.
		if rec.Cause == "grant_not_approved" && rec.ApprovedBy != "" && rec.ApprovedBy == rec.Requester {
			ev.ApproverUserName = rec.ApprovedBy
		}
	default:
		ev.Message = msgPAMFailed
		ev.ErrorType = errorTypeOf(rec.Err)
	}
	r.request(req, &ev, nil)
	r.req.Emit(ctx, ev)
}
