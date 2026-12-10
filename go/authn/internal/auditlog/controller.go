package auditlog

import (
	"context"
	"errors"
	"net/http"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/log"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// The controller krateo.action literals.
const (
	// ActionStepUpExpired: the step-up sweep deleted an expired step-up credential.
	ActionStepUpExpired = "authn.stepup.expired"
	// ActionDelegateExpired: the sweep deleted an expired delegated
	// credential (authn#167).
	ActionDelegateExpired = "authn.delegate.expired"
	// ActionServiceCertIssued: authn issued (or renewed) its own client
	// certificate and stored it in its clientconfig Secret.
	ActionServiceCertIssued = "authn.servicecert.issued"
	// ActionIdentityBackfilled: at startup, authn stamped the authorization-
	// bearing identity annotations (strategy, groups) or the owner of a
	// credential Secret written before it recorded them.
	ActionIdentityBackfilled = "authn.identity.backfilled"
	// ActionServiceIdentityAnnotated: authn brought the authorization-bearing
	// identity annotations of its own credential in line with its certificate.
	ActionServiceIdentityAnnotated = "authn.servicecert.annotated"
	// ActionIdentityInconsistent: at startup, with exact naming on (authn#140,
	// authn#144), the backfill found an identity key (the username annotation,
	// the principal or username-label label) on a credential Secret with a
	// value other than its certificate proves, and left it as found.
	ActionIdentityInconsistent = "authn.identity.inconsistent"
	// ActionCredentialStripped: the sweep removed an expired credential
	// (certificate, key) from a person's session Secret, keeping the Secret
	// and its claim.
	ActionCredentialStripped = "authn.credential.stripped"
)

// The controller record bodies.
const (
	msgSwept        = "expired credential deleted"
	msgSweepError   = "expired credential not deleted"
	msgCertStored   = "service credential stored"
	msgCertFailure  = "service credential not stored"
	msgIdentity     = "credential identity recorded"
	msgIdentityErr  = "credential identity not recorded"
	msgIdentityKept = "credential identity key left as found"
	msgStripped     = "expired credential stripped"
	msgStripErr     = "expired credential not stripped"
)

// Controller writes the records of authn's own background credential writes
// (AUDIT-4's named exception to installer#413 condition 1): no request drives
// them, so the actor is authn's ServiceAccount. A nil Controller, or one built
// without a LoggerProvider, writes nothing.
type Controller struct {
	e       *audit.Emitter
	preview PreviewSource
}

// NewController builds the Controller. serviceAccount is authn's own,
// system:serviceaccount:<namespace>:<name>.
func NewController(lp log.LoggerProvider, serviceAccount string, preview PreviewSource) *Controller {
	if lp == nil {
		return &Controller{}
	}
	return &Controller{
		e: audit.New(lp.Logger(ScopeController),
			audit.WithWriter(audit.WriterController),
			audit.WithActor(serviceAccount, audit.ClassController)),
		preview: preview,
	}
}

// SecretRef names a Secret a background write targeted.
type SecretRef struct {
	Namespace, Name, UID, ResourceVersion string
}

// StepUpExpired records the sweep's delete of an expired step-up Secret. code
// is the apiserver's HTTP status (0 when not known, and then omitted rather
// than assumed), err the delete's error.
func (c *Controller) StepUpExpired(ctx context.Context, ref SecretRef, code int, err error) {
	c.expired(ctx, ActionStepUpExpired, ref, code, err)
}

// DelegatedExpired records the sweep's delete of an expired delegated
// credential (authn#167), as StepUpExpired does a step-up one's.
func (c *Controller) DelegatedExpired(ctx context.Context, ref SecretRef, code int, err error) {
	c.expired(ctx, ActionDelegateExpired, ref, code, err)
}

func (c *Controller) expired(ctx context.Context, action string, ref SecretRef, code int, err error) {
	if c == nil || c.e == nil {
		return
	}
	ev := audit.Event{
		Action:     action,
		Verb:       "delete",
		HTTPMethod: http.MethodDelete,
		Outcome:    audit.OutcomeSuccess,
		Message:    msgSwept,
		StatusCode: code,

		Namespace: ref.Namespace, Version: "v1", Resource: "secrets", Kind: "Secret",
		ObjectName: ref.Name, ObjectUID: ref.UID, ObjectResourceVersion: ref.ResourceVersion,
	}
	if err != nil {
		ev.Outcome, ev.Message = audit.OutcomeFailure, msgSweepError
		if ev.StatusCode == 0 {
			ev.StatusCode = statusCodeOf(err)
		}
	}
	ev.Preview = previewOf(c.preview, ctx, ref.Namespace)
	c.e.Emit(ctx, ev)
}

// statusCodeOf is the apiserver's HTTP status in err, 0 when it carries none.
func statusCodeOf(err error) int {
	var s apierrors.APIStatus
	if errors.As(err, &s) {
		return int(s.Status().Code)
	}
	return 0
}

// ServiceCertIssued records one issue or renewal of authn's own certificate:
// the write of its clientconfig Secret, as sent (plumbing
// endpoints.StoreWritten), or, when it failed before that write (at the CSR),
// the write it would have sent, as a failure with no status code (AUDIT-4
// ruling 4, as for a login). An empty verb, when even that couldn't be told, is
// omitted and the record marked incomplete, never guessed.
func (c *Controller) ServiceCertIssued(ctx context.Context, ref SecretRef, verb string, code int, err error) {
	if c == nil || c.e == nil {
		return
	}
	ev := audit.Event{
		Action:     ActionServiceCertIssued,
		Verb:       verb,
		HTTPMethod: methodOf(verb),
		Outcome:    audit.OutcomeSuccess,
		Message:    msgCertStored,
		StatusCode: code,

		Namespace: ref.Namespace, Version: "v1", Resource: "secrets", Kind: "Secret",
		ObjectName: ref.Name, ObjectUID: ref.UID, ObjectResourceVersion: ref.ResourceVersion,
	}
	if err != nil {
		// code is the Secret write's own answer (StoreWritten), or 0 when no
		// request was sent for it. err may be an earlier step's (the CSR's), so
		// its status is not the Secret's and is never borrowed.
		ev.Outcome, ev.Message = audit.OutcomeFailure, msgCertFailure
	}
	ev.Preview = previewOf(c.preview, ctx, ref.Namespace)
	c.e.Emit(ctx, ev)
}

// IdentityWritten records a background write of a credential Secret's
// authorization-bearing identity (audit.AuthorizationAnnotations, or its
// owner): action is ActionIdentityBackfilled or ActionServiceIdentityAnnotated.
// The write is a full update (PUT), so verb update and the apiserver's answer.
func (c *Controller) IdentityWritten(ctx context.Context, action string, ref SecretRef, code int, err error) {
	if c == nil || c.e == nil {
		return
	}
	ev := audit.Event{
		Action:     action,
		Verb:       "update",
		HTTPMethod: http.MethodPut,
		Outcome:    audit.OutcomeSuccess,
		Message:    msgIdentity,
		StatusCode: code,

		Namespace: ref.Namespace, Version: "v1", Resource: "secrets", Kind: "Secret",
		ObjectName: ref.Name, ObjectUID: ref.UID, ObjectResourceVersion: ref.ResourceVersion,
	}
	if err != nil {
		ev.Outcome, ev.Message = audit.OutcomeFailure, msgIdentityErr
	}
	ev.Preview = previewOf(c.preview, ctx, ref.Namespace)
	c.e.Emit(ctx, ev)
}

// CredentialStripped records the sweep's update of a person's session Secret
// that removed its expired credential material and kept the Secret, its claim
// and its identity keys. code is the apiserver's HTTP status (0 when not
// known), err the update's error: a refusal by an admission policy, a conflict
// with a login, or a failure is recorded as a failure with the status.
func (c *Controller) CredentialStripped(ctx context.Context, ref SecretRef, code int, err error) {
	if c == nil || c.e == nil {
		return
	}
	ev := audit.Event{
		Action:     ActionCredentialStripped,
		Verb:       "update",
		HTTPMethod: http.MethodPut,
		Outcome:    audit.OutcomeSuccess,
		Message:    msgStripped,
		StatusCode: code,

		Namespace: ref.Namespace, Version: "v1", Resource: "secrets", Kind: "Secret",
		ObjectName: ref.Name, ObjectUID: ref.UID, ObjectResourceVersion: ref.ResourceVersion,
	}
	if err != nil {
		ev.Outcome, ev.Message = audit.OutcomeFailure, msgStripErr
		if ev.StatusCode == 0 {
			ev.StatusCode = statusCodeOf(err)
		}
	}
	ev.Preview = previewOf(c.preview, ctx, ref.Namespace)
	c.e.Emit(ctx, ev)
}

// IdentityKept records that the backfill declined to overwrite one identity
// key a credential Secret already holds with another value than its
// certificate proves (authn#144): rewriting a label a tenant policy already
// generated from would point it at a second tenant. kind is
// audit.MetadataKindAnnotation or audit.MetadataKindLabel, key the key's name.
//
// One record per key (audit v0.14.0's kept_existing_value): a denied update
// naming the Secret it read and, in krateo.audit.authorization_key, the key
// it kept, never a value. Nothing was sent, so there is no HTTP method and no
// status code. A key audit doesn't declare (authn's identity keys are pinned
// to audit's lists, so only a mismatched bump) is still recorded, without
// the key: audit.Check then reports it missing, rather than the refusal going
// unrecorded.
func (c *Controller) IdentityKept(ctx context.Context, ref SecretRef, kind, key string) {
	if c == nil || c.e == nil {
		return
	}
	authzKey, _ := audit.AuthorizationKeyValue(kind, key)
	ev := audit.Event{
		Action:           ActionIdentityInconsistent,
		Verb:             "update",
		Outcome:          audit.OutcomeDenied,
		DenialReason:     audit.DenialReasonKeptExistingValue,
		AuthorizationKey: authzKey,
		Message:          msgIdentityKept,

		Namespace: ref.Namespace, Version: "v1", Resource: "secrets", Kind: "Secret",
		ObjectName: ref.Name, ObjectUID: ref.UID, ObjectResourceVersion: ref.ResourceVersion,
	}
	ev.Preview = previewOf(c.preview, ctx, ref.Namespace)
	c.e.Emit(ctx, ev)
}
