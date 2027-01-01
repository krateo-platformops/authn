package status

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Values of Status.Status
const (
	StatusSuccess = "Success"
	StatusFailure = "Failure"
)

// StatusReason is an enumeration of possible failure causes.  Each StatusReason
// must map to a single HTTP status code, but multiple reasons may map
// to the same HTTP status code.
type StatusReason string

const (
	// StatusReasonUnknown means the server has declined to indicate a specific reason.
	// Status code 500.
	StatusReasonUnknown StatusReason = ""

	// StatusReasonUnauthorized means the server can be reached and understood the request, but requires
	// the user to present appropriate authorization credentials.
	// Status code 401
	StatusReasonUnauthorized StatusReason = "Unauthorized"

	// StatusReasonForbidden means the server can be reached and understood the request, but refuses
	// to take any further action.
	// Status code 403
	StatusReasonForbidden StatusReason = "Forbidden"

	// StatusReasonNotFound means one or more resources required for this operation
	// could not be found.
	// Status code 404
	StatusReasonNotFound StatusReason = "NotFound"

	// StatusReasonConflict means the requested operation cannot be completed
	// due to a conflict in the operation.
	// Status code 409
	StatusReasonConflict StatusReason = "Conflict"

	// StatusReasonGone means the item is no longer available at the server and no
	// forwarding address is known.
	// Status code 410
	StatusReasonGone StatusReason = "Gone"

	// StatusReasonInvalid means the requested create or update operation cannot be
	// completed due to invalid data provided as part of the request.
	// Status code 422
	StatusReasonInvalid StatusReason = "Invalid"

	// StatusReasonTimeout means that the request could not be completed within the given time.
	// Status code 504
	StatusReasonTimeout StatusReason = "Timeout"

	// StatusReasonTooManyRequests means the server experienced too many requests within a
	// given window and that the client must wait to perform the action again.
	// Status code 429
	StatusReasonTooManyRequests StatusReason = "TooManyRequests"

	// StatusReasonBadRequest means that the request itself was invalid, because the request
	// doesn't make any sense.
	// Status code 400
	StatusReasonBadRequest StatusReason = "BadRequest"

	// StatusReasonMethodNotAllowed means that the action the client attempted to perform not supported.
	// Status code 405
	StatusReasonMethodNotAllowed StatusReason = "MethodNotAllowed"

	// StatusReasonNotAcceptable means that the accept types indicated by the client were not acceptable
	// to the server.
	// Status code 406
	StatusReasonNotAcceptable StatusReason = "NotAcceptable"

	// StatusReasonRequestEntityTooLarge means that the request entity is too large.
	// Status code 413
	StatusReasonRequestEntityTooLarge StatusReason = "RequestEntityTooLarge"

	// StatusReasonUnsupportedMediaType means that the content type sent by the client is not acceptable.
	// Status code 415
	StatusReasonUnsupportedMediaType StatusReason = "UnsupportedMediaType"

	// StatusReasonInternalError indicates that an internal error occurred.
	// Status code 500
	StatusReasonInternalError StatusReason = "InternalError"

	// StatusReasonServiceUnavailable means that the request itself was valid,
	// but the requested service is unavailable at this time.
	// Status code 503
	StatusReasonServiceUnavailable StatusReason = "ServiceUnavailable"
)

// Status is a return value for calls that don't return other objects.
type Status struct {
	Kind       string `json:"kind,omitempty"`
	APIVersion string `json:"apiVersion,omitempty"`

	// Status of the operation.
	// One of: "Success" or "Failure".
	Status string `json:"status,omitempty"`
	// A human-readable description of the status of this operation.
	Message string `json:"message,omitempty"`
	// A machine-readable description of why this operation is in the
	// "Failure" status. If this value is empty there
	// is no information available. A Reason clarifies an HTTP status
	// code but does not override it.
	Reason StatusReason `json:"reason,omitempty"`
	// Suggested HTTP return code for this status, 0 if not set.
	Code int `json:"code,omitempty"`

	// Details carries machine-readable causes, mirroring Kubernetes
	// StatusDetails, so a client can tell why a request failed without
	// parsing Message.
	Details *StatusDetails `json:"details,omitempty"`
}

// StatusDetails mirrors the causes part of Kubernetes' metav1.StatusDetails.
type StatusDetails struct {
	Causes []StatusCause `json:"causes,omitempty"`
}

// CauseType is a stable, machine-readable token naming why a request failed.
// Values are part of the API contract (docs/api.md): they are added, never
// renamed.
type CauseType string

// CauseIssuanceFailed is shared by every login: the caller was authenticated,
// but authn could not issue its credential or sign its token (500).
const CauseIssuanceFailed CauseType = "IssuanceFailed"

// CauseSignerTimeout is shared by every route that issues a certificate: the
// cluster's signer issued none before the wait ended (503, with Retry-After).
// Nothing is wrong with the request, and the same one may succeed.
const CauseSignerTimeout CauseType = "SignerTimeout"

// signerRetryAfter is the Retry-After of a SignerTimeout. The caller has already
// waited 10 to 40 seconds, so it is short; it isn't 0, so that callers whose
// waits ended together don't all return at once to a signer that is behind.
const signerRetryAfter = 5 * time.Second

// CauseSignInLimitReached is shared by every sign-in with a limit: authn already
// works on as many as it is set to (503, with Retry-After). Nothing was looked at
// or done for the request, so the same one may succeed.
const CauseSignInLimitReached CauseType = "SignInLimitReached"

// signInLimitRetryAfter is the Retry-After of a SignInLimitReached: a sign-in
// takes far less, and a caller that comes back at once would be refused again.
const signInLimitRetryAfter = 5 * time.Second

// CauseCredentialRefused is shared by every login, the step-up and the
// delegation: a cluster admission policy (a webhook, a ValidatingAdmissionPolicy)
// refused the write of the person's credential Secret. Retrying doesn't help.
// The response carries no text of the policy's: only the code its author
// declared with a [krateo:<code>] marker, in the cause's policyCode.
const CauseCredentialRefused CauseType = "CredentialRefused"

// Refusals shared by every login that issues a credential (403).
const (
	// CauseUsernameUnavailable: authn won't issue this username to this
	// identity. It was issued to another identity, an administrator
	// provisioned it, the cluster already grants rights to it, or it is
	// reserved. The response doesn't say which; the log does.
	CauseUsernameUnavailable CauseType = "UsernameUnavailable"
	// CauseSystemGroupNotAllowed: the identity carries a `system:` group,
	// which Kubernetes reserves for identities the apiserver vouches for.
	CauseSystemGroupNotAllowed CauseType = "SystemGroupNotAllowed"

	// CauseSessionEnded (401): the person's sign-in was ended (authn#260): the
	// token was issued before the moment their session Secret says nothing
	// counts before, or the sign-in was under way when it was ended. They sign in
	// again.
	CauseSessionEnded CauseType = "SessionEnded"
	// CauseAccountBlocked (403): the person is blocked: no sign-in is accepted
	// until it is lifted (authn#260).
	CauseAccountBlocked CauseType = "AccountBlocked"
	// CausePlatformGroupNotAllowed: an identity source (LDAP, OAuth, OIDC)
	// asserted a `krateo:` group. Those carry platform rights and come only
	// from identities an administrator provisions.
	CausePlatformGroupNotAllowed CauseType = "PlatformGroupNotAllowed"
	// CauseReservedGroupNotAllowed: the identity carries a group that starts
	// with a delegation policy's groupPrefix, or a delegated-identity
	// username. Only POST /delegate, for a caller a policy names, grants
	// those: no login, ServiceAccount mapping or client may assert one.
	CauseReservedGroupNotAllowed CauseType = "ReservedGroupNotAllowed"
	// CauseGroupNameNotAllowed: the identity carries a group name the
	// installation doesn't let it have: one in groups.reserved, a `kubeadm:`
	// group from an identity source, or, with groups.requireFullPath, a group
	// from an identity source that doesn't start with "/". The answer names no
	// group. Unlike ReservedGroupNotAllowed, which is the delegation prefixes'
	// and the platform's own, this is the cluster's names and the
	// installation's own rules for them.
	CauseGroupNameNotAllowed CauseType = "GroupNameNotAllowed"
	// CauseSubjectNotSignedIn: a token exchange's subject verified, but
	// their username has no credential Secret yet (authn#155): the person
	// must sign in to the portal once, which gives the username its claim,
	// then retry. Unlike UsernameUnavailable it says what to do, and names
	// no one else.
	CauseSubjectNotSignedIn CauseType = "SubjectNotSignedIn"
	// CauseSecondFactorRequired: the identity holds a group in
	// secondFactor.requiredGroups, and the OIDC sign-in's validated token
	// doesn't say a second factor was given (authn#255), or a step-up
	// asked of an OIDCConfig with spec.secondFactor was reached without one.
	// The person confirms once more: GET /strategies offers
	// extensions.secondFactorAuthCodeURL for it. The answer names no group.
	CauseSecondFactorRequired CauseType = "SecondFactorRequired"
	// CauseSignInMethodNotAllowed: the identity holds a group in
	// secondFactor.requiredGroups and signed in by a method that can't
	// prove a second factor (basic, LDAP, OAuth, or an OIDCConfig without
	// spec.secondFactor) (authn#255). Retrying the same sign-in fails
	// again; the person uses a method that can prove it.
	CauseSignInMethodNotAllowed CauseType = "SignInMethodNotAllowed"
)

// Causes of a 400 shared by the logins that take a config name and an
// authorization code.
const (
	// CauseMissingConfigName: the query has no ?name= naming the config.
	CauseMissingConfigName CauseType = "MissingConfigName"
	// CauseMissingAuthorizationCode: the X-Auth-Code header is missing or empty.
	CauseMissingAuthorizationCode CauseType = "MissingAuthorizationCode"
	// CauseInvalidRequestBody: the request body is not the JSON the route takes.
	CauseInvalidRequestBody CauseType = "InvalidRequestBody"
)

// BadRequest is a request authn can't act on as sent (400).
func BadRequest(cause CauseType, err error) CauseError {
	return CauseError{Code: http.StatusBadRequest, Cause: cause, Err: err}
}

// StatusCause mirrors Kubernetes' metav1.StatusCause.
//
// PolicyCode is set only on a CredentialRefused: the code a policy author
// declared in the policy's message ([krateo:<code>]), validated, never the
// message. It is not `field`: in Kubernetes' StatusCause that is a path to an
// invalid field.
//
// NotBefore is set only on a NotEndedYet: from when the call can succeed, RFC
// 3339 in UTC.
type StatusCause struct {
	Type       CauseType `json:"reason"`
	Message    string    `json:"message,omitempty"`
	PolicyCode string    `json:"policyCode,omitempty"`
	NotBefore  string    `json:"notBefore,omitempty"`
}

// WithCause returns s with one machine-readable cause attached.
func (s Status) WithCause(t CauseType, msg string) Status {
	s.Details = &StatusDetails{Causes: []StatusCause{{Type: t, Message: msg}}}
	return s
}

func New(code int, err error) Status {
	res := Status{
		Kind:       "Status",
		APIVersion: "v1",
		Code:       code,
	}

	if err != nil {
		res.Message = err.Error()
	}

	switch code {
	case http.StatusBadRequest:
		res.Status = StatusFailure
		res.Reason = StatusReasonBadRequest
	case http.StatusUnauthorized:
		res.Status = StatusFailure
		res.Reason = StatusReasonUnauthorized
	case http.StatusForbidden:
		res.Status = StatusFailure
		res.Reason = StatusReasonForbidden
	case http.StatusNotFound:
		res.Status = StatusFailure
		res.Reason = StatusReasonNotFound
	case http.StatusConflict:
		res.Status = StatusFailure
		res.Reason = StatusReasonConflict
	case http.StatusGone:
		res.Status = StatusFailure
		res.Reason = StatusReasonGone
	case http.StatusNotImplemented:
		res.Status = StatusFailure
		res.Reason = StatusReasonInvalid
	case http.StatusServiceUnavailable:
		res.Status = StatusFailure
		res.Reason = StatusReasonServiceUnavailable
	case http.StatusNotAcceptable:
		res.Status = StatusFailure
		res.Reason = StatusReasonNotAcceptable
	case http.StatusMethodNotAllowed:
		res.Status = StatusFailure
		res.Reason = StatusReasonMethodNotAllowed
	case http.StatusInternalServerError:
		res.Status = StatusFailure
		res.Reason = StatusReasonInternalError
	case http.StatusRequestEntityTooLarge:
		res.Status = StatusFailure
		res.Reason = StatusReasonRequestEntityTooLarge
	case http.StatusUnsupportedMediaType:
		res.Status = StatusFailure
		res.Reason = StatusReasonUnsupportedMediaType
	default:
		// Only a 2xx is a success. Any other code without a reason of its
		// own (300 AmbiguousUser, for one) is still a failure.
		res.Status = StatusFailure
		if code >= 200 && code <= 299 {
			res.Status = StatusSuccess
		}
	}

	return res
}

// CauseError tags a failure with its machine-readable cause and the status
// code that says whose failure it is:
//   - 401/403: the request was refused, and retrying it unchanged fails again;
//   - 500: authn could not finish the job, and the same request may succeed
//     once authn's dependency or configuration is fixed;
//   - 503: authn could not finish the job now, and the same request may succeed
//     shortly.
//
// Err is answered to the caller, and logged. Private, when set, is the real
// reason, which only LogFailure sees: it is never part of the response.
// Answered, when set, is the opposite: text answered after Err and never
// logged. It is for text authn doesn't write and that may name an identity,
// such as the apiserver's verdict on the caller's own token: the caller may
// read it, a log line may not carry it. RetryAfter, when set, is
// how long the caller should wait before trying again, answered as Retry-After
// (RFC 9110 §10.2.3) by a route that sends it (encode.Refusal).
type CauseError struct {
	Code       int
	Cause      CauseType
	Err        error
	Private    error
	Answered   string
	RetryAfter time.Duration
	// Declared is the validated code a policy declared for its refusal
	// (CredentialRefused only): answered as the cause's policyCode and safe to log.
	Declared string
	// NotBefore, when set, is from when the same request can succeed: answered as
	// the cause's notBefore.
	NotBefore time.Time
}

func (e CauseError) Error() string { return e.Err.Error() }
func (e CauseError) Unwrap() error { return e.Err }

// Refused is a refusal of the request (403).
func Refused(cause CauseType, err error) CauseError {
	return CauseError{Code: http.StatusForbidden, Cause: cause, Err: err}
}

// RefusedPrivately is a refusal (403) that answers public and keeps the real
// reason, private, for the server log. Use it where the reason would tell the
// caller something it must not learn, such as whether a user exists.
func RefusedPrivately(cause CauseType, public, private error) CauseError {
	return CauseError{Code: http.StatusForbidden, Cause: cause, Err: public, Private: private}
}

// RateLimited is a refusal (429) of a caller who asked too fast; retry says
// when to ask again (Retry-After).
func RateLimited(cause CauseType, retry time.Duration, err error) CauseError {
	return CauseError{Code: http.StatusTooManyRequests, Cause: cause, Err: err, RetryAfter: retry}
}

// Failed is a failure on authn's side (500).
func Failed(cause CauseType, err error) CauseError {
	return CauseError{Code: http.StatusInternalServerError, Cause: cause, Err: err}
}

// FailedPrivately is a failure on authn's side (500) that answers public and
// keeps the real reason, private, for the server log. Use it where the reason
// names authn's configuration or a dependency's address, such as an identity
// provider's key URL, which the caller has no use for.
func FailedPrivately(cause CauseType, public, private error) CauseError {
	return CauseError{Code: http.StatusInternalServerError, Cause: cause, Err: public, Private: private}
}

// SignerTimedOut is the failure (503) of an issuance that got no certificate in
// time. private, which names no one, is only logged.
func SignerTimedOut(private error) CauseError {
	return CauseError{Code: http.StatusServiceUnavailable, Cause: CauseSignerTimeout,
		Err: errors.New("no certificate was issued in time, try again"), Private: private, RetryAfter: signerRetryAfter}
}

// SignInLimitReached is the refusal (503) of a sign-in beyond the limit.
func SignInLimitReached() CauseError {
	return CauseError{Code: http.StatusServiceUnavailable, Cause: CauseSignInLimitReached,
		Err: errors.New("too many sign-ins at the moment, try again"), RetryAfter: signInLimitRetryAfter}
}

// AsSignerTimeout returns the SignerTimedOut that err is or wraps, for a route
// that answers its own failures with a cause or a format of its own.
func AsSignerTimeout(err error) (CauseError, bool) {
	var ce CauseError
	if errors.As(err, &ce) && ce.Cause == CauseSignerTimeout {
		return ce, true
	}
	return CauseError{}, false
}

// CredentialRefusedText is the whole text answered for a CredentialRefused.
const CredentialRefusedText = "a cluster policy refused the credential"

// PolicyRefused is the refusal (403) of a credential the cluster's admission
// policy refused to store. declared is the code the policy declared, or "".
// private, the apiserver's identity-free class, is only logged.
func PolicyRefused(declared string, private error) CauseError {
	return CauseError{Code: http.StatusForbidden, Cause: CauseCredentialRefused,
		Err: errors.New(CredentialRefusedText), Private: private, Declared: declared}
}

// IssueFailure renders an error from issuing a credential, what naming it. An
// error that already carries a cause, such as the name guard's refusal, is
// answered as it is: wrapping it would turn a refusal into a 500. Any other
// error is authn's failure to issue: IssuanceFailed (500).
func IssueFailure(what string, err error) error {
	var ce CauseError
	if errors.As(err, &ce) {
		return err
	}
	return Failed(CauseIssuanceFailed, fmt.Errorf("issuing %s: %w", what, err))
}

// RetryAfter is err's Retry-After in whole seconds, rounded up and at least
// 1, and whether err carries one.
func RetryAfter(err error) (int, bool) {
	var ce CauseError
	if !errors.As(err, &ce) || ce.RetryAfter <= 0 {
		return 0, false
	}
	return int((ce.RetryAfter + time.Second - 1) / time.Second), true
}

// FromError renders err as a Status with its code and cause. An error that
// carries no cause is authn's own failure: a 500 without details.
func FromError(err error) Status {
	var ce CauseError
	if !errors.As(err, &ce) {
		return New(http.StatusInternalServerError, err)
	}
	msg, cause := err.Error(), ce.Err.Error()
	if ce.Answered != "" {
		msg += ": " + ce.Answered
		cause += ": " + ce.Answered
	}
	st := New(ce.Code, errors.New(msg)).WithCause(ce.Cause, cause)
	if ce.Declared != "" {
		st.Details.Causes[0].PolicyCode = ce.Declared
	}
	if !ce.NotBefore.IsZero() {
		st.Details.Causes[0].NotBefore = ce.NotBefore.UTC().Format(time.RFC3339)
	}
	return st
}
