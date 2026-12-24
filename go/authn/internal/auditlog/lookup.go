package auditlog

import (
	"net/http"

	"github.com/krateo-platformops/audit"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// ActionUsernameLookup is POST /usernames/lookup's krateo.action: which
// usernames belong to an identity (authn#279). It is the audit library's own
// constant.
const ActionUsernameLookup = audit.ActionAuthnUsernameLookup

// The record bodies.
const (
	msgLookup        = "usernames of an identity read"
	msgLookupRefused = "username lookup refused"
	msgLookupFailed  = "username lookup failed"
)

// LookupDenial is why a lookup was refused.
type LookupDenial string

const (
	// LookupNotAllowed: the caller's mapping doesn't set
	// spec.usernameLookup.allowed.
	LookupNotAllowed LookupDenial = audit.DenialReasonUsernameLookupNotAllowed
	// LookupInvalidRequest: the body names no identity.
	LookupInvalidRequest LookupDenial = audit.DenialReasonInvalidRequest
)

// LookupRecord is one decision about a caller whose mapping was found.
type LookupRecord struct {
	Caller    *sav1alpha1.ServiceAccount
	Principal jwtutil.Principal
	Outcome   string
	// Why is the reason of a denied one.
	Why LookupDenial
	// Claim is the identity asked about, and Found how many usernames it has:
	// on a success only.
	Claim string
	Found int
	// StatusCode is the apiserver's answer to a failed read, 0 when none came.
	StatusCode int
}

// UsernameLookup records one /usernames/lookup decision. The record says who
// asked about which identity and how many usernames there were, never which: it
// is a read (list) of authn's Secrets and names none of them.
func (r *Recorder) UsernameLookup(req *http.Request, rec LookupRecord) {
	if r == nil || r.req == nil || rec.Caller == nil {
		return
	}
	ctx := req.Context()
	ev := audit.Event{
		UserName:  rec.Caller.Name,
		UserRoles: rec.Caller.Spec.Groups,
		Action:    ActionUsernameLookup,
		Outcome:   rec.Outcome,
		Verb:      "list", HTTPMethod: methodOf("list"),
		Version: "v1", Resource: "secrets", Kind: "Secret",
	}
	if ns, err := util.GetOperatorNamespace(); err == nil {
		ev.Namespace = ns
	}
	if c, ok := audit.ParseClaim(string(rec.Principal)); ok {
		ev.ActorClass = c
	}
	switch rec.Outcome {
	case audit.OutcomeSuccess:
		found := int64(rec.Found)
		ev.Message, ev.LookupIdentityClaim, ev.LookupNamesFound = msgLookup, rec.Claim, &found
	case audit.OutcomeDenied:
		ev.Message, ev.DenialReason = msgLookupRefused, string(rec.Why)
	default:
		ev.Message, ev.StatusCode = msgLookupFailed, rec.StatusCode
	}
	ev.Preview = r.previewOf(ctx, ev.Namespace)
	r.request(req, &ev, nil) // the identity comes in the body only
	r.req.Emit(ctx, ev)
}
