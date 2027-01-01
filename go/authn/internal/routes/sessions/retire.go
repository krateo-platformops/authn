package sessions

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/krateo-platformops/audit"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/sessions"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"k8s.io/client-go/rest"
)

// RetirePath is the path of the retire, on the internal listener. It is served
// here because it is the last step of what /sessions/end begins.
const RetirePath = "/usernames/retire"

// Causes of a refused or failed retire besides those above.
const (
	CauseUsernameRetireNotAllowed status.CauseType = "UsernameRetireNotAllowed" // 403
	CauseNotBlocked               status.CauseType = "NotBlocked"               // 409
	CauseNotEndedYet              status.CauseType = "NotEndedYet"              // 409, with notBefore
	CauseIdentityUnknown          status.CauseType = "IdentityUnknown"          // 409
	CauseUsernameRetireFailed     status.CauseType = "UsernameRetireFailed"     // 503
)

// RetireResponse is the 200 answer of a retire.
type RetireResponse struct {
	Retired bool `json:"retired"`
}

// RetireOptions configure POST /usernames/retire.
type RetireOptions struct {
	Options
	// PeopleNamespace is where the Person objects are, for the record.
	PeopleNamespace string
	// Longest is how long a token or credential issued to a person lives at most.
	Longest func(ctx context.Context) (time.Duration, error)
	// Record writes the audit record of every decision about a verified caller.
	// It is required: nothing is retired without one.
	Record func(*http.Request, auditlog.RetireRecord)
}

// RetireRoute returns POST /usernames/retire.
func RetireRoute(rc *rest.Config, opts RetireOptions) routes.Route {
	return &retireRoute{route: route{rc: rc, opts: opts.Options, path: RetirePath, name: "usernames.retire"}, peopleNamespace: opts.PeopleNamespace, longest: opts.Longest, record: opts.Record}
}

type retireRoute struct {
	route
	peopleNamespace string
	longest         func(ctx context.Context) (time.Duration, error)
	record          func(*http.Request, auditlog.RetireRecord)
}

func allowedToRetire(m *sav1alpha1.ServiceAccount) bool {
	return m != nil && m.Spec.UsernameRetire != nil && m.Spec.UsernameRetire.Allowed
}

func (r *retireRoute) Handler() http.HandlerFunc {
	const what = "username retire"
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context())
		caller, ok := authenticateCaller(wri, req, r.rc, r.opts.MappingIndex, r.opts.Audience, func(v serviceaccount.Verified) {
			if v.User == "" {
				return
			}
			outcome := audit.OutcomeFailure
			if v.Denial != auditlog.NoMappingDenial {
				outcome = audit.OutcomeDenied
			}
			r.record(req, auditlog.RetireRecord{User: v.User, Outcome: outcome, Unmapped: v.Denial, MappingStatus: v.LookupStatus})
		}, what)
		if !ok {
			return
		}
		in, err := parse(req, false)
		if err == nil && in.claimant == nil {
			err = status.BadRequest(CauseInvalidRequestBody, errors.New(`the body must carry "claimant": the identity that held the username`))
		}
		rec := auditlog.RetireRecord{Caller: caller, Principal: serviceaccount.Principal(caller), Namespace: r.peopleNamespace, Username: in.username, Cause: in.cause}
		if !allowedToRetire(caller) {
			rec.Outcome, rec.Why = audit.OutcomeDenied, auditlog.RetireNotAllowed
			r.record(req, rec)
			failRequest(wri, req, status.Refused(CauseUsernameRetireNotAllowed,
				errors.New("the caller's ServiceAccount mapping doesn't set spec.usernameRetire.allowed")), what+" refused")
			return
		}
		if err != nil {
			rec.Outcome, rec.Why = audit.OutcomeDenied, auditlog.RetireInvalidRequest
			r.record(req, rec)
			failRequest(wri, req, err, what+" request refused")
			return
		}
		var res sessions.RetireResult
		o, err := r.options(*log)
		if in.username == caller.Name {
			err = sessions.ErrNotAPerson // the caller's own name: a service's, and the record couldn't say who is affected
		}
		if err == nil {
			res, err = sessions.Retire(req.Context(), o, sessions.RetireRequest{Username: in.username, Claimant: *in.claimant, Longest: r.longest})
		}
		rec.UID, rec.Claim, rec.Counted, rec.Removed, rec.Remaining = res.UID, res.Claim, res.Retired, res.SecretsRemoved, res.SecretsRemaining
		if err != nil {
			answer, why := retireError(err)
			rec.Outcome, rec.StatusCode = audit.OutcomeFailure, answer.Code
			if why != "" {
				rec.Outcome, rec.Why, rec.StatusCode = audit.OutcomeDenied, why, 0
			}
			r.record(req, rec)
			failRequest(wri, req, answer, what+" refused or failed")
			return
		}
		rec.Outcome, rec.StatusCode = audit.OutcomeSuccess, http.StatusOK
		rec.NoChange, rec.NoClaim = !res.Changed, res.NoAccount
		r.record(req, rec)
		// No identity in the log line: the audit record carries it.
		log.Info().Bool("changed", res.Changed).Int("removed", res.SecretsRemoved).Msg(what + " done")
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(wri).Encode(RetireResponse{Retired: true})
	}
}

// retireError is sessions.Retire's error as an answer, and the reason of its
// record, "" for a failure. One that stopped after a write is a failure to
// repeat, whatever stopped it.
func retireError(err error) (status.CauseError, auditlog.RetireDenial) {
	refuse := func(cause status.CauseType, why auditlog.RetireDenial, msg string) (status.CauseError, auditlog.RetireDenial) {
		return status.CauseError{Code: http.StatusConflict, Cause: cause, Err: errors.New(msg)}, why
	}
	switch {
	case errors.Is(err, sessions.ErrPartial):
	case errors.Is(err, sessions.ErrNotAPerson):
		return refuse(CauseNotAPerson, auditlog.RetireNotAPerson, "the username is not a person's")
	case errors.Is(err, sessions.ErrNameClaimed):
		return refuse(CauseNameClaimed, auditlog.RetireClaimantMismatch, "the username is claimed by another identity")
	case errors.Is(err, sessions.ErrNoIdentity):
		return refuse(CauseIdentityUnknown, auditlog.RetireIdentityUnknown, "a stored sign-in of the username doesn't say whose it is")
	case errors.Is(err, sessions.ErrPeopleNamespaceNotSet):
		return refuse(CausePeopleNamespaceNotSet, "", "people.namespace is not set: there is nowhere to keep the name")
	case errors.Is(err, sessions.ErrNotBlocked):
		return refuse(CauseNotBlocked, auditlog.RetireNotBlocked, "the person is not blocked: block them with POST /sessions/end first")
	case errors.Is(err, sessions.ErrNotEndedYet):
		a, why := refuse(CauseNotEndedYet, auditlog.RetireNotEnded, "what was issued to the person may still be valid")
		var until *sessions.NotEndedError
		if errors.As(err, &until) {
			a.NotBefore = until.NotBefore
		}
		return a, why
	}
	return status.CauseError{Code: http.StatusServiceUnavailable, Cause: CauseUsernameRetireFailed,
		Err: errors.New("the request couldn't be completed: repeat it"), Private: err}, ""
}
