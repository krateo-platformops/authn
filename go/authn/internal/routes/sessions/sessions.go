// Package sessions serves POST /sessions/end and POST /sessions/unblock, on
// the internal listener (authn#260): a service that opted in
// (spec.sessionEnd.allowed on its ServiceAccount mapping) ends a person's
// sign-in, blocks the person, and lifts the block. The work is
// internal/sessions'.
package sessions

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/krateo-platformops/audit"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/sessions"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// The paths, on the internal listener.
const (
	EndPath     = "/sessions/end"
	UnblockPath = "/sessions/unblock"
)

const maxBody = 4 << 10

// maxUsername bounds the username: no longer one is a name authn issues, and
// what the caller sent is recorded.
const maxUsername = 253

// maxCauseField bounds each field of the object a caller names as the cause.
const maxCauseField = 253

// Causes of a refused or failed call besides the caller's (the contract with
// the caller, docs/api.md).
const (
	CauseInvalidRequestBody                     = status.CauseInvalidRequestBody // 400
	CauseMissingUsername       status.CauseType = "MissingUsername"              // 400
	CauseMissingBlock          status.CauseType = "MissingBlock"                 // 400: "block" is required
	CauseBeforeTooFar          status.CauseType = "BeforeTooFar"                 // 400
	CauseSessionEndNotAllowed  status.CauseType = "SessionEndNotAllowed"         // 403
	CauseNotAPerson            status.CauseType = "NotAPerson"                   // 409
	CauseNameClaimed           status.CauseType = "NameClaimed"                  // 409
	CausePeopleNamespaceNotSet status.CauseType = "PeopleNamespaceNotSet"        // 409
	CauseNameRetired           status.CauseType = "NameRetired"                  // 409: unblock, the username is retired
	CauseBlockedListFull       status.CauseType = "BlockedListFull"              // 507
	CauseSessionEndFailed      status.CauseType = "SessionEndFailed"             // 503
)

// EndResponse is the 200 answer of an end.
type EndResponse struct {
	Ended   bool `json:"ended"`
	Blocked bool `json:"blocked"`
	Held    bool `json:"held"`
	// AlreadyBlocked is whether the person was blocked before this call; only on
	// the answer to a request with "block": true. It doesn't say who blocked.
	AlreadyBlocked *bool `json:"alreadyBlocked,omitempty"`
}

// UnblockResponse is the 200 answer of an unblock.
type UnblockResponse struct {
	Changed bool `json:"changed"`
}

// Options configure the routes.
type Options struct {
	// Audience the caller's projected ServiceAccount token must carry.
	Audience string
	// MappingIndex finds the caller's mapping without a list; nil lists them.
	MappingIndex *resolvers.MappingIndex
	Naming       storage.Naming
	// Audit records every decision about a verified caller; nil records none.
	Audit *auditlog.Recorder
	// People is the Person store; nil when people.namespace is empty.
	People people.Store
	// BlockedList is the list of blocked people; nil when it is off.
	BlockedList *people.BlockedList
	// Owners reads whose a username without a session Secret is; nil when
	// people.keepOwner is off.
	Owners storage.OwnerReader
	// Client and Namespace are the Secrets' (the cluster's and the operator
	// namespace when empty), for tests.
	Client    kubernetes.Interface
	Namespace string
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// EndRoute returns POST /sessions/end.
func EndRoute(rc *rest.Config, opts Options) routes.Route {
	return &route{rc: rc, opts: opts, path: EndPath, name: "sessions.end", end: true}
}

// UnblockRoute returns POST /sessions/unblock.
func UnblockRoute(rc *rest.Config, opts Options) routes.Route {
	return &route{rc: rc, opts: opts, path: UnblockPath, name: "sessions.unblock"}
}

type route struct {
	rc   *rest.Config
	opts Options
	path string
	name string
	end  bool
}

func (r *route) Name() string    { return r.name }
func (r *route) Pattern() string { return r.path }
func (r *route) Method() string  { return http.MethodPost }

func allowed(m *sav1alpha1.ServiceAccount) bool {
	return m != nil && m.Spec.SessionEnd != nil && m.Spec.SessionEnd.Allowed
}

type claimantBody struct {
	Strategy string `json:"strategy"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
}

type requestBody struct {
	Username *string       `json:"username"`
	Claimant *claimantBody `json:"claimant"`
	Block    *bool         `json:"block"`
	Before   *string       `json:"before"`
	Cause    *causeBody    `json:"cause"`
}

// causeBody is the object the caller says caused the call: recorded as the
// caller's statement, not verified, and nothing is decided from it.
type causeBody struct {
	Group      string `json:"group"`
	Version    string `json:"version"`
	Resource   string `json:"resource"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
}

func (c *causeBody) ref() (audit.CauseRef, error) {
	for _, v := range []string{c.Group, c.Version, c.Resource, c.Namespace, c.Name, c.UID} {
		if len(v) > maxCauseField {
			return audit.CauseRef{}, fmt.Errorf(`each field of "cause" is at most %d characters`, maxCauseField)
		}
	}
	if c.Resource == "" || c.Name == "" || c.Generation < 0 {
		return audit.CauseRef{}, errors.New(`"cause" must name an object: "resource" and "name", and "group", "version", "namespace", "uid" and "generation" if it has them`)
	}
	return audit.CauseRef{Group: c.Group, Version: c.Version, Resource: c.Resource, Namespace: c.Namespace, Name: c.Name, UID: c.UID, Generation: c.Generation}, nil
}

// request is a parsed body.
type request struct {
	username string
	claimant *sessions.Claimant
	block    bool
	before   time.Time
	cause    audit.CauseRef
}

func parse(req *http.Request, end bool) (request, error) {
	var out request
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return out, status.BadRequest(CauseInvalidRequestBody, errors.New("the body must be a JSON object of at most 4 KiB"))
	}
	var b requestBody
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		// Not the decoder's error: it repeats a piece of the body, and the error
		// is logged.
		return out, status.BadRequest(CauseInvalidRequestBody, errors.New("the body is not the JSON object this call reads, or has a field it doesn't know"))
	}
	if b.Username == nil || *b.Username == "" {
		return out, status.BadRequest(CauseMissingUsername, errors.New(`the body must carry "username"`))
	}
	if len(*b.Username) > maxUsername {
		return out, status.BadRequest(CauseInvalidRequestBody, fmt.Errorf(`"username" is at most %d characters`, maxUsername))
	}
	out.username = *b.Username
	if b.Claimant != nil {
		s := storage.Strategy(b.Claimant.Strategy)
		// basic too, unlike a reservation's claimant: a local account can share its
		// name with a person of an identity provider, and the caller means one.
		if b.Claimant.Issuer == "" || b.Claimant.Subject == "" || !(kubeconfig.Reservable(s) || s == storage.StrategyBasic) {
			return out, status.BadRequest(CauseInvalidRequestBody,
				errors.New(`the "claimant" must carry "strategy" (oidc, ldap, oauth or basic), "issuer" and "subject"`))
		}
		out.claimant = &sessions.Claimant{Strategy: s, Issuer: b.Claimant.Issuer, Subject: b.Claimant.Subject}
	}
	if b.Cause != nil {
		if out.cause, err = b.Cause.ref(); err != nil {
			return out, status.BadRequest(CauseInvalidRequestBody, err)
		}
	}
	if end {
		if b.Block == nil {
			return out, status.BadRequest(CauseMissingBlock, errors.New(`the body must carry "block": true or false`))
		}
		out.block = *b.Block
		if !out.block && out.claimant == nil {
			// Without a block nothing else says whose sign-in is meant, and a
			// name can have passed to another identity.
			return out, status.BadRequest(CauseInvalidRequestBody, errors.New(`"claimant" is required with "block": false`))
		}
		if b.Before != nil {
			t, err := time.Parse(time.RFC3339, *b.Before)
			if err != nil {
				return out, status.BadRequest(CauseInvalidRequestBody, errors.New(`"before" must be an RFC 3339 time`))
			}
			out.before = t
		}
	} else if b.Block != nil || b.Before != nil {
		return out, status.BadRequest(CauseInvalidRequestBody, errors.New(`this call takes "username", "claimant" and "cause" only`))
	}
	return out, nil
}

func (r *route) Handler() http.HandlerFunc {
	what, action := "session unblock", auditlog.ActionSessionUnblock
	if r.end {
		what, action = "session end", auditlog.ActionSessionEnd
	}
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
			r.opts.Audit.SessionUnmapped(req, action, v.User, outcome, v.Denial, v.LookupStatus)
		}, what)
		if !ok {
			return
		}
		// Every decision about a mapped caller is one record.
		record := func(rec auditlog.SessionRecord) {
			r.opts.Audit.Session(req, action, caller, serviceaccount.Principal(caller), rec)
		}
		// What can be read is on the record of a refusal too.
		in, err := parse(req, r.end)
		if !allowed(caller) {
			record(auditlog.SessionRecord{Username: in.username, Outcome: audit.OutcomeDenied, Why: auditlog.SessionEndNotAllowed, Cause: in.cause})
			failRequest(wri, req, status.Refused(CauseSessionEndNotAllowed,
				errors.New("the caller's ServiceAccount mapping doesn't set spec.sessionEnd.allowed")), what+" refused")
			return
		}
		if err != nil {
			record(auditlog.SessionRecord{Username: in.username, Outcome: audit.OutcomeDenied, Why: auditlog.SessionInvalidRequest, Cause: in.cause})
			failRequest(wri, req, err, what+" request refused")
			return
		}
		var res result
		o, err := r.options(*log)
		if err == nil {
			res, err = r.do(req, o, in)
		}
		rec := res.record
		rec.Username, rec.Cause = in.username, in.cause
		if err != nil {
			answer := cause(err)
			rec.Outcome, rec.StatusCode = audit.OutcomeFailure, status.FromError(answer).Code
			if why := denial(err); why != auditlog.NoSessionDenial {
				rec = auditlog.SessionRecord{Username: in.username, Outcome: audit.OutcomeDenied, Why: why, Cause: in.cause}
			}
			record(rec)
			failRequest(wri, req, answer, what+" refused or failed")
			return
		}
		rec.Outcome, rec.StatusCode = audit.OutcomeSuccess, http.StatusOK
		record(rec)
		// No identity in the log line: the audit record carries it.
		log.Info().Bool("blocked", rec.Blocked).Int("removed", rec.Removed).Bool("changed", rec.Changed).Msg(what + " done")
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(wri).Encode(res.answer)
	}
}

// result is what a call did: its answer, and what its audit record says of it.
type result struct {
	answer any
	record auditlog.SessionRecord
}

func (r *route) do(req *http.Request, o sessions.Options, in request) (result, error) {
	if !r.end {
		res, err := sessions.Unblock(req.Context(), o, sessions.UnblockRequest{Username: in.username, Claimant: in.claimant})
		return result{
			answer: UnblockResponse{Changed: res.Changed},
			record: auditlog.SessionRecord{Changed: res.Changed, Claim: res.Claim},
		}, err
	}
	res, err := sessions.End(req.Context(), o, sessions.EndRequest{Username: in.username, Claimant: in.claimant, Block: in.block, Before: in.before})
	answer := EndResponse{Ended: res.Ended, Blocked: res.Blocked, Held: res.Held}
	if in.block {
		answer.AlreadyBlocked = &res.AlreadyBlocked
	}
	return result{
		answer: answer,
		record: auditlog.SessionRecord{Blocked: res.Blocked, Claim: res.Claim, IssuedBefore: res.IssuedBefore,
			Counted: err == nil || errors.Is(err, sessions.ErrPartial), Removed: res.CredentialsRemoved, Remaining: res.CredentialsRemaining},
	}, err
}

// denial is the reason of an error that is a refusal of the request, "" for a
// failure: a missing people.namespace is one, the request was fine.
func denial(err error) auditlog.SessionDenial {
	switch {
	case errors.Is(err, sessions.ErrNameClaimed):
		return auditlog.SessionNameClaimed
	case errors.Is(err, sessions.ErrNotAPerson), errors.Is(err, sessions.ErrBeforeTooFar), errors.Is(err, sessions.ErrRetired):
		return auditlog.SessionInvalidRequest
	}
	return auditlog.NoSessionDenial
}

func (r *route) options(log zerolog.Logger) (sessions.Options, error) {
	o := sessions.Options{Client: r.opts.Client, Namespace: r.opts.Namespace, Naming: r.opts.Naming, People: r.opts.People, BlockedList: r.opts.BlockedList, Owners: r.opts.Owners, Log: log, Now: r.opts.Now}
	if o.Client == nil {
		cli, err := kubernetes.NewForConfig(r.rc)
		if err != nil {
			return o, kerr.Wrap("building the Secret client", err)
		}
		o.Client = cli
	}
	if o.Namespace == "" {
		ns, err := util.GetOperatorNamespace()
		if err != nil {
			return o, fmt.Errorf("unable to resolve service namespace: %w", err)
		}
		o.Namespace = ns
	}
	return o, nil
}

func failed(err error) status.CauseError {
	return status.CauseError{Code: http.StatusServiceUnavailable, Cause: CauseSessionEndFailed, Err: errors.New("the request couldn't be completed: repeat it"), Private: err}
}

// cause maps what the operation returned to the answer.
func cause(err error) error {
	switch {
	case errors.Is(err, sessions.ErrNotAPerson):
		return status.CauseError{Code: http.StatusConflict, Cause: CauseNotAPerson, Err: errors.New("the username is not a person's")}
	case errors.Is(err, sessions.ErrNameClaimed):
		return status.CauseError{Code: http.StatusConflict, Cause: CauseNameClaimed, Err: errors.New("the username is claimed by another identity")}
	case errors.Is(err, sessions.ErrPeopleNamespaceNotSet):
		return status.CauseError{Code: http.StatusConflict, Cause: CausePeopleNamespaceNotSet,
			Err: errors.New("people.namespace is not set and the person has no Secret to carry the block")}
	case errors.Is(err, sessions.ErrRetired):
		return status.CauseError{Code: http.StatusConflict, Cause: CauseNameRetired, Err: errors.New("the username is retired: it isn't unblocked")}
	case errors.Is(err, people.ErrListFull):
		// Not the 503: a repeat doesn't help until somebody is unblocked.
		return status.CauseError{Code: http.StatusInsufficientStorage, Cause: CauseBlockedListFull,
			Err: errors.New("the person is blocked, but the list of blocked people is full"), Private: err}
	case errors.Is(err, sessions.ErrBeforeTooFar):
		return status.BadRequest(CauseBeforeTooFar, errors.New(`"before" is more than a minute in the future`))
	}
	return failed(err)
}
