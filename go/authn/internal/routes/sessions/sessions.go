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

	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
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

// maxCause bounds the free text a caller gives as the reason.
const maxCause = 200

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
	CauseSessionEndFailed      status.CauseType = "SessionEndFailed"             // 503
)

// EndResponse is the 200 answer of an end.
type EndResponse struct {
	Ended   bool `json:"ended"`
	Blocked bool `json:"blocked"`
	Held    bool `json:"held"`
}

// UnblockResponse is the 200 answer of an unblock.
type UnblockResponse struct {
	Changed bool `json:"changed"`
}

// Options configure the routes.
type Options struct {
	// Audience the caller's projected ServiceAccount token must carry.
	Audience string
	Naming   storage.Naming
	// People is the Person store; nil when people.namespace is empty.
	People people.Store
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
	Cause    string        `json:"cause"`
}

// request is a parsed body.
type request struct {
	username string
	claimant *sessions.Claimant
	block    bool
	before   time.Time
	cause    string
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
		return out, status.BadRequest(CauseInvalidRequestBody, fmt.Errorf("the body is not the JSON this call reads: %w", err))
	}
	if b.Username == nil || *b.Username == "" {
		return out, status.BadRequest(CauseMissingUsername, errors.New(`the body must carry "username"`))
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
	if len(b.Cause) > maxCause {
		return out, status.BadRequest(CauseInvalidRequestBody, fmt.Errorf(`"cause" is at most %d characters`, maxCause))
	}
	out.cause = b.Cause
	if end {
		if b.Block == nil {
			return out, status.BadRequest(CauseMissingBlock, errors.New(`the body must carry "block": true or false`))
		}
		out.block = *b.Block
		if b.Before != nil {
			t, err := time.Parse(time.RFC3339, *b.Before)
			if err != nil {
				return out, status.BadRequest(CauseInvalidRequestBody, errors.New(`"before" must be an RFC 3339 time`))
			}
			out.before = t
		}
	} else if b.Block != nil || b.Before != nil {
		return out, status.BadRequest(CauseInvalidRequestBody, errors.New(`an unblock takes "username", "claimant" and "cause" only`))
	}
	return out, nil
}

func (r *route) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context())
		what := "session unblock"
		if r.end {
			what = "session end"
		}
		caller, ok := authenticateCaller(wri, req, r.rc, r.opts.Audience, func(serviceaccount.Verified) {}, what)
		if !ok {
			return
		}
		if !allowed(caller) {
			failRequest(wri, req, status.Refused(CauseSessionEndNotAllowed,
				errors.New("the caller's ServiceAccount mapping doesn't set spec.sessionEnd.allowed")), what+" refused")
			return
		}
		in, err := parse(req, r.end)
		if err != nil {
			failRequest(wri, req, err, what+" request refused")
			return
		}
		o, err := r.options(*log)
		if err != nil {
			failRequest(wri, req, failed(err), what+" failed")
			return
		}
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		if r.end {
			res, err := sessions.End(req.Context(), o, sessions.EndRequest{Username: in.username, Claimant: in.claimant, Block: in.block, Before: in.before})
			if err != nil {
				failRequest(wri, req, cause(err), what+" refused or failed")
				return
			}
			log.Info().Bool("ended", res.Ended).Bool("blocked", res.Blocked).Int("removed", res.CredentialsRemoved).Msg(what + " done")
			_ = json.NewEncoder(wri).Encode(EndResponse{Ended: res.Ended, Blocked: res.Blocked, Held: res.Held})
			return
		}
		changed, err := sessions.Unblock(req.Context(), o, sessions.UnblockRequest{Username: in.username, Claimant: in.claimant})
		if err != nil {
			failRequest(wri, req, cause(err), what+" refused or failed")
			return
		}
		log.Info().Bool("changed", changed).Msg(what + " done")
		_ = json.NewEncoder(wri).Encode(UnblockResponse{Changed: changed})
	}
}

func (r *route) options(log zerolog.Logger) (sessions.Options, error) {
	o := sessions.Options{Client: r.opts.Client, Namespace: r.opts.Namespace, Naming: r.opts.Naming, People: r.opts.People, Log: log, Now: r.opts.Now}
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
	case errors.Is(err, sessions.ErrBeforeTooFar):
		return status.BadRequest(CauseBeforeTooFar, errors.New(`"before" is more than a minute in the future`))
	}
	return failed(err)
}
