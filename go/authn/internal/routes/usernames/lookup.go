package usernames

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// LookupPath is the lookup's path, on the internal listener.
const LookupPath = "/usernames/lookup"

// Causes of a failed lookup besides the caller's.
const (
	CauseUsernameLookupNotAllowed status.CauseType = "UsernameLookupNotAllowed" // 403
	CauseUsernameLookupFailed     status.CauseType = "UsernameLookupFailed"     // 503
	// CauseIssuerUnknown: the identity has no username, and authn signs nobody
	// in from its issuer: more likely the caller's mistake than a person who
	// never signed in.
	CauseIssuerUnknown status.CauseType = "IssuerUnknown" // 400
)

// lookupRetry is a failed lookup's Retry-After.
const lookupRetry = time.Second

// LookupRequest is the body of POST /usernames/lookup.
type LookupRequest struct {
	// Identity is the one asked about, named as a reservation's claimant is.
	Identity *Claimant `json:"identity"`
}

// LookupResponse is the 200 answer.
type LookupResponse struct {
	// Usernames are the identity's, sorted; always present, [] for none.
	Usernames []kubeconfig.IdentityName `json:"usernames"`
	// Complete is false when a Secret that could be the identity's doesn't say
	// whose it is: then an empty Usernames doesn't mean that there are none.
	Complete bool `json:"complete"`
	// Unassigned are the usernames of the Secrets that record no identity and
	// could be this one's; only when there are some.
	Unassigned []string `json:"unassigned,omitempty"`
}

// LookupOptions configures the route.
type LookupOptions struct {
	// Audience the caller's projected ServiceAccount token must carry.
	Audience string
	// MappingIndex finds the caller's mapping without a list; nil lists them.
	MappingIndex *resolvers.MappingIndex
	// Client reads the session Secrets; nil is built from the rest config.
	Client kubernetes.Interface
	// Owners reads the Person objects' owners; nil when people.keepOwner is off.
	Owners storage.OwnersReader
	// Configured reports whether authn signs people in from an issuer; nil reads
	// the configs (resolvers.IssuerResolver).
	Configured func(ctx context.Context, strategy storage.Strategy, issuer string) (bool, error)
	// Audit records every decision about a caller the TokenReview verified.
	// Nil records nothing.
	Audit *auditlog.Recorder
}

// LookupRoute returns POST /usernames/lookup: which usernames belong to an
// identity, for an in-cluster service that opted in (spec.usernameLookup,
// authn#279). Served on the internal listener only.
func LookupRoute(rc *rest.Config, opts LookupOptions) routes.Route {
	if opts.Configured == nil {
		opts.Configured = resolvers.NewIssuerResolver(rc).Configured
	}
	return &lookupRoute{rc: rc, opts: opts}
}

type lookupRoute struct {
	rc   *rest.Config
	opts LookupOptions
}

func (r *lookupRoute) Name() string    { return "usernames.lookup" }
func (r *lookupRoute) Pattern() string { return LookupPath }
func (r *lookupRoute) Method() string  { return http.MethodPost }

func (r *lookupRoute) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context())
		caller, ok := authenticateCaller(wri, req, r.rc, r.opts.MappingIndex, r.opts.Audience, func(v serviceaccount.Verified) {
			serviceaccount.RecordUnmapped(r.opts.Audit, req, auditlog.ActionUsernameLookup, v)
		}, "username lookup")
		if !ok {
			return
		}
		rec := auditlog.LookupRecord{Caller: caller, Principal: serviceaccount.Principal(caller)}
		refuse := func(why auditlog.LookupDenial, err error) {
			rec.Outcome, rec.Why = audit.OutcomeDenied, why
			r.opts.Audit.UsernameLookup(req, rec)
			failRequest(wri, req, err, "username lookup refused")
		}
		if l := caller.Spec.UsernameLookup; l == nil || !l.Allowed {
			refuse(auditlog.LookupNotAllowed, status.Refused(CauseUsernameLookupNotAllowed,
				errors.New("the caller's ServiceAccount mapping doesn't set spec.usernameLookup.allowed")))
			return
		}
		who, err := readIdentity(req)
		if err != nil {
			refuse(auditlog.LookupInvalidRequest, err)
			return
		}

		found, err := r.lookup(req.Context(), who)
		known := true
		if err == nil && len(found.Names) == 0 {
			known, err = r.opts.Configured(req.Context(), who.Strategy, who.Issuer)
		}
		if err != nil {
			// Fail closed: never an empty list, which would read as "none".
			rec.Outcome, rec.StatusCode = audit.OutcomeFailure, answeredCode(err)
			r.opts.Audit.UsernameLookup(req, rec)
			failed := status.CauseError{Code: http.StatusServiceUnavailable, Cause: CauseUsernameLookupFailed,
				Err: kerr.Wrap("reading the identity's usernames", err), RetryAfter: lookupRetry}
			status.LogFailure(*log, failed).Msg("username lookup failed")
			encode.Refusal(wri, failed)
			return
		}
		if !known {
			// "No usernames" would read as a person who never signed in.
			refuse(auditlog.LookupInvalidRequest, status.BadRequest(CauseIssuerUnknown,
				errors.New("no username belongs to the identity, and no configuration of its strategy has its issuer")))
			return
		}
		rec.Outcome, rec.Claim, rec.Found = audit.OutcomeSuccess, who.Claim(), len(found.Names)
		r.opts.Audit.UsernameLookup(req, rec)

		// No identity and no name in the log line: the record carries the one asked about.
		log.Info().Int("found", len(found.Names)).Bool("complete", !found.Incomplete).Msg("usernames of an identity read")
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(wri).Encode(LookupResponse{Usernames: found.Names, Complete: !found.Incomplete, Unassigned: found.Unassigned})
	}
}

func (r *lookupRoute) lookup(ctx context.Context, who kubeconfig.Claimant) (kubeconfig.IdentityNames, error) {
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		return kubeconfig.IdentityNames{}, err
	}
	cli := r.opts.Client
	if cli == nil {
		if cli, err = kubernetes.NewForConfig(r.rc); err != nil {
			return kubeconfig.IdentityNames{}, err
		}
	}
	return kubeconfig.NamesOf(ctx, cli, ns, r.opts.Owners, who)
}

// readIdentity reads the identity asked about. One that names no
// identity is refused, never answered with an empty list.
func readIdentity(req *http.Request) (kubeconfig.Claimant, error) {
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return kubeconfig.Claimant{}, status.BadRequest(CauseInvalidRequestBody, errors.New("the body must be a JSON object of at most 4 KiB"))
	}
	var r LookupRequest
	if err := json.Unmarshal(body, &r); err != nil {
		return kubeconfig.Claimant{}, status.BadRequest(CauseInvalidRequestBody, fmt.Errorf("the body is not JSON: %w", err))
	}
	if r.Identity == nil {
		return kubeconfig.Claimant{}, status.BadRequest(CauseInvalidRequestBody, errors.New(`the body must carry "identity"`))
	}
	who, err := r.Identity.who("identity")
	if err != nil {
		return kubeconfig.Claimant{}, status.BadRequest(CauseInvalidRequestBody, err)
	}
	return who, nil
}
