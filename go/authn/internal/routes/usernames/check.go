// Package usernames serves POST /usernames/check: whether a username could
// be given to a new identity, for an in-cluster service that opted in (an
// access-request controller). It runs the sign-in name guard's reads and
// issues nothing.
//
// It is served on authn's INTERNAL listener only, never on the public one:
// whether a name is held is decided in-cluster, never on a public surface, so
// nobody can enumerate who exists (docs/behavior.md).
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
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
)

// Path is the route's path, on the internal listener.
const Path = "/usernames/check"

// maxBody bounds the request body: one username.
const maxBody = 4 << 10

// Causes of a failed check besides the caller's, which are
// /serviceaccount/login's (serviceaccount.Cause*).
const (
	CauseInvalidRequestBody                       = status.CauseInvalidRequestBody // 400
	CauseMissingUsername         status.CauseType = "MissingUsername"              // 400
	CauseUsernameCheckNotAllowed status.CauseType = "UsernameCheckNotAllowed"      // 403
	CauseUsernameCheckFailed     status.CauseType = "UsernameCheckFailed"          // 503
)

// Request is the body of POST /usernames/check.
type Request struct {
	// Username is the name to check. It must be present; an empty one is
	// checked, and is invalid.
	Username *string `json:"username"`
	// Claimant, when set, is the identity the caller expects to hold the
	// name: when the name is claimed, the answer says whether the claim is
	// this identity's (ClaimedBy), without naming anyone (Diego,
	// 2026-11-12). An access-request controller sends the identity it created.
	Claimant *Claimant `json:"claimant,omitempty"`
}

// Claimant is an identity as authn's claim names it: the login strategy, its
// issuer and the identity's stable id there. For a Keycloak user that is
// strategy "oidc", the realm's issuer exactly as in its ID tokens, and the
// user's id (the token's sub).
type Claimant struct {
	Strategy string `json:"strategy"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
}

// claimantStrategies are the strategies a claimant can name: those whose
// logins record a claim.
var claimantStrategies = map[storage.Strategy]bool{
	storage.StrategyBasic: true, storage.StrategyLDAP: true, storage.StrategyOAuth: true,
	storage.StrategyOIDC: true, storage.StrategyServiceAccount: true,
}

// claim is c's claim (storage.EncodeClaim), or the refusal of a claimant
// that can't name an identity.
func (c *Claimant) claim() (string, error) {
	if c.Strategy == "" || c.Issuer == "" || c.Subject == "" {
		return "", errors.New(`a "claimant" must carry "strategy", "issuer" and "subject"`)
	}
	if !claimantStrategies[storage.Strategy(c.Strategy)] {
		return "", errors.New(`a "claimant"'s "strategy" must be one of basic, ldap, oauth, oidc, serviceaccount`)
	}
	return storage.EncodeClaim(storage.Strategy(c.Strategy), c.Issuer, c.Subject), nil
}

// Response is the 200 answer.
type Response struct {
	Available bool `json:"available"`
	// Reason is why the name is unavailable, one of kubeconfig.Unavailables;
	// omitted when it is available.
	Reason kubeconfig.Unavailable `json:"reason,omitempty"`
	// ClaimedBy is whether the name's claim is the request's Claimant's: "you"
	// or "another". Only when the request carried a claimant and the reason is
	// name_claimed; omitted otherwise.
	ClaimedBy kubeconfig.ClaimedBy `json:"claimedBy,omitempty"`
	// SignedIn is whether that identity has signed in under the name (true), or
	// only holds a reservation of it (false: written, never used). Only with
	// claimedBy "you", and then always present, false included; absent for
	// another's name and for a request with no claimant. A claim alone doesn't
	// mean signed in.
	SignedIn *bool `json:"signedIn,omitempty"`
	// Retired is whether the username is retired: nobody gets it, whatever
	// claimant the request carries. Omitted when it isn't.
	Retired bool `json:"retired,omitempty"`
}

// Options configures the route.
type Options struct {
	// Audience the caller's projected ServiceAccount token must carry.
	Audience string
	// MappingIndex finds the caller's mapping without a list; nil lists them.
	MappingIndex *resolvers.MappingIndex
	// Lookup answers the name guard's questions; nil uses the cluster's.
	Lookup kubeconfig.NameLookup
	// Naming is how session Secrets are named (storage.Naming), as the
	// sign-in's name guard reads them; the zero value is the legacy naming.
	Naming storage.Naming
	// RefusedNames is the installation's rule about names nobody holds
	// (usernames.refusedPrefixes, usernames.refusedParts), as the sign-in's.
	RefusedNames kubeconfig.RefusedNames
	// Audit records every decision about a caller the TokenReview verified
	// (AUDIT-4, authn.username.check). Nil records nothing.
	Audit *auditlog.Recorder
	// Store creates and deletes reservations (POST /usernames/reserve and
	// /usernames/release); nil uses the cluster's.
	Store kubeconfig.ReservationStore
	// Now is the clock a reservation is stamped with; nil is time.Now.
	Now func() time.Time
	// People writes the Person object of a reserved name and deletes that of a
	// released one (a Reserved object only); nil writes none. Only a release whose
	// object holds the name fails with it (people.keepOwner).
	People PersonRecorder
	// Owners reads whose a username is from its Person object, for the cluster's
	// Lookup; nil when people.keepOwner is off.
	Owners storage.OwnerReader
	// Persons says what the Person object says of a username; nil (no
	// people.namespace): nothing.
	Persons PersonReader
}

// PersonReader reads whether a username is blocked, and retired
// (internal/people.Blocker). A read that fails is an error: it can't tell.
type PersonReader interface {
	State(ctx context.Context, username string) (blocked, retired bool, err error)
}

// PersonRecorder is what a reserve and a release do to the Person object
// (internal/people.Recorder). claim is the identity's that the name was reserved
// for. An error of Released means that the object still holds the name.
type PersonRecorder interface {
	Reserved(ctx context.Context, username, claim string)
	Released(ctx context.Context, username, claim string) error
}

// Route returns POST /usernames/check.
func Route(rc *rest.Config, opts Options) routes.Route {
	return &route{rc: rc, opts: opts}
}

type route struct {
	rc   *rest.Config
	opts Options
}

func (r *route) Name() string    { return "usernames.check" }
func (r *route) Pattern() string { return Path }
func (r *route) Method() string  { return http.MethodPost }

func (r *route) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context())
		fail := func(err error, msg string) {
			status.LogFailure(*log, err).Msg(msg)
			encode.Failure(wri, status.FromError(err))
		}

		caller, ok := authenticateCaller(wri, req, r.rc, r.opts.MappingIndex, r.opts.Audience, func(v serviceaccount.Verified) {
			serviceaccount.RecordUnmapped(r.opts.Audit, req, auditlog.ActionUsernameCheck, v)
		}, "username check")
		if !ok {
			return
		}
		principal := serviceaccount.Principal(caller)
		record := func(outcome, result string, why auditlog.CheckDenial, code int) {
			r.opts.Audit.UsernameCheck(req, caller, principal, outcome, result, why, code)
		}
		if !allowed(caller) {
			record(audit.OutcomeDenied, "", auditlog.CheckNotAllowed, 0)
			fail(status.Refused(CauseUsernameCheckNotAllowed,
				errors.New("the caller's ServiceAccount mapping doesn't set spec.usernameCheck.allowed")),
				"username check refused")
			return
		}

		username, expected, err := readRequest(req)
		if err != nil {
			record(audit.OutcomeDenied, "", auditlog.CheckInvalidRequest, 0)
			fail(err, "username check request refused")
			return
		}

		lookup := r.opts.Lookup
		if lookup == nil {
			if lookup, err = kubeconfig.NewNameLookup(r.rc, r.opts.Owners); err != nil {
				record(audit.OutcomeFailure, "", auditlog.NoCheckDenial, 0)
				fail(checkFailed(kerr.Wrap("building the name lookup", err)), "username check failed")
				return
			}
		}
		found, retired, err := r.opts.check(req.Context(), lookup, username, expected)
		why, claimedBy := found.Unavailable, found.ClaimedBy
		if err != nil {
			// Fail closed: the caller can't know, so it treats the name as
			// unavailable and retries.
			record(audit.OutcomeFailure, "", auditlog.NoCheckDenial, answeredCode(err))
			// kerr keeps only the error's identity-free class, whatever the
			// lookup wrote: no log line carries the name asked about.
			fail(checkFailed(kerr.Wrap("checking the username", err)), "username check failed")
			return
		}
		record(audit.OutcomeSuccess, checkResult(why, claimedBy), auditlog.NoCheckDenial, 0)

		// No identity in the log line, the caller's or the name's. The audit
		// record says who asked, never which name.
		log.Info().Bool("available", why == "").Str("reason", string(why)).Msg("username checked")
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(wri).Encode(Response{Available: why == "", Reason: why, ClaimedBy: claimedBy, SignedIn: found.SignedIn, Retired: retired})
	}
}

// check is kubeconfig.CheckUsernameDetail with what the Person object says
// (taken): a name taken by that is answered as one that another identity holds.
func (o Options) check(ctx context.Context, lookup kubeconfig.NameLookup, username, expected string) (kubeconfig.NameCheck, bool, error) {
	found, err := kubeconfig.CheckUsernameDetail(ctx, lookup, o.Naming, o.RefusedNames, username, expected)
	if err != nil {
		return found, false, err
	}
	taken, retired, err := o.taken(ctx, username, found)
	if err != nil {
		return kubeconfig.NameCheck{}, false, err
	}
	if taken {
		found = kubeconfig.NameCheck{Unavailable: kubeconfig.UnavailableClaimed}
		if expected != "" {
			found.ClaimedBy = kubeconfig.ClaimedByAnother
		}
	}
	return found, retired, nil
}

// taken is whether username is taken by what its Person object says: retired, or
// blocked while no Secret (found) says whose it is. Ask it after the Secrets were
// read: a retire writes the object before it deletes them.
func (o Options) taken(ctx context.Context, username string, found kubeconfig.NameCheck) (taken, retired bool, err error) {
	if o.Persons == nil || username == "" {
		return false, false, nil
	}
	blocked, retired, err := o.Persons.State(ctx, username)
	free := found.Unavailable == "" || found.Unavailable == kubeconfig.UnavailableBound
	return retired || blocked && free, retired, err
}

// checkFailed is a check authn could not complete (503): fail closed, the
// caller treats the name as unavailable and retries.
func checkFailed(err error) status.CauseError {
	return status.CauseError{Code: http.StatusServiceUnavailable, Cause: CauseUsernameCheckFailed, Err: err}
}

// checkResults is each check answer's krateo.audit.check_result, the closed
// set audit declares for authn.username.check: "" (available) and every
// kubeconfig.Unavailables value. TestEveryAnswerHasACheckResult pins it.
var checkResults = map[kubeconfig.Unavailable]string{
	"":                                audit.CheckResultAvailable,
	kubeconfig.UnavailableInvalid:     audit.CheckResultInvalid,
	kubeconfig.UnavailableReserved:    audit.CheckResultReserved,
	kubeconfig.UnavailableClaimed:     audit.CheckResultNameClaimed,
	kubeconfig.UnavailableHeldLegacy:  audit.CheckResultNameHeldLegacy,
	kubeconfig.UnavailableProvisioned: audit.CheckResultNameProvisioned,
	kubeconfig.UnavailableBound:       audit.CheckResultNameBound,
}

// claimedResults is a claimed name's check_result when the request named the
// identity it expects (audit v0.14.0): whether the claim is that identity's.
// A request with no claimant gets name_claimed, as before.
var claimedResults = map[kubeconfig.ClaimedBy]string{
	kubeconfig.ClaimedByYou:     audit.CheckResultNameClaimedByClaimant,
	kubeconfig.ClaimedByAnother: audit.CheckResultNameClaimedByAnother,
}

// checkResult is the answer's check_result: why's, or, for a claimed name
// compared with a claimant, whose claim it is. It is "" for an answer audit
// doesn't declare (which TestEveryAnswerHasACheckResult keeps from existing):
// a record then carries none rather than one Check would refuse.
func checkResult(why kubeconfig.Unavailable, claimedBy kubeconfig.ClaimedBy) string {
	if why == kubeconfig.UnavailableClaimed && claimedBy != "" {
		return claimedResults[claimedBy]
	}
	return checkResults[why]
}

// answeredCode is the apiserver's status code when it answered the failed
// lookup, 0 when nothing answered (a timeout, a refused connection): only an
// authority's answer is a record's status code.
func answeredCode(err error) int {
	var answered apierrors.APIStatus
	if errors.As(err, &answered) {
		return int(answered.Status().Code)
	}
	return 0
}

// allowed reports whether the caller's mapping opted in to the check.
func allowed(m *sav1alpha1.ServiceAccount) bool {
	return m != nil && m.Spec.UsernameCheck != nil && m.Spec.UsernameCheck.Allowed
}

// readRequest reads the request's username and, when it carries a claimant,
// that claimant's claim ("" for none): a JSON body with the username present,
// possibly empty, and a claimant that names an identity.
func readRequest(req *http.Request) (string, string, error) {
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return "", "", status.BadRequest(CauseInvalidRequestBody, errors.New("the body must be a JSON object of at most 4 KiB"))
	}
	var r Request
	if err := json.Unmarshal(body, &r); err != nil {
		return "", "", status.BadRequest(CauseInvalidRequestBody, fmt.Errorf("the body is not JSON: %w", err))
	}
	if r.Username == nil {
		return "", "", status.BadRequest(CauseMissingUsername, errors.New(`the body must carry "username"`))
	}
	if r.Claimant == nil {
		return *r.Username, "", nil
	}
	expected, err := r.Claimant.claim()
	if err != nil {
		return *r.Username, "", status.BadRequest(CauseInvalidRequestBody, err)
	}
	return *r.Username, expected, nil
}
