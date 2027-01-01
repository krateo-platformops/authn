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
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
)

// The paths of the reservation routes, on the internal listener.
const (
	ReservePath = "/usernames/reserve"
	ReleasePath = "/usernames/release"
)

// Causes of a reserve or a release (the contract with the caller). A refusal of
// the name is a 409 with the cause of its own, a name that can't be one a 422,
// a caller that isn't opted in a 403.
const (
	CauseUsernameReserveNotAllowed status.CauseType = "UsernameReserveNotAllowed" // 403
	CauseUsernameReserveFailed     status.CauseType = "UsernameReserveFailed"     // 503
	CauseNameInvalid               status.CauseType = "NameInvalid"               // 422: not a name authn issues
	CauseNameReserved              status.CauseType = "NameReserved"              // 409: a reserved name
	CauseNameClaimed               status.CauseType = "NameClaimed"               // 409: another identity's claim
	CauseNameHeldLegacy            status.CauseType = "NameHeldLegacy"            // 409: a pre-claims Secret
	CauseNameProvisioned           status.CauseType = "NameProvisioned"           // 409: an administrator's identity
	CauseNameBound                 status.CauseType = "NameBound"                 // 409: a binding already names it
	CauseNameRetired               status.CauseType = "NameRetired"               // 409: release, the username is retired
	CauseNameInUse                 status.CauseType = "NameInUse"                 // 409: release, the account has signed in
)

// ReserveResponse is the 200 answer of a reserve.
type ReserveResponse struct {
	Reserved bool `json:"reserved"`
	// Changed is whether a reservation was written: false when the same
	// account already held the name, signed in or not.
	Changed bool `json:"changed"`
}

// ReleaseResponse is the 200 answer of a release: false when there was
// nothing of this account's to release, which says nothing about whose the
// name is.
type ReleaseResponse struct {
	Released bool `json:"released"`
}

// refusalCauses are the causes of the name guard's refusals.
var refusalCauses = map[kubeconfig.Refusal]status.CauseType{
	kubeconfig.RefusalReserved:    CauseNameReserved,
	kubeconfig.RefusalClaimed:     CauseNameClaimed,
	kubeconfig.RefusalHeldLegacy:  CauseNameHeldLegacy,
	kubeconfig.RefusalProvisioned: CauseNameProvisioned,
	kubeconfig.RefusalBound:       CauseNameBound,
}

// who is c as an identity from an identity source: all three of its fields, and
// a strategy such a source signs in with. field is what the request calls it.
func (c *Claimant) who(field string) (kubeconfig.Claimant, error) {
	if c.Strategy == "" || c.Issuer == "" || c.Subject == "" {
		return kubeconfig.Claimant{}, fmt.Errorf(`the %q must carry "strategy", "issuer" and "subject"`, field)
	}
	if !kubeconfig.Reservable(storage.Strategy(c.Strategy)) {
		return kubeconfig.Claimant{}, fmt.Errorf(`the %q's "strategy" must be one of oidc, ldap, oauth`, field)
	}
	return kubeconfig.Claimant{Strategy: storage.Strategy(c.Strategy), Issuer: c.Issuer, Subject: c.Subject}, nil
}

// ReserveRoute returns POST /usernames/reserve.
func ReserveRoute(rc *rest.Config, opts Options) routes.Route {
	return &reservation{rc: rc, opts: opts, action: auditlog.ActionUsernameReserve, path: ReservePath, name: "usernames.reserve"}
}

// ReleaseRoute returns POST /usernames/release.
func ReleaseRoute(rc *rest.Config, opts Options) routes.Route {
	return &reservation{rc: rc, opts: opts, action: auditlog.ActionUsernameRelease, path: ReleasePath, name: "usernames.release"}
}

type reservation struct {
	rc     *rest.Config
	opts   Options
	action string
	path   string
	name   string
}

func (r *reservation) Name() string    { return r.name }
func (r *reservation) Pattern() string { return r.path }
func (r *reservation) Method() string  { return http.MethodPost }

func (r *reservation) release() bool { return r.action == auditlog.ActionUsernameRelease }

// allowedToReserve reports whether the caller's mapping opted in to reserving.
func allowedToReserve(m *sav1alpha1.ServiceAccount) bool {
	return m != nil && m.Spec.UsernameReserve != nil && m.Spec.UsernameReserve.Allowed
}

func (r *reservation) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context())
		what := "username reservation"
		if r.release() {
			what = "username release"
		}
		caller, ok := authenticateCaller(wri, req, r.rc, r.opts.MappingIndex, r.opts.Audience, func(v serviceaccount.Verified) {
			if v.User == "" {
				return
			}
			outcome := audit.OutcomeFailure
			if v.Denial != auditlog.NoMappingDenial {
				outcome = audit.OutcomeDenied
			}
			r.opts.Audit.ReservationUnmapped(req, r.action, v.User, outcome, v.Denial, v.LookupStatus)
		}, what)
		if !ok {
			return
		}
		principal := serviceaccount.Principal(caller)
		record := func(username string, who kubeconfig.Claimant, outcome string, res kubeconfig.Reservation, why auditlog.ReservationDenial) {
			r.opts.Audit.UsernameReservation(req, r.action, caller, principal, username, outcome, res, why, claimOf(who))
		}
		if !allowedToReserve(caller) {
			username, who, _ := readReservation(req)
			record(username, who, audit.OutcomeDenied, kubeconfig.Reservation{}, auditlog.ReservationNotAllowed)
			failRequest(wri, req, status.Refused(CauseUsernameReserveNotAllowed,
				errors.New("the caller's ServiceAccount mapping doesn't set spec.usernameReserve.allowed")), what+" refused")
			return
		}
		username, who, err := readReservation(req)
		if err != nil {
			record("", kubeconfig.Claimant{}, audit.OutcomeDenied, kubeconfig.Reservation{}, auditlog.ReservationInvalidRequest)
			failRequest(wri, req, err, what+" request refused")
			return
		}

		lookup, store := r.opts.Lookup, r.opts.Store
		if lookup == nil {
			if lookup, err = kubeconfig.NewNameLookup(r.rc, r.opts.Owners); err != nil {
				record(username, who, audit.OutcomeFailure, kubeconfig.Reservation{}, "")
				failRequest(wri, req, reserveFailed(kerr.Wrap("building the name lookup", err)), what+" failed")
				return
			}
		}
		if store == nil {
			if store, err = kubeconfig.NewReservationStore(r.rc); err != nil {
				record(username, who, audit.OutcomeFailure, kubeconfig.Reservation{}, "")
				failRequest(wri, req, reserveFailed(kerr.Wrap("building the reservation store", err)), what+" failed")
				return
			}
		}
		now := time.Now
		if r.opts.Now != nil {
			now = r.opts.Now
		}

		var res kubeconfig.Reservation
		if r.release() {
			res, err = r.releaseName(req.Context(), lookup, store, username, who)
			if err == nil && (res.Changed || res.Freed) && r.opts.People != nil {
				// The Secret is gone. What is left of the name is its object.
				if err = r.opts.People.Released(req.Context(), username, who.Claim()); err != nil {
					res.StatusCode = 0 // the Secret's
				}
			}
		} else {
			res, err = r.reserveName(req.Context(), lookup, store, *log, username, who, now())
		}
		if err != nil {
			if cause, code, refused := refusalCause(err); refused {
				record(username, who, audit.OutcomeDenied, res, auditlog.ReservationDenialOf(err))
				// No identity in the log line: the audit record carries it.
				failRequest(wri, req, status.CauseError{Code: code, Cause: cause, Err: errors.New("the username can't be " + r.verb() + ": " + string(cause))}, what+" refused")
				return
			}
			if res.StatusCode == 0 {
				res.StatusCode = answeredCode(err)
			}
			record(username, who, audit.OutcomeFailure, res, "")
			failRequest(wri, req, reserveFailed(kerr.Wrap("the "+what, err)), what+" failed")
			return
		}
		record(username, who, audit.OutcomeSuccess, res, "")
		if r.opts.People != nil && !r.release() && res.Held {
			// After the answer is decided: the Secret holds the name, and a failure
			// of this write is logged by the recorder and fails nothing.
			r.opts.People.Reserved(req.Context(), username, who.Claim())
		}
		log.Info().Bool("changed", res.Changed || res.Freed).Msg(what + " done")
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		if r.release() {
			_ = json.NewEncoder(wri).Encode(ReleaseResponse{Released: res.Changed || res.Freed})
		} else {
			_ = json.NewEncoder(wri).Encode(ReserveResponse{Reserved: true, Changed: res.Changed})
		}
	}
}

// errRetired is a release's refusal of a retired username.
var errRetired = errors.New("the username is retired")

// releaseName is kubeconfig.ReleaseUsername for a username that isn't retired.
func (r *reservation) releaseName(ctx context.Context, lookup kubeconfig.NameLookup, store kubeconfig.ReservationStore, username string, who kubeconfig.Claimant) (kubeconfig.Reservation, error) {
	if r.opts.Persons != nil {
		_, retired, err := r.opts.Persons.State(ctx, username)
		if err != nil {
			return kubeconfig.Reservation{}, err
		}
		if retired {
			return kubeconfig.Reservation{}, kubeconfig.Refused(kubeconfig.RefusalClaimed, errRetired)
		}
	}
	return kubeconfig.ReleaseUsername(ctx, lookup, store, r.opts.Naming, username, who)
}

// reserveName is kubeconfig.ReserveUsername for a username that isn't taken by
// what its Person object says (Options.check). It asks before, and again after a
// reservation was created: one that was blocked or retired in between gives the
// reservation back.
func (r *reservation) reserveName(ctx context.Context, lookup kubeconfig.NameLookup, store kubeconfig.ReservationStore, log zerolog.Logger, username string, who kubeconfig.Claimant, now time.Time) (kubeconfig.Reservation, error) {
	if r.opts.Persons == nil {
		return kubeconfig.ReserveUsername(ctx, lookup, store, r.opts.Naming, r.opts.RefusedNames, log, username, who, now)
	}
	found, err := kubeconfig.CheckUsernameDetail(ctx, lookup, r.opts.Naming, r.opts.RefusedNames, username, who.Claim())
	if err != nil {
		return kubeconfig.Reservation{}, err
	}
	taken, _, err := r.opts.taken(ctx, username, found)
	if err != nil {
		return kubeconfig.Reservation{}, err
	}
	if taken {
		return kubeconfig.Reservation{}, kubeconfig.NameTaken()
	}
	res, err := kubeconfig.ReserveUsername(ctx, lookup, store, r.opts.Naming, r.opts.RefusedNames, log, username, who, now)
	if err != nil || !res.Changed {
		return res, err
	}
	taken, _, err = r.opts.Persons.State(ctx, username)
	if err == nil && !taken {
		return res, nil
	}
	if derr := store.Delete(ctx, res.Name, res.UID, res.ResourceVersion); derr != nil && !apierrors.IsNotFound(derr) {
		return res, derr
	}
	if err != nil {
		res.Changed, res.Held = false, false
		return res, err
	}
	return kubeconfig.Reservation{}, kubeconfig.NameTaken()
}

func (r *reservation) verb() string {
	if r.release() {
		return "released"
	}
	return "reserved"
}

// refusalCause is the 409 cause of a refusal of the name, whether the name
// guard's (a Refusal) or a release's own.
func refusalCause(err error) (status.CauseType, int, bool) {
	if errors.Is(err, errRetired) {
		return CauseNameRetired, http.StatusConflict, true
	}
	if errors.Is(err, kubeconfig.ErrInUse) {
		return CauseNameInUse, http.StatusConflict, true
	}
	switch kubeconfig.RefusalOf(err) {
	case kubeconfig.RefusalNotIssued, kubeconfig.RefusalNameMissing:
		return CauseNameInvalid, http.StatusUnprocessableEntity, true
	}
	if c, ok := refusalCauses[kubeconfig.RefusalOf(err)]; ok {
		return c, http.StatusConflict, true
	}
	return "", 0, false
}

// reserveFailed is a reserve or a release authn could not complete (503): the
// caller retries.
func reserveFailed(err error) status.CauseError {
	return status.CauseError{Code: http.StatusServiceUnavailable, Cause: CauseUsernameReserveFailed, Err: err}
}

// readReservation reads the body: a username and a claimant, both required.
func readReservation(req *http.Request) (string, kubeconfig.Claimant, error) {
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return "", kubeconfig.Claimant{}, status.BadRequest(CauseInvalidRequestBody, errors.New("the body must be a JSON object of at most 4 KiB"))
	}
	var r Request
	if err := json.Unmarshal(body, &r); err != nil {
		return "", kubeconfig.Claimant{}, status.BadRequest(CauseInvalidRequestBody, fmt.Errorf("the body is not JSON: %w", err))
	}
	if r.Username == nil {
		return "", kubeconfig.Claimant{}, status.BadRequest(CauseMissingUsername, errors.New(`the body must carry "username"`))
	}
	if r.Claimant == nil {
		return *r.Username, kubeconfig.Claimant{}, status.BadRequest(CauseInvalidRequestBody, errors.New(`the body must carry "claimant"`))
	}
	who, err := r.Claimant.who("claimant")
	if err != nil {
		return *r.Username, kubeconfig.Claimant{}, status.BadRequest(CauseInvalidRequestBody, err)
	}
	return *r.Username, who, nil
}

// claimOf is the claimant's claim in authn's form, "" when the request named
// none that could be read.
func claimOf(who kubeconfig.Claimant) string {
	if who.Strategy == "" {
		return ""
	}
	return storage.EncodeClaim(who.Strategy, who.Issuer, who.Subject)
}
