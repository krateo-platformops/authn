package usernames

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/authn/internal/sessions"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// MovePath is on the public listener.
	MovePath = "/usernames/move"

	// MoveVerb is the verb of the right a caller needs, on the person's object
	// (people.person.authn.krateo.io, people.Name of the username).
	MoveVerb = "move"

	// DefaultMoveStepUpMaxAge is how old the caller's step-up may be.
	DefaultMoveStepUpMaxAge = 5 * time.Minute
	// maxMoveStepUpMaxAge bounds the setting.
	maxMoveStepUpMaxAge = time.Hour

	moveStepUpLevel = 2
	// moveAuthTimeLeeway is how far ahead of this clock an auth_time may be, as
	// for the exchanges.
	moveAuthTimeLeeway = 5 * time.Second

	maxMoveBody = 8 << 10
	// maxMoveUsername: no longer one is a name authn issues.
	maxMoveUsername = 253
	// maxMoveIdentityField bounds an issuer and a subject.
	maxMoveIdentityField = 1024
	// maxMoveBindings bounds the bindings a dry run lists; it counts them all.
	maxMoveBindings = 100

	// moveWork bounds one call's work, which goes on when the caller goes away.
	moveWork  = 20 * time.Second
	moveRetry = 2 * time.Second
)

// Causes of a refused or failed move (docs/api.md). The first five are the
// exchanges' own, for a client that starts a step-up on them.
const (
	CauseMoveTokenMissing   status.CauseType = "token_missing"   // 401
	CauseMoveTokenInvalid   status.CauseType = "token_invalid"   // 401
	CauseMoveInvalidRequest status.CauseType = "invalid_request" // 400
	CauseMoveStepUpMissing  status.CauseType = "stepup_missing"  // 403
	CauseMoveStepUpStale    status.CauseType = "stepup_stale"    // 403

	CauseMoveNotAllowed       status.CauseType = "MoveNotAllowed"       // 403
	CauseMoveOwnAccount       status.CauseType = "MoveOwnAccount"       // 403
	CauseMoveNotAPerson       status.CauseType = "NotAPerson"           // 409
	CauseMoveUserBlocked      status.CauseType = "MoveUserBlocked"      // 409
	CauseMoveFromMismatch     status.CauseType = "MoveFromMismatch"     // 409
	CauseMoveNotHeld          status.CauseType = "MoveNotHeld"          // 409
	CauseMoveToHasName        status.CauseType = "MoveToHasName"        // 409
	CauseMoveToNotConfigured  status.CauseType = "MoveToNotConfigured"  // 409
	CauseMoveLookupIncomplete status.CauseType = "MoveLookupIncomplete" // 409
	CauseUsernameMoveFailed   status.CauseType = "UsernameMoveFailed"   // 503
)

// moveReasons are the reasons a caller chooses from. No sentence is accepted: the
// record can't be changed later.
var moveReasons = []string{"account_recreated", "provider_changed", "other"}

// moveReference is a ticket number of the caller's.
var moveReference = regexp.MustCompile(`^[A-Za-z0-9._/#-]{1,64}$`)

// moveNotes are what an administrator has to know and authn can't check, in every
// answer of a dry run.
var moveNotes = []string{
	"Only move a username to a new account of the same person: whoever signs in with that account gets everything the username has. authn can't check that it is the same person.",
	"Rights given to the username stay with it. Rights given to a group don't: the new account has the groups its identity provider gives it.",
	"What the platform ties to the username, such as a workspace, stays with it. authn can't list it.",
	"The new account has to sign in with this same username (oidc: its preferred_username). The move doesn't map an account to a name.",
	"A client certificate the old account already has works until it expires.",
}

// MoveOptions configure POST /usernames/move.
type MoveOptions struct {
	// StepUpMaxAge is how old the caller's step-up may be; 0 is the default.
	StepUpMaxAge time.Duration

	PublicKey    *rsa.PublicKey
	KeyID        string
	PreviousKeys []jwks.Key

	// Client reads and writes the Secrets, lists the bindings and asks the
	// SubjectAccessReview.
	Client kubernetes.Interface
	// Namespace is the operator namespace, "" for the process's.
	Namespace string
	Naming    storage.Naming
	// People is the Person store and PeopleNamespace its namespace; nil and ""
	// when people.namespace is empty. The right is then asked for every
	// namespace.
	People          people.Store
	PeopleNamespace string
	// Owners reads the Person objects' owners; nil when people.keepOwner is off.
	Owners storage.OwnersReader
	// Lookup and Blocks say whether the caller's own sign-in was ended, and
	// whether the caller is blocked.
	Lookup kubeconfig.NameLookup
	Blocks kubeconfig.BlockReader
	// Configured reports whether authn signs people in from an issuer
	// (resolvers.IssuerResolver).
	Configured func(ctx context.Context, strategy storage.Strategy, issuer string) (bool, error)

	// Record writes the audit record of one call.
	Record func(*http.Request, auditlog.MoveRecord)
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// MoveResponse is the 200 answer of a move. Moved is false when the username was
// the new identity's already: what an earlier call left is finished.
type MoveResponse struct {
	Moved bool `json:"moved"`
	// OtherName: the new identity has another username too, from another move or a
	// first sign-in at the same time. Note says what to do.
	OtherName bool   `json:"otherName,omitempty"`
	Note      string `json:"note,omitempty"`
}

// The notes of a move after which the new identity's names aren't in order.
const (
	noteOtherName = "The username was moved, but the new account has another username now too: something else gave it one at the same time. " +
		"Decide which one it keeps. A username that came with a move can be moved back."
	noteNamesUnknown = "The username was moved, but authn can't tell any more whether the new account has another username: some stored sign-ins don't say whose they are."
)

// MovePreview is the 200 answer of a dry run: what comes with the username.
type MovePreview struct {
	// Moved is always false: nothing is written.
	Moved  bool `json:"moved"`
	DryRun bool `json:"dryRun"`
	// Bindings are the RoleBindings and ClusterRoleBindings that name it.
	Bindings MoveBindings `json:"bindings"`
	// SignInOpen: a credential of a sign-in is stored; a move ends it.
	SignInOpen bool `json:"signInOpen"`
	// Blocked is always false: a blocked person's move is refused.
	Blocked bool     `json:"blocked"`
	Notes   []string `json:"notes"`
}

// MoveBindings are the bindings that name the username: how many, and the first
// maxMoveBindings of them.
type MoveBindings struct {
	Count int                  `json:"count"`
	Items []kubeconfig.Binding `json:"items"`
}

type moveKeys map[string]*rsa.PublicKey

func (k moveKeys) PublicKey(kid string) (*rsa.PublicKey, error) {
	if pub, ok := k[kid]; ok {
		return pub, nil
	}
	return nil, fmt.Errorf("no authn key with kid %q", kid)
}

type moveRoute struct {
	opts MoveOptions
	keys moveKeys
}

// MoveRoute returns POST /usernames/move (authn#330): an administrator moves a
// username to a new identity of the same person. It is the only call that gives a
// held username to another identity.
func MoveRoute(opts MoveOptions) (routes.Route, error) {
	switch {
	case opts.PublicKey == nil || opts.KeyID == "":
		return nil, errors.New("moving a username needs the token signing key")
	case opts.Client == nil || opts.Lookup == nil || opts.Configured == nil:
		return nil, errors.New("moving a username needs the cluster's clients")
	case opts.Record == nil:
		return nil, errors.New("moving a username needs an audit record")
	case opts.StepUpMaxAge < 0 || opts.StepUpMaxAge > maxMoveStepUpMaxAge:
		return nil, fmt.Errorf("the step-up's maximum age for moving a username must be more than 0 and at most %s", maxMoveStepUpMaxAge)
	}
	if opts.StepUpMaxAge == 0 {
		opts.StepUpMaxAge = DefaultMoveStepUpMaxAge
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	keys := moveKeys{opts.KeyID: opts.PublicKey}
	for _, k := range opts.PreviousKeys {
		keys[k.KID] = k.Pub
	}
	return &moveRoute{opts: opts, keys: keys}, nil
}

func (r *moveRoute) Name() string    { return "usernames.move" }
func (r *moveRoute) Pattern() string { return MovePath }
func (r *moveRoute) Method() string  { return http.MethodPost }

// moveRefusal is a refusal's answer and its record's reason.
type moveRefusal struct {
	status.CauseError
	why auditlog.MoveDenial
}

func (e moveRefusal) Unwrap() error { return e.CauseError }

func refuseMove(code int, cause status.CauseType, why auditlog.MoveDenial, msg string) error {
	return moveRefusal{status.CauseError{Code: code, Cause: cause, Err: errors.New(msg)}, why}
}

func badMove(msg string) error {
	return refuseMove(http.StatusBadRequest, CauseMoveInvalidRequest, auditlog.MoveInvalidRequest, msg)
}

// moveFailed is a move authn could not decide or complete (503): the same call
// again finishes it.
func moveFailed(err error) error {
	return status.CauseError{Code: http.StatusServiceUnavailable, Cause: CauseUsernameMoveFailed,
		Err: errors.New("the username's move couldn't be completed: repeat the same call"), Private: err, RetryAfter: moveRetry}
}

// Handler checks, in this order: the token (401), that it is a person's own fresh
// step-up (403), the body (400), that the caller's sign-in still counts, and the
// caller's right (403). Up to there nothing is looked up about the username, so a
// caller without the right learns nothing of it. Then sessions.Move's checks.
func (r *moveRoute) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context())
		fail := func(err error) {
			if status.FromError(err).Code == http.StatusUnauthorized {
				wri.Header().Set("WWW-Authenticate", `Bearer realm="krateo"`)
			}
			status.LogFailure(*log, err).Msg("username move refused or failed")
			encode.Refusal(wri, err)
		}
		claims, why, err := r.caller(req)
		if err != nil {
			fail(err)
			if why != "" {
				// Nobody is established: the record says nothing of the request.
				r.opts.Record(req, auditlog.MoveRecord{Outcome: audit.OutcomeDenied, Why: why})
			}
			return
		}
		rec := auditlog.MoveRecord{Caller: claims.Username, Roles: claims.Groups, Principal: claims.Principal, Methods: claims.AuthenticationMethods.Methods()}
		if claims.AuthTime != nil {
			rec.AuthTime = claims.AuthTime.Time
		}

		// The work outlives the caller: a move that stopped half-way because a
		// page was closed would keep both accounts out.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), moveWork)
		defer cancel()
		answer, err := r.serve(ctx, req, *log, claims, &rec)

		var refused moveRefusal
		switch {
		case errors.As(err, &refused):
			rec.Outcome, rec.Why = audit.OutcomeDenied, refused.why
		case err != nil:
			rec.Outcome, rec.StatusCode = audit.OutcomeFailure, status.FromError(err).Code
		default:
			rec.Outcome, rec.StatusCode = audit.OutcomeSuccess, http.StatusOK
		}
		r.opts.Record(req, rec)
		if err != nil {
			fail(err)
			return
		}
		// No name, identity or reference in the log line: the record has them.
		log.Info().Bool("dryRun", rec.DryRun).Bool("changed", !rec.DryRun && !rec.NoChange).
			Int("removed", rec.Removed).Msg("username move done")
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(wri).Encode(answer)
	}
}

// caller is the verified token's claims, whoever it belongs to. With an error, why
// is its record's reason, "" for none: no token, or a failure of authn's own keys.
func (r *moveRoute) caller(req *http.Request) (claims jwtutil.KrateoClaims, why auditlog.MoveDenial, err error) {
	unauthorized := func(cause status.CauseType, why auditlog.MoveDenial, msg string) (jwtutil.KrateoClaims, auditlog.MoveDenial, error) {
		return jwtutil.KrateoClaims{}, why, status.CauseError{Code: http.StatusUnauthorized, Cause: cause, Err: errors.New(msg)}
	}
	bearer, ok := serviceaccount.BearerToken(req)
	if !ok {
		return unauthorized(CauseMoveTokenMissing, "", "the step-up token must be sent as Authorization: Bearer")
	}
	claims, err = jwtutil.ValidateClaimsWithKeySource(r.keys, bearer)
	if err != nil || claims.ExpiresAt == nil || claims.Username == "" {
		why = auditlog.MoveTokenInvalid
		switch {
		case errors.Is(err, jwtutil.ErrTokenExpired):
			why = auditlog.MoveTokenExpired
		case errors.Is(err, jwtutil.ErrKeyUnavailable):
			why = ""
		}
		return unauthorized(CauseMoveTokenInvalid, why, "the token isn't a valid, unexpired authn token")
	}
	return claims, "", nil
}

// freshStepUp refuses a token that isn't a person's own step-up, or an old one.
func (r *moveRoute) freshStepUp(claims jwtutil.KrateoClaims) error {
	missing := func(msg string) error {
		return refuseMove(http.StatusForbidden, CauseMoveStepUpMissing, auditlog.MoveStepUpMissing, msg)
	}
	if len(claims.Audience) > 0 || claims.Act != nil || claims.Principal != jwtutil.PrincipalHuman {
		return missing("only a person's own step-up token can move a username")
	}
	if !slices.Contains(claims.Groups, userinfo.StepUpGroup(moveStepUpLevel)) || claims.AuthTime == nil {
		return missing("a fresh step-up sign-in is required")
	}
	now := r.opts.Now()
	if claims.AuthTime.Time.After(now.Add(moveAuthTimeLeeway)) {
		return missing("the step-up sign-in time is in the future")
	}
	if now.Sub(claims.AuthTime.Time) > r.opts.StepUpMaxAge {
		return refuseMove(http.StatusForbidden, CauseMoveStepUpStale, auditlog.MoveStepUpStale,
			fmt.Sprintf("the step-up sign-in is older than the %s allowed: sign in again", r.opts.StepUpMaxAge))
	}
	return nil
}

// serve decides and does the call, and fills in rec what the record says of it.
func (r *moveRoute) serve(ctx context.Context, req *http.Request, log zerolog.Logger, claims jwtutil.KrateoClaims, rec *auditlog.MoveRecord) (any, error) {
	// The body is read first, for the record of a refusal; what is wrong with it is
	// said only to somebody with a fresh step-up.
	in, err := readMove(req)
	rec.Username, rec.Reason, rec.Reference = in.Username, in.reason, in.reference
	rec.DryRun, rec.DryRunUnknown = in.DryRun, !in.dryRunKnown
	if err := r.freshStepUp(claims); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if err := r.callerCounts(ctx, claims, log); err != nil {
		return nil, err
	}
	if err := r.allowed(ctx, claims, in.Username); err != nil {
		return nil, err
	}
	o := sessions.Options{Client: r.opts.Client, Namespace: r.opts.Namespace, Naming: r.opts.Naming, People: r.opts.People, Owners: r.opts.Owners, Log: log, Now: r.opts.Now}
	if o.Namespace == "" {
		if o.Namespace, err = util.GetOperatorNamespace(); err != nil {
			return nil, moveFailed(err)
		}
	}
	if err := notOwn(ctx, o, claims.Username, in); err != nil {
		return nil, err
	}
	to, err := r.configured(ctx, in)
	if err != nil {
		return nil, err
	}
	rec.NewClaim = to.Claim()

	// The checks of the username first, without a write; then what only the new
	// identity's names say; then the move, which checks everything again.
	check := in.MoveRequest
	check.DryRun = true
	res, err := sessions.Move(ctx, o, check)
	rec.HeldClaim = res.Held
	if err != nil {
		return nil, moveError(err)
	}
	if err := r.noOtherName(ctx, o.Namespace, to, in.Username); err != nil {
		return nil, err
	}
	if !in.DryRun {
		return r.move(ctx, o, in, to, rec)
	}
	count, items, err := kubeconfig.BindingsOf(ctx, r.opts.Client, in.Username, maxMoveBindings)
	if err != nil {
		return nil, moveFailed(err)
	}
	return MovePreview{DryRun: true, Bindings: MoveBindings{Count: count, Items: items}, SignInOpen: res.SignInOpen, Notes: moveNotes}, nil
}

func (r *moveRoute) move(ctx context.Context, o sessions.Options, in moveInput, to kubeconfig.Claimant, rec *auditlog.MoveRecord) (any, error) {
	// A pod that ends between the first write and the record leaves only this line.
	o.Log.Info().Msg("username move starts")
	res, err := sessions.Move(ctx, o, in.MoveRequest)
	rec.HeldClaim = res.Held
	rec.Removed, rec.Remaining, rec.Counted = res.CredentialsRemoved, res.CredentialsRemaining, res.Changed
	if err != nil {
		return nil, moveError(err)
	}
	rec.NoChange = !res.Changed
	answer := MoveResponse{Moved: res.Moved}
	if !res.Changed {
		return answer, nil // nothing was written since noOtherName
	}
	// Two moves of two usernames to one identity can both pass noOtherName. Each
	// asks again after its writes, so at least the last one sees both.
	other, incomplete, err := r.otherName(ctx, o.Namespace, to, in.Username)
	switch {
	case err != nil:
		return nil, moveFailed(err)
	case other:
		o.Log.Warn().Msg("the new identity of a moved username has another username too")
		answer.OtherName, answer.Note = true, noteOtherName
	case incomplete:
		answer.Note = noteNamesUnknown
	}
	return answer, nil
}

// callerCounts refuses a caller whose own sign-in was ended since the token was
// issued, or who is blocked.
func (r *moveRoute) callerCounts(ctx context.Context, claims jwtutil.KrateoClaims, log zerolog.Logger) error {
	var iat time.Time
	if claims.IssuedAt != nil {
		iat = claims.IssuedAt.Time
	}
	err := kubeconfig.CheckTokenEnded(ctx, r.opts.Lookup, r.opts.Naming, claims.Username, iat)
	if err == nil {
		err = kubeconfig.RefuseIfBlocked(ctx, r.opts.Blocks, claims.Username, log)
	}
	if err == nil {
		return nil
	}
	var c status.CauseError
	if errors.As(err, &c) {
		switch kubeconfig.RefusalOf(err) {
		case kubeconfig.RefusalSessionEnded:
			return moveRefusal{c, auditlog.MoveCallerEnded}
		case kubeconfig.RefusalAccountBlocked:
			return moveRefusal{c, auditlog.MoveCallerBlocked}
		}
	}
	return moveFailed(err)
}

// allowed asks the cluster whether the caller may move this username: the verb
// MoveVerb on the person's object, whether that object exists or not. The groups
// are the token's, which are the certificate's, and the one Kubernetes adds to
// everybody who is authenticated. No answer refuses.
func (r *moveRoute) allowed(ctx context.Context, claims jwtutil.KrateoClaims, username string) error {
	groups := slices.Clone(claims.Groups)
	if !slices.Contains(groups, "system:authenticated") {
		groups = append(groups, "system:authenticated")
	}
	sar, err := r.opts.Client.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User: claims.Username, Groups: groups,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: r.opts.PeopleNamespace, Verb: MoveVerb,
				Group: people.Group, Version: people.Version, Resource: people.Resource, Name: people.Name(username),
			},
		},
	}, metav1.CreateOptions{})
	switch {
	case err != nil:
		return moveFailed(kerr.Wrap("asking for the caller's right", err))
	case sar == nil:
		return moveFailed(errors.New("asking for the caller's right: no answer"))
	case !sar.Status.Allowed || sar.Status.Denied:
		// An evaluationError beside it changes nothing: one binding in the cluster
		// that names a missing role is enough for one, and it never allows.
		return refuseMove(http.StatusForbidden, CauseMoveNotAllowed, auditlog.MoveNotAllowed,
			"you don't have the right to move this username (the verb move on people.person.authn.krateo.io)")
	}
	return nil
}

// notOwn refuses the caller's own username, and any move from or to an identity
// that is the caller's.
func notOwn(ctx context.Context, o sessions.Options, caller string, in moveInput) error {
	own := refuseMove(http.StatusForbidden, CauseMoveOwnAccount, auditlog.MoveOwnAccount,
		"nobody moves their own username, or a username to their own account: another administrator has to do it")
	if in.Username == caller {
		return own
	}
	claims, err := sessions.Claims(ctx, o, caller)
	if err != nil {
		return moveFailed(err)
	}
	if len(claims) == 0 {
		return moveFailed(errors.New("the caller's own identity isn't recorded"))
	}
	for _, c := range claims {
		for _, who := range []sessions.Claimant{in.From, in.To} {
			if storage.SameClaim(c, storage.EncodeClaim(who.Strategy, who.Issuer, who.Subject)) {
				return own
			}
		}
	}
	return nil
}

// configured is the new identity, refused when authn signs nobody in from its
// issuer.
func (r *moveRoute) configured(ctx context.Context, in moveInput) (kubeconfig.Claimant, error) {
	to := kubeconfig.Claimant{Strategy: in.To.Strategy, Issuer: in.To.Issuer, Subject: in.To.Subject}
	configured, err := r.opts.Configured(ctx, to.Strategy, to.Issuer)
	if err != nil {
		return to, moveFailed(err)
	}
	if !configured {
		return to, refuseMove(http.StatusConflict, CauseMoveToNotConfigured, auditlog.MoveToNotConfigured,
			`no configuration of the new identity's strategy has its issuer`)
	}
	return to, nil
}

// noOtherName refuses a new identity that has another username than this one.
func (r *moveRoute) noOtherName(ctx context.Context, ns string, to kubeconfig.Claimant, username string) error {
	other, incomplete, err := r.otherName(ctx, ns, to, username)
	switch {
	case err != nil:
		return moveFailed(err)
	case other:
		return refuseMove(http.StatusConflict, CauseMoveToHasName, auditlog.MoveToHasName, "the new identity has another username already")
	case incomplete:
		return refuseMove(http.StatusConflict, CauseMoveLookupIncomplete, auditlog.MoveLookupIncomplete,
			"authn can't tell whether the new identity has another username: some stored sign-ins don't say whose they are")
	}
	return nil
}

// otherName reports whether to has another username than this one, and whether
// some Secret doesn't let authn tell.
func (r *moveRoute) otherName(ctx context.Context, ns string, to kubeconfig.Claimant, username string) (other, incomplete bool, err error) {
	names, err := kubeconfig.NamesOf(ctx, r.opts.Client, ns, r.opts.Owners, to)
	if err != nil {
		return false, false, err
	}
	other = slices.ContainsFunc(names.Names, func(n kubeconfig.IdentityName) bool { return n.Username != username })
	return other, names.Incomplete, nil
}

// moveError is sessions.Move's error as an answer. One that stopped after a write
// is a failure to repeat, whatever stopped it.
func moveError(err error) error {
	if errors.Is(err, sessions.ErrPartial) {
		return moveFailed(err)
	}
	refuse := func(cause status.CauseType, why auditlog.MoveDenial, msg string) error {
		return refuseMove(http.StatusConflict, cause, why, msg)
	}
	switch {
	case errors.Is(err, sessions.ErrOriginUnknown):
		return refuse(CauseMoveNotAPerson, auditlog.MoveNotAPerson, "a stored sign-in of the username doesn't say how it was made (strategy unknown), so nothing says that it is a person's: record the new identity on it by hand")
	case errors.Is(err, sessions.ErrNotAPerson):
		return refuse(CauseMoveNotAPerson, auditlog.MoveNotAPerson, "the username is not a person's")
	case errors.Is(err, sessions.ErrNameReserved):
		return refuse(CauseNameReserved, auditlog.MoveNameReserved, "the username is a reserved one")
	case errors.Is(err, sessions.ErrNameNotIssued):
		return refuseMove(http.StatusUnprocessableEntity, CauseNameInvalid, auditlog.MoveNameNotIssued, "the username is not one authn issues")
	case errors.Is(err, sessions.ErrBlocked):
		return refuse(CauseMoveUserBlocked, auditlog.MoveUserBlocked, "the person is blocked: a move doesn't lift a block")
	case errors.Is(err, sessions.ErrNotFrom):
		return refuse(CauseMoveFromMismatch, auditlog.MoveFromMismatch, `the username doesn't belong to the identity in "from"`)
	case errors.Is(err, sessions.ErrNotHeld):
		return refuse(CauseMoveNotHeld, auditlog.MoveNotHeld, "nobody holds the username: nobody signed in under it, or it is only reserved")
	case errors.Is(err, sessions.ErrNoIdentity):
		return refuse(CauseMoveFromMismatch, auditlog.MoveFromMismatch, "a stored sign-in of the username doesn't say whose it is: record the identity on it first")
	}
	return moveFailed(err)
}

type moveBody struct {
	Username  *string   `json:"username"`
	From      *Claimant `json:"from"`
	To        *Claimant `json:"to"`
	Reason    *string   `json:"reason"`
	Reference *string   `json:"reference"`
	DryRun    any       `json:"dryRun"` // read by dryRunOf
}

// moveInput is a parsed body.
type moveInput struct {
	sessions.MoveRequest
	reason, reference string
	// dryRunKnown: the body says whether it is a dry run, also when something else
	// is wrong with it. No dryRun is false.
	dryRunKnown bool
}

// dryRunOf is what a JSON object says about dryRun, whatever else is in it: true
// or false, and false without it. Anything else isn't known, null above all: a
// dry run must not become a move because encoding/json reads null as "not set".
func dryRunOf(body []byte) (value, known bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || fields == nil {
		return false, false
	}
	seen := false
	for name, raw := range fields {
		if !strings.EqualFold(name, "dryRun") { // as encoding/json matches it
			continue
		}
		v := string(raw) == "true"
		if !v && string(raw) != "false" || seen && v != value {
			return false, false
		}
		value, seen = v, true
	}
	return value, true
}

// readMove reads the body. With an error, what was well formed is returned too:
// the record of the refusal says it. No error repeats a piece of the body.
func readMove(req *http.Request) (moveInput, error) {
	var in moveInput
	body, err := io.ReadAll(io.LimitReader(req.Body, maxMoveBody+1))
	if err != nil || len(body) > maxMoveBody {
		return in, badMove("the body must be a JSON object of at most 8 KiB")
	}
	in.DryRun, in.dryRunKnown = dryRunOf(body)
	var b moveBody
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&b) != nil || dec.Decode(new(any)) != io.EOF {
		return in, badMove("the body is not the JSON object this call reads, or has a field it doesn't know")
	}
	if !in.dryRunKnown {
		return in, badMove(`"dryRun" is true or false`)
	}

	// What the record may say is read first, then what is wrong is answered.
	usernameOK := b.Username != nil && plainText(*b.Username, maxMoveUsername)
	if usernameOK {
		in.Username = *b.Username
	}
	reasonOK := b.Reason != nil && slices.Contains(moveReasons, *b.Reason)
	if reasonOK {
		in.reason = *b.Reason
	}
	referenceOK := b.Reference == nil || moveReference.MatchString(*b.Reference)
	if referenceOK && b.Reference != nil {
		in.reference = *b.Reference
	}
	switch {
	case !usernameOK:
		return in, badMove(fmt.Sprintf(`"username" is required: at most %d characters, no blanks, control or format characters`, maxMoveUsername))
	case !reasonOK:
		return in, badMove(`"reason" is required: one of ` + strings.Join(moveReasons, ", "))
	case !referenceOK:
		return in, badMove(`"reference" is a ticket number: 1 to 64 of A-Z, a-z, 0-9 and . _ / # -`)
	}
	if in.From, err = moveIdentity("from", b.From, func(s storage.Strategy) bool {
		return s == storage.StrategyBasic || kubeconfig.Reservable(s)
	}, "oidc, ldap, oauth, basic"); err != nil {
		return in, err
	}
	if in.To, err = moveIdentity("to", b.To, kubeconfig.Reservable, "oidc, ldap, oauth"); err != nil {
		return in, err
	}
	if in.From == in.To {
		return in, badMove(`"from" and "to" are the same identity`)
	}
	return in, nil
}

func moveIdentity(field string, c *Claimant, strategy func(storage.Strategy) bool, strategies string) (sessions.Claimant, error) {
	switch {
	case c == nil || !subjectText(c.Issuer) || !subjectText(c.Subject):
		return sessions.Claimant{}, badMove(fmt.Sprintf(`%q must carry "strategy", "issuer" and "subject", each at most %d characters, no control or format characters, no blank at either end`, field, maxMoveIdentityField))
	case !strategy(storage.Strategy(c.Strategy)):
		return sessions.Claimant{}, badMove(fmt.Sprintf(`%q: "strategy" must be one of %s`, field, strategies))
	}
	return sessions.Claimant{Strategy: storage.Strategy(c.Strategy), Issuer: c.Issuer, Subject: c.Subject}, nil
}

// unseen is a character that doesn't show: a control one, or a format one such as
// a zero width space or a change of the writing direction.
func unseen(c rune) bool { return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) }

// subjectText: an LDAP DN may have blanks in it, not around it.
func subjectText(s string) bool {
	return s != "" && len(s) <= maxMoveIdentityField && utf8.ValidString(s) && strings.IndexFunc(s, unseen) < 0 && strings.TrimSpace(s) == s
}

func plainText(s string, most int) bool {
	return s != "" && len(s) <= most && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(c rune) bool { return unseen(c) || unicode.IsSpace(c) }) < 0
}
