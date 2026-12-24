// Package auditlog writes authn's audit records (AUDIT-4, authn#119): one per
// credential authn writes for a verified caller, and one per token /delegate
// issues. Records go to the audit LoggerProvider and nowhere else; their
// attributes carry identity on purpose, so they never reach a span or a log line.
package auditlog

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"go.opentelemetry.io/otel/log"
)

// The instrumentation scopes, as audit's schema lists authn's populations.
const (
	ScopeRequest    = "github.com/krateo-platformops/authn/audit"
	ScopeController = "github.com/krateo-platformops/authn/audit/controller"
)

// The krateo.action literals.
const (
	ActionDelegate = "authn.delegate"
	// ActionDelegateCredential is the write of the credential issued with a
	// delegated token (authn#167): its own record, naming the Secret, next to
	// the authn.delegate record of the decision.
	ActionDelegateCredential = "authn.delegate.credential"
	actionLogin              = "authn.login."
	ActionStepUp             = "authn.stepup.oidc"
)

// LoginAction is the krateo.action of a login with strategy.
func LoginAction(strategy storage.Strategy) string { return actionLogin + string(strategy) }

// signIn says whether action is a sign-in's: a login (LoginAction) or the
// OIDC step-up. Only a sign-in record carries krateo.audit.identity.claim
// (audit v0.15.0).
func signIn(action string) bool {
	return strings.HasPrefix(action, actionLogin) || action == ActionStepUp
}

// The record bodies: a closed set, never an error's text or an upstream answer.
const (
	msgIssued  = "credential issued"
	msgRefused = "credential refused"
	msgFailed  = "credential issuance failed"
)

// Recorder writes authn's request records. A nil Recorder, or one built
// without a LoggerProvider, writes nothing.
type Recorder struct {
	req     *audit.Emitter
	preview PreviewSource
	naming  storage.Naming
	// lim counts refused sign-ins of an unknown caller (limiter.go).
	lim *limiter
	// wg counts the refused-sign-in records still being handed off.
	wg *sync.WaitGroup
}

// WithNaming returns a copy of the Recorder that names a checked username's
// Secret as naming does (storage.Naming). The default is the legacy naming.
func (r *Recorder) WithNaming(n storage.Naming) *Recorder {
	if r == nil {
		return nil
	}
	c := *r
	c.naming = n
	return &c
}

// PreviewSource reports whether namespace is a preview sandbox, as the
// apiserver says (its Namespace's krateo.io/purpose label). ok is false when
// it could not be read.
type PreviewSource func(ctx context.Context, namespace string) (sandbox, ok bool)

// New builds the Recorder. lp nil (the logs pipeline is off) makes every
// record a no-op.
func New(lp log.LoggerProvider, preview PreviewSource) *Recorder {
	if lp == nil {
		return &Recorder{}
	}
	r := &Recorder{
		req:     audit.New(lp.Logger(ScopeRequest), audit.WithWriter(audit.WriterRequest)),
		preview: preview,
	}
	r.lim = newLimiter(time.Now, r.emitSummary)
	r.wg = &sync.WaitGroup{}
	return r
}

// ProviderSignIn is what a sign-in's record shares with the identity provider's
// own record of it (authn#292), so a reader can tell that the two are one
// sign-in. Both values are the same for every sign-in in one provider session.
type ProviderSignIn struct {
	// ClientID is the client authn signed the person in with.
	ClientID string
	// SessionID is the sid claim of a verified ID token, "" when it has none.
	// Only its hash is recorded.
	SessionID string
}

// Issuance records one verified identity's credential write: the Secret
// written (or, refused or failed before the write, the one that would have
// been), the verb sent, and the apiserver's answer. err is what Generate
// returned. It is called once per verified login, after Generate, whatever the
// outcome; a caller refused before verification records nothing. The record
// carries issued.Claim, the verified identity's claim, as
// krateo.audit.identity.claim (audit v0.15.0; snowplow's ruling: the claim of
// the identity verified on the record, and nothing else). at is given by the
// sign-ins that go through an identity provider.
func (r *Recorder) Issuance(req *http.Request, action string, user userinfo.Info, principal jwtutil.Principal, issued config.Issued, err error, at ...ProviderSignIn) {
	if r == nil || r.req == nil {
		return
	}
	ctx := req.Context()
	ev := audit.Event{
		UserName:  user.GetUserName(),
		UserRoles: user.GetGroups(),
		Action:    action,
		Outcome:   audit.OutcomeSuccess,
		Message:   msgIssued,
		// Emit writes it only in format identity_claim.
		IdentityClaim: issued.Claim,
	}
	if c, ok := audit.ParseClaim(string(principal)); ok {
		ev.ActorClass = c
	}
	switch {
	case err == nil:
	case config.RefusalOf(err) != "":
		// authn refused before asking the apiserver: no status code, which in
		// schema v1 is the authority's answer.
		ev.Outcome, ev.Message = audit.OutcomeDenied, msgRefused
		ev.DenialReason = denialReasons[config.RefusalOf(err)]
	case policyCodeOf(action, err) != "":
		// A cluster admission policy refused the write of the Secret, and the
		// policy declared a code (authn#254): a refusal, not a fault.
		ev.Outcome, ev.Message = audit.OutcomeDenied, msgRefused
		ev.DenialReason = audit.DenialReasonPolicyRefused
		ev.PolicyCode = policyCodeOf(action, err)
	default:
		ev.Outcome, ev.Message = audit.OutcomeFailure, msgFailed
	}
	if passwordLogin(action) {
		// The caller is known here: the account's password was checked.
		ev.AuthenticationMethods = []string{methodPassword}
	} else if len(issued.Methods) > 0 {
		// An OIDC sign-in's methods, from its OIDCConfig's own mapping of the
		// validated token's claim (authn#255): only mapped values, each once,
		// so an unknown one is never recorded. Left out when the provider says
		// nothing the mapping knows.
		ev.AuthenticationMethods = issued.Methods
	}
	for _, p := range at {
		ev.IdentityProvider.ClientID = p.ClientID
		ev.IdentityProvider.SessionSHA256 = audit.IdentityProviderSessionHash(p.SessionID)
	}
	r.secretTarget(ctx, &ev, issued.Secret, ev.Outcome != audit.OutcomeDenied)
	r.request(req, &ev, queryParams[action])
	r.req.Emit(ctx, ev)
}

// secretTarget names the credential Secret as the record's object.
func (r *Recorder) secretTarget(ctx context.Context, ev *audit.Event, w storage.Written, withStatus bool) {
	if w.Namespace == "" && w.Name == "" {
		// Nothing about the Secret is known: the record names no object.
		return
	}
	ev.Namespace, ev.Version, ev.Resource, ev.Kind = w.Namespace, "v1", "secrets", "Secret"
	// An identity with no username names no Secret: the record names the
	// resource without its name (schema v1, name_missing), and its verb and
	// method are marked missing.
	ev.ObjectName = w.Name
	ev.Verb, ev.HTTPMethod = w.Verb, methodOf(w.Verb)
	if withStatus {
		ev.StatusCode = w.StatusCode
		ev.ObjectUID, ev.ObjectResourceVersion = w.UID, w.ResourceVersion
	}
	// A denial wrote nothing, so it names no stored object's uid or version,
	// whatever the caller handed in.
	ev.Preview = r.previewOf(ctx, w.Namespace)
}

func (r *Recorder) previewOf(ctx context.Context, namespace string) audit.Preview {
	return previewOf(r.preview, ctx, namespace)
}

func previewOf(preview PreviewSource, ctx context.Context, namespace string) audit.Preview {
	if preview == nil || namespace == "" {
		return audit.PreviewUnknown
	}
	sandbox, ok := preview(ctx, namespace)
	if !ok {
		return audit.PreviewUnknown
	}
	return audit.PreviewOf(sandbox)
}

// methodOf is the HTTP method authn sends for verb.
func methodOf(verb string) string {
	switch verb {
	case "create":
		return http.MethodPost
	case "update":
		return http.MethodPut
	case "patch":
		return http.MethodPatch
	case "delete":
		return http.MethodDelete
	case "get", "list", "kept":
		// A kept credential was read, and nothing written (authn#181).
		return http.MethodGet
	}
	return ""
}

// queryParams lists, per action, the query parameters its route reads; the
// record keeps those and drops every other, so nothing a client adds to the
// query (a token, an OAuth or OIDC callback's code and state) reaches it. An
// action not listed keeps none.
var queryParams = map[string][]string{
	LoginAction(storage.StrategyBasic): {"d"},
	LoginAction(storage.StrategyLDAP):  {"name"},
	LoginAction(storage.StrategyOAuth): {"name"},
	LoginAction(storage.StrategyOIDC):  {"name"},
	ActionStepUp:                       {"name"},
}

// request copies the inbound request's facts. keep names the query parameters
// the record may carry; the rest of the query is dropped.
func (r *Recorder) request(req *http.Request, ev *audit.Event, keep []string) {
	uri := req.URL.EscapedPath()
	if len(keep) > 0 {
		in, kept := req.URL.Query(), url.Values{}
		for _, k := range keep {
			if in.Has(k) {
				kept.Set(k, in.Get(k)) // the first one, which is what the route reads
			}
		}
		if q := kept.Encode(); q != "" {
			uri += "?" + q
		}
	}
	ev.RequestURI = cutURI(uri)
	ev.SourceIPs = sourceIPs(req)
	// The one place every record of a received request takes it from: set only
	// by the edge listener's handler, empty on every other listener.
	ev.ClientAddress = ClientAddress(req.Context())
	ev.UserAgent = req.UserAgent()
	ev.ReceivedTime = ReceivedAt(req.Context())
}

// Every value of a record has a size limit; the library cuts the User-Agent itself.
const (
	maxRequestURI     = 4096 // bytes
	maxSourceIPs      = 32
	maxSourceIPsBytes = 2048

	// cutSuffix ends a cut URI, as the library's cut User-Agent does.
	cutSuffix = "...TRUNCATED"
)

// cutURI is uri, which is percent-encoded and so ASCII, cut to maxRequestURI,
// cutSuffix included. A percent-encoding is never cut in two.
func cutURI(uri string) string {
	if len(uri) <= maxRequestURI {
		return uri
	}
	uri = uri[:maxRequestURI-len(cutSuffix)]
	if i := strings.LastIndexByte(uri, '%'); i > len(uri)-3 {
		uri = uri[:i]
	}
	return uri + cutSuffix
}

// sourceIPs is the X-Forwarded-For entries, then the peer. Over a limit the
// last ones stay: each hop adds its own at the end.
func sourceIPs(req *http.Request) []string {
	all := allSourceIPs(req)
	first, size := len(all), 0
	for first > 0 && len(all)-first < maxSourceIPs && size+len(all[first-1]) <= maxSourceIPsBytes {
		first--
		size += len(all[first])
	}
	return all[first:]
}

func allSourceIPs(req *http.Request) []string {
	var out []string
	for _, h := range req.Header.Values("X-Forwarded-For") {
		for _, ip := range strings.Split(h, ",") {
			if ip = strings.TrimSpace(ip); ip != "" {
				out = append(out, ip)
			}
		}
	}
	if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil && host != "" {
		out = append(out, host)
	} else if req.RemoteAddr != "" {
		out = append(out, req.RemoteAddr)
	}
	return out
}

type receivedKey struct{}

// ReceivedAt is when Middleware received the request, zero outside it.
func ReceivedAt(ctx context.Context) time.Time {
	t, _ := ctx.Value(receivedKey{}).(time.Time)
	return t
}

// CachedPreview reads namespace's preview label through get at most once per
// ttl. A read that fails is not cached, so the next record retries.
func CachedPreview(get func(ctx context.Context, namespace string) (map[string]string, error), ttl time.Duration) PreviewSource {
	type entry struct {
		sandbox bool
		at      time.Time
	}
	var mu sync.Mutex
	cache := map[string]entry{}
	return func(ctx context.Context, namespace string) (bool, bool) {
		mu.Lock()
		e, hit := cache[namespace]
		mu.Unlock()
		if hit && time.Since(e.at) < ttl {
			return e.sandbox, true
		}
		labels, err := get(ctx, namespace)
		if err != nil {
			return false, false
		}
		e = entry{sandbox: labels[PreviewLabel] == PreviewSandbox, at: time.Now()}
		mu.Lock()
		cache[namespace] = e
		mu.Unlock()
		return e.sandbox, true
	}
}

// The Namespace label that marks a preview sandbox.
const (
	PreviewLabel   = "krateo.io/purpose"
	PreviewSandbox = "preview-sandbox"
)

// denialReasons maps each refusal to the schema's closed-set denial reason. It
// is spelled out rather than converted, so a refusal added without a schema
// value fails TestEveryRefusalHasADenialReason instead of writing an invalid
// one.
var denialReasons = map[config.Refusal]string{
	config.RefusalNameMissing:     audit.DenialReasonNameMissing,
	config.RefusalReserved:        audit.DenialReasonNameReserved,
	config.RefusalNotIssued:       audit.DenialReasonNameNotIssued,
	config.RefusalClaimed:         audit.DenialReasonNameClaimed,
	config.RefusalHeldLegacy:      audit.DenialReasonNameHeldLegacy,
	config.RefusalProvisioned:     audit.DenialReasonNameProvisioned,
	config.RefusalBound:           audit.DenialReasonNameBound,
	config.RefusalSystemGroup:     audit.DenialReasonSystemGroup,
	config.RefusalGroupNotAllowed: audit.DenialReasonGroupNotAllowed,
	config.RefusalPlatformGroup:   audit.DenialReasonPlatformGroup,
	config.RefusalReservedGroup:   audit.DenialReasonReservedGroup,
	// A step-up the verified ID token doesn't prove (authn#132, audit v0.8.0).
	config.RefusalStepUpNotEnabled:      audit.DenialReasonStepupNotEnabled,
	config.RefusalInsufficientAssurance: audit.DenialReasonInsufficientAssurance,
	config.RefusalStaleAuthentication:   audit.DenialReasonStaleAuthentication,
	// A token exchange whose subject never signed in (authn#155, audit
	// v0.15.0). No login refuses with it; /delegate's records map it too.
	config.RefusalNotSignedIn: audit.DenialReasonSubjectNotSignedIn,

	// authn#255: a sign-in by a method that can't prove the second factor its
	// groups need. (One that could and didn't is RefusalInsufficientAssurance.)
	config.RefusalSignInMethodNotAllowed: audit.DenialReasonSignInMethodNotAllowed,

	// authn#260 (audit v0.29.0): the person is blocked on this installation
	// (account_disabled is the identity source's), and the person's sign-in was
	// ended after the token was issued or the request arrived.
	config.RefusalAccountBlocked: audit.DenialReasonAccountBlocked,
	config.RefusalSessionEnded:   audit.DenialReasonSessionEnded,
}

// SignInCause is why authn refused a sign-in before, or instead of, writing a
// credential (authn#254). Every cause maps to a closed-set denial reason in
// signInDenialReasons, and to nothing else: the one place that decides it.
type SignInCause string

const (
	// SignInUnknownAccount: no such account. The record names nothing: what
	// was typed is never written.
	SignInUnknownAccount SignInCause = "unknown_account"
	// SignInBadPassword: the account exists and its secret did not match. The
	// only cause whose record names an account, as stored, as the target.
	SignInBadPassword SignInCause = "bad_password"
	// SignInAmbiguousAccount: more than one directory entry matched.
	SignInAmbiguousAccount SignInCause = "ambiguous_account"
	// SignInCodeRefused: the provider refused the authorization code or the
	// PKCE verifier.
	SignInCodeRefused SignInCause = "code_refused"
	// SignInIDTokenRejected: the ID token did not validate (invalid, expired,
	// wrong issuer or audience).
	SignInIDTokenRejected SignInCause = "id_token_rejected"
	// SignInSubjectTokenInvalid and SignInSubjectTokenExpired: the token
	// presented to /exchange or /pam/exchange did not verify, or had expired.
	SignInSubjectTokenInvalid SignInCause = "subject_token_invalid"
	SignInSubjectTokenExpired SignInCause = "subject_token_expired"
	// SignInAccountDisabled: the right password of a disabled account. The
	// caller is known.
	SignInAccountDisabled SignInCause = "account_disabled"
)

// signInDenialReasons maps each cause to the schema's denial reason. It is
// spelled out, so a cause added without a reason fails
// TestEverySignInCauseHasADenialReason.
var signInDenialReasons = map[SignInCause]string{
	SignInUnknownAccount:      audit.DenialReasonUnknownAccount,
	SignInBadPassword:         audit.DenialReasonBadCredentials,
	SignInAmbiguousAccount:    audit.DenialReasonAmbiguousAccount,
	SignInCodeRefused:         audit.DenialReasonCodeRejected,
	SignInIDTokenRejected:     audit.DenialReasonIdTokenRejected,
	SignInSubjectTokenInvalid: audit.DenialReasonSubjectTokenInvalid,
	SignInSubjectTokenExpired: audit.DenialReasonSubjectTokenExpired,
	SignInAccountDisabled:     audit.DenialReasonAccountDisabled,
}

// statusCauses maps the cause a route answers with (details.causes[0].reason)
// to the sign-in cause it is, for the refusals that need no more than the
// answer says. The strings are the routes' own constants; each route's tests
// pin them.
var statusCauses = map[status.CauseType]SignInCause{
	"AuthorizationCodeRejected": SignInCodeRefused,
	"IDTokenInvalid":            SignInIDTokenRejected,
	"IssuerMismatch":            SignInIDTokenRejected,
	"AudienceMismatch":          SignInIDTokenRejected,
	"TokenExpired":              SignInIDTokenRejected,
}
