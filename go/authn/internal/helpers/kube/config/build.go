package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/configmaps"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type Generator interface {
	// Generate mints a client certificate for user, stores it as a
	// `<username>-clientconfig` Secret and returns the kubeconfig document
	// together with the certificate's REAL expiry. The signer may grant less
	// than the requested duration, so callers must bound anything derived from
	// the credential — the login JWT above all — by the returned notAfter and
	// never by the duration they asked for.
	//
	// strategy is the login strategy issuing the credential; it is recorded on
	// the Secret together with the certificate's groups (see
	// storage.IdentityAnnotations). opts adjust how the Secret is stored; see
	// OwnedBy.
	Generate(strategy storage.Strategy, user userinfo.Info, opts ...IssueOption) (Issued, error)

	// GenerateStepUp mints a short-lived step-up credential (#49) for user,
	// who must have been built by userinfo.NewStepUpUser, and stores it as
	// the `<username>-clientconfig-stepup` Secret. The user's session Secret is
	// not touched, and no kubeconfig is returned. ttl is the requested
	// lifetime. The returned notAfter is the granted one, which bounds the
	// step-up JWT.
	GenerateStepUp(strategy storage.Strategy, user userinfo.Info, ttl time.Duration, opts ...IssueOption) (Issued, error)

	// GenerateDelegated is the credential of a delegated token (authn#167): the
	// stored one when it is exactly this credential and lasts at least ttl, or,
	// with EndWithStored, at least the time given there
	// (Issued.Reused, authn#321; see storedDelegated), else it mints one, a client certificate for exactly user's username and
	// groups, the token's, stored as the Secret storage.DelegatedSecretName
	// names for user and actor (the token's outermost act.sub). Neither the
	// session nor the step-up Secret is touched, and no kubeconfig is
	// returned. The caller has vouched for the exchange; strategy and claim
	// are the person's, recorded on the Secret. ttl is the token's lifetime,
	// requested as at least MinCertDuration. The returned notAfter is the
	// granted expiry, which bounds the delegated token. A credential left as it
	// was (storage.VerbKept) carries its own issue time in Secret.IssuedAt, for
	// the caller's check right before it signs the token.
	GenerateDelegated(strategy storage.Strategy, user userinfo.Info, actor, claim string, ttl time.Duration, opts ...IssueOption) (Issued, error)

	// CheckDelegated runs the checks GenerateDelegated runs before it mints
	// anything, and mints and stores nothing: for a delegated token issued
	// without a credential (spec.delegation.tokenOnlyAudiences). What only
	// minting can meet, such as an admission policy's refusal of the
	// certificate request, doesn't apply to such a token.
	CheckDelegated(strategy storage.Strategy, user userinfo.Info, actor string, opts ...IssueOption) error
}

// MinCertDuration is the shortest certificate the CSR API issues: it refuses
// an expirationSeconds below 600.
const MinCertDuration = 10 * time.Minute

// Issued is the outcome of one Generate or GenerateStepUp, for the caller's
// audit record (AUDIT-4) as much as for its answer.
type Issued struct {
	// Kubeconfig is the session kubeconfig document. Nil for a step-up, and on
	// an error.
	Kubeconfig []byte
	// NotAfter is the certificate's granted expiry, which bounds the JWT.
	NotAfter time.Time
	// Secret names the credential Secret. On success it is the write: the verb
	// sent, the apiserver's status, the stored uid. On a refusal (RefusalOf
	// the error) or a failure before the write, it is the Secret the issuance
	// would have written and the verb it would have sent, with no status. It
	// names the Secret whenever the identity has a username; one without names
	// none.
	Secret storage.Written
	// Claim is the verified identity's claim, storage.EncodeClaim(strategy,
	// issuer, subject): the value the name guard compares and the Secret
	// carries. It is set on success, on a refusal and on a failure alike,
	// since every call follows the identity's verification, so the audit
	// record says whose sign-in it was (krateo.audit.identity.claim, audit
	// v0.15.0). Empty only for an identity with no subject, which nothing is
	// issued to.
	Claim string
	// Methods are the ways the sign-in's validated token said the person
	// proved who they are (SecondFactorProof.Methods), for the audit record.
	// Set on success, on a refusal and on a failure alike; empty when the
	// sign-in says nothing (every method but an OIDC one with
	// spec.secondFactor).
	Methods []string
	// Record records a person's sign-in or step-up (LoginTimes, People), and
	// counts a sign-in (SignIns). Set on success only. The caller runs it once
	// the token is signed and before it answers: it takes seconds at worst, and
	// the check of an ended sign-in (checkAfterWrite) must be the last thing
	// before the token.
	Record func()
	// Reused is whether a delegated credential is the stored one: no certificate
	// was requested and nothing was written, so no issuance is recorded.
	Reused bool
}

// verifiedClaim is user's claim under strategy, or "" when user has no
// subject.
func verifiedClaim(strategy storage.Strategy, user userinfo.Info) string {
	subject := user.GetSubject()
	if subject.ID == "" {
		return ""
	}
	return storage.EncodeClaim(strategy, subject.Issuer, subject.ID)
}

// IssueOption adjusts how one issued credential is stored.
type IssueOption func(*IssueOptions)

// IssueOptions is what a list of IssueOption resolves to.
type IssueOptions struct {
	// Owner becomes the stored Secret's ownerReference (see OwnedBy).
	Owner *metav1.OwnerReference
	// Admit holds the caller's own admission checks (see Admit).
	Admit []func(userinfo.Info) error
	// Log, when set, is the logger of the request the credential is issued
	// for (see Logger).
	Log *zerolog.Logger
	// Principal is the kind of identity a ServiceAccount mapping declares
	// (see AsPrincipal).
	Principal string
	// ScopedGroup is the one group a namespace-scoped delegated identity holds
	// (see ScopedDelegation).
	ScopedGroup string
	// Proof is what the sign-in's validated token said about how the person
	// signed in (see WithSecondFactorProof). The zero value proves nothing.
	Proof SecondFactorProof
	// Arrived is when the request that asks for the credential arrived (see
	// ArrivedAt); zero: when the issuance began.
	Arrived time.Time
	// Until is when the wait for the certificate ends (see AnswerTo); zero:
	// answerby.Default from the wait's start.
	Until time.Time
	// Listener took the request the credential is issued for (see AnswerTo).
	Listener answerby.Listener
	// Iat and CheckIat: the token an exchange vouches for was issued at Iat and
	// must not be older than the person's valid-after (see TokenIssuedAt).
	Iat      time.Time
	CheckIat bool
	// MinRemaining is the least time a stored delegated credential must have
	// left for a token that ends with it (see EndWithStored); zero: the stored
	// credential must last as long as the token.
	MinRemaining time.Duration
	// unusable is the stored delegated credential the write must not keep
	// (storage.AuthInfo.Unusable).
	unusable *storage.SecretVersion
	// validAfter is the owner's, from their Person object, when the name guard
	// admitted them by it (storage.AuthInfo.ValidAfter).
	validAfter string
}

// ArrivedAt tells the generator when the sign-in's request arrived, before it
// read the person's groups from the identity source. If the person's sign-in
// was ended (valid-after) after that, the sign-in is refused SessionEnded: what
// it holds is stale (authn#260). Nothing is stored, or, when it was ended after
// the write, the credential is taken back. Without it the moment is when the
// issuance began.
func ArrivedAt(t time.Time) IssueOption { return func(o *IssueOptions) { o.Arrived = t } }

// AnswerTo ends the issuance's wait for the certificate while ctx's request can
// still be answered (answerby.WaitUntil): past it, the caller is told that the
// issuance failed and nothing is stored. Without it the wait is
// answerby.Default. It also says which listener took the request, by which the
// certificate is counted (internal/issuance).
func AnswerTo(ctx context.Context) IssueOption {
	return func(o *IssueOptions) { o.Until, o.Listener = answerby.WaitUntil(ctx), answerby.ListenerOf(ctx) }
}

// EndWithStored lets GenerateDelegated answer with the stored credential when
// it ends before the token would, but has at least minRemaining left
// (delegation.reuseMinRemaining): the caller then issues a token that ends with
// it. A certificate that is requested lasts as long as without it. Zero, the
// default, asks for a credential that lasts as long as the token.
func EndWithStored(minRemaining time.Duration) IssueOption {
	return func(o *IssueOptions) { o.MinRemaining = minRemaining }
}

// Logger makes the issuance log with l, the request's logger, instead of the
// generator's own: its lines then carry the request's session.id and trace,
// which join them to the request's audit record. They name no identity.
func Logger(l zerolog.Logger) IssueOption {
	return func(o *IssueOptions) { o.Log = &l }
}

// logger is o's request logger, or def.
func (o IssueOptions) logger(def zerolog.Logger) zerolog.Logger {
	if o.Log != nil {
		return *o.Log
	}
	return def
}

// Admit adds an admission check the identity must pass before anything is
// minted, after the reserved-group check and before the second-factor rule
// (GroupNames.checkSecondFactor) and the name guard. A check
// refuses with an error built by Refused, so the refusal reaches the audit
// record as a denial with its reason; any other error is a failure.
func Admit(check func(userinfo.Info) error) IssueOption {
	return func(o *IssueOptions) { o.Admit = append(o.Admit, check) }
}

// NewIssueOptions applies opts in order.
func NewIssueOptions(opts ...IssueOption) IssueOptions {
	var o IssueOptions
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// AsPrincipal records the kind of identity a ServiceAccount mapping declares
// (spec.principal: agent, controller, service) as the stored Secret's
// storage.PrincipalLabel, with exact naming on. It is the serviceaccount
// login's; every other strategy's kind follows from the strategy
// (storage.PrincipalFor), and a mapping is never human whatever it declares.
func AsPrincipal(principal string) IssueOption {
	return func(o *IssueOptions) { o.Principal = principal }
}

// ScopedDelegation marks the credential GenerateDelegated mints as a
// namespace-scoped delegated identity (delegation.policies): its username
// starts with userinfo.ScopedUsernamePrefix and its groups are exactly
// [group], a group under one of the generator's ReservedGroupPrefixes. It is
// the only way an identity carries either, and only POST /delegate, for a
// caller a policy names, passes it.
func ScopedDelegation(group string) IssueOption {
	return func(o *IssueOptions) { o.ScopedGroup = group }
}

// OwnedBy makes owner the stored Secret's ownerReference, so the Kubernetes
// garbage collector deletes the credential with its owner. The serviceaccount
// login passes the identity's ServiceAccount mapping: retiring the mapping then
// retires the credential, with no one else needing delete rights on Secrets.
func OwnedBy(owner metav1.OwnerReference) IssueOption {
	return func(o *IssueOptions) { o.Owner = &owner }
}

type GeneratorOption func(*kubeconfigGenerator)

// LoginRecorder stamps a person's sign-in time (internal/logintimes).
type LoginRecorder interface {
	Record(ctx context.Context, username, claim string) error
}

// LoginTimes makes Issued.Record record each person's successful sign-in with r:
// the time and the one before it, on an object the person can read and not
// write. Without it nothing is recorded.
func LoginTimes(r LoginRecorder) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.loginTimes = r
	}
}

// PersonRecorder records what happens to a person's name on the Person object
// (internal/people): a sign-in, and a step-up. Neither may fail or delay the
// issuance beyond the recorder's own deadline.
type PersonRecorder interface {
	SignedIn(ctx context.Context, username, strategy, principal string, arrived, credentialUntil time.Time, groups []string, claim string)
	SteppedUp(ctx context.Context, username, strategy, principal string, stepUpUntil time.Time)
}

// People makes Issued.Record record each person's sign-in and step-up with r.
// Without it nothing is recorded.
func People(r PersonRecorder) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.people = r
	}
}

// SignInCounter counts a person's successful sign-in by what had become of their
// previous session credential (internal/signinmetrics).
type SignInCounter interface {
	SignedIn(previous storage.Previous)
}

// SignIns makes Issued.Record count each person's successful sign-in with c, and
// no step-up. Without it nothing is counted.
func SignIns(c SignInCounter) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.signIns = c
	}
}

// BlockReader says whether a person is blocked (internal/people.Blocker). A
// read that fails is an error, and the sign-in is refused: it can't tell.
type BlockReader interface {
	Blocked(ctx context.Context, username string) (bool, error)
}

// Blocks makes Generate and GenerateStepUp refuse a person r says is blocked,
// before a credential is minted and again after it is written, when the
// credential is taken back (authn#260). Without it nobody is blocked.
func Blocks(r BlockReader) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.blocks = r
	}
}

// CredentialReaders is told of each credential Secret stored for a person
// (internal/credentialreaders). It bounds its own time and logs its own failure:
// nothing it does changes the issuance.
type CredentialReaders interface {
	Stored(username, secret string)
}

// Readers tells r of every credential of a person, a session's, a step-up's or
// a delegated one, once its Secret is stored and before it is answered with.
// Without it nobody is told.
func Readers(r CredentialReaders) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.readers = r
	}
}

// tellReaders tells the credential readers of w, when it is a person's. It runs
// before the checks that must come last before the token (checkAfterWrite).
func (g *kubeconfigGenerator) tellReaders(strategy storage.Strategy, user userinfo.Info, w storage.Written) {
	if g.readers != nil && isPersonStrategy(strategy) {
		g.readers.Stored(user.GetUserName(), w.Name)
	}
}

// RetiredReader says whether a username is retired (internal/people.Blocker). A
// read that fails is an error, and nothing is issued: it can't tell.
type RetiredReader interface {
	Retired(ctx context.Context, username string) (bool, error)
}

// Retired makes Generate refuse a retired username to an identity that isn't a
// person, too; a person's is refused as a blocked one (Blocks). Without it no
// username is retired.
func Retired(r RetiredReader) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.retired = r
	}
}

// ReservedGroupPrefixes makes every group that starts with one of prefixes,
// and every username that starts with userinfo.ScopedUsernamePrefix, an
// identity no credential is issued to, except the namespace-scoped delegated
// identity a delegation policy grants (ScopedDelegation). The check runs in
// Generate, GenerateStepUp and GenerateDelegated alike, which every login
// path, the OAuth clients' token endpoint and every delegation issue through,
// so no path can mint one. With no prefix (the default) it refuses nothing.
func ReservedGroupPrefixes(prefixes ...string) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.reservedPrefixes = append([]string(nil), prefixes...)
	}
}

// WithGroupNames sets the operator's rule about group names (GroupNames): the
// reserved list, `kubeadm:` for identity sources, and requireFullPath. It
// applies in Generate, GenerateStepUp and GenerateDelegated alike, so no
// sign-in method, client or delegation can mint a credential it refuses. The
// zero rule reserves nothing beyond what is built in.
func WithGroupNames(n GroupNames) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.groupNames = n
	}
}

// WithRefusedNames sets the operator's rule about usernames nobody holds
// (RefusedNames): Generate and GenerateStepUp refuse a person one it matches.
// The zero rule refuses nothing.
func WithRefusedNames(n RefusedNames) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.refusedNames = n
	}
}

func CAData(v string) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.caData = v
	}
}

func ProxyURL(v string) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.proxyURL = v
	}
}

func ClusterName(v string) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.clusterName = v
	}
}

func KubernetesURL(v string) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.kubernetesURL = v
	}
}

func CertDuration(v time.Duration) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.certDuration = v
	}
}

func Log(l zerolog.Logger) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.log = l
	}
}

func Storage(s storage.AuthInfoStorage) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.store = s
	}
}

// Naming sets how the generator names and recognises session Secrets
// (storage.Naming); the zero value, the default, is the legacy naming. It
// applies to the default storage, the name guard and the Secret a refusal's
// record names.
func Naming(n storage.Naming) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.naming = n
	}
}

// Owners makes the name guard ask r whose a username is when it has no session
// Secret of its own (people.keepOwner). Without it only the Secrets say.
func Owners(r storage.OwnerReader) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.owners = r
	}
}

// Lookup replaces the cluster reads the name guard decides from (see
// nameGuard). Tests use it; authn reads the cluster.
func Lookup(l NameLookup) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.lookup = l
	}
}

// CSRClient sets the client the generator sends its CSRs through. Without
// it, one is built from the rest config. A caller's test passes a fake signer
// (configtest.FakeSigner) to run the real generator end to end.
func CSRClient(c kubernetes.Interface) GeneratorOption {
	return func(g *kubeconfigGenerator) {
		g.csrClient = c
	}
}

func NewGenerator(restConfig *rest.Config, opts ...GeneratorOption) Generator {
	gen := &kubeconfigGenerator{
		restconfig: restConfig,
	}

	for _, fn := range opts {
		fn(gen)
	}

	if gen.store == nil {
		if gen.naming.Exact {
			gen.store = storage.NewStore(gen.restconfig, gen.naming)
		} else {
			gen.store = storage.Default(gen.restconfig)
		}
	}
	if gen.lookup == nil {
		l, err := newClusterLookup(gen.restconfig, gen.owners)
		if err != nil {
			gen.lookupErr = err
		} else {
			gen.lookup = l
		}
	}

	return gen
}

var _ Generator = (*kubeconfigGenerator)(nil)

type kubeconfigGenerator struct {
	// clusterMu guards caData and kubernetesURL, which are filled in at the
	// first credential.
	clusterMu     sync.Mutex
	caData        string
	proxyURL      string
	clusterName   string
	kubernetesURL string
	certDuration  time.Duration
	restconfig    *rest.Config
	store         storage.AuthInfoStorage
	log           zerolog.Logger
	lookup        NameLookup
	lookupErr     error
	naming        storage.Naming
	// owners reads the Person objects for the cluster lookup (Owners).
	owners storage.OwnerReader
	// csrClient sends the CSRs. Nil builds one from restconfig; a test sets
	// a fake signer.
	csrClient kubernetes.Interface
	// loginTimes stamps a person's sign-in; nil records nothing.
	loginTimes LoginRecorder
	// people records a person's sign-in and step-up on the Person object; nil
	// records nothing.
	people PersonRecorder
	// signIns counts a person's sign-in; nil counts nothing.
	signIns SignInCounter
	// blocks says whether a person is blocked; nil blocks nobody.
	blocks BlockReader
	// readers is told of each credential stored for a person; nil: nobody is.
	readers CredentialReaders
	// retired says whether a username is retired; nil: none is.
	retired RetiredReader
	// reservedPrefixes are the delegation policies' group prefixes
	// (ReservedGroupPrefixes).
	reservedPrefixes []string
	// groupNames is the operator's rule about group names (GroupNames).
	groupNames GroupNames
	// refusedNames is the operator's rule about usernames nobody holds.
	refusedNames RefusedNames
}

// checkReserved refuses an identity that carries a group under one of the
// generator's reserved prefixes, or a delegated-identity username, unless it
// is exactly the scoped delegated identity (scoped is its one group). It reads
// nothing and runs first, before any other admission check, so the refusal
// is the one reported whatever else the identity would be refused for. The
// answer names neither the group nor the username.
func (g *kubeconfigGenerator) checkReserved(user userinfo.Info, scoped string) error {
	refuse := func(what string) error {
		return refused(RefusalPlatformGroup, status.Refused(status.CauseReservedGroupNotAllowed,
			fmt.Errorf("%s is reserved to the namespace-scoped identities a delegation policy grants; no login, mapping or client may assert it", what)))
	}
	if scoped == "" {
		if p, ok := userinfo.ReservedUsername(user.GetUserName()); ok {
			return refuse("a username starting " + p)
		}
		for _, grp := range user.GetGroups() {
			for _, p := range append(append([]string{}, userinfo.BuiltinReservedGroupPrefixes...), g.reservedPrefixes...) {
				if strings.HasPrefix(Unslash(grp), p) {
					return refuse("a group under the prefix " + p)
				}
			}
		}
		return nil
	}
	// The scoped identity: exactly one group, under a configured prefix, and a
	// delegated username.
	underPrefix := false
	for _, p := range g.reservedPrefixes {
		underPrefix = underPrefix || strings.HasPrefix(scoped, p)
	}
	// The groups are the policy's one, and authn's own delegated marker, once:
	// the marker is the delegation's, never a second grant.
	var rest []string
	marked := 0
	for _, grp := range user.GetGroups() {
		if grp == userinfo.DelegatedGroup {
			marked++
			continue
		}
		rest = append(rest, grp)
	}
	if !underPrefix || !strings.HasPrefix(user.GetUserName(), userinfo.ScopedUsernamePrefix) ||
		marked != 1 || len(rest) != 1 || rest[0] != scoped {
		return status.Failed(status.CauseIssuanceFailed,
			errors.New("a namespace-scoped identity must have a delegated username and exactly one group, under a configured delegation prefix, besides the delegated marker"))
	}
	return nil
}

// admit checks user's groups for `system:` ones, then asks the name guard
// whether user's username may be issued to it, and returns the claim to
// record.
// refuseGroups refuses an identity by its own groups: a system: group, or a
// krateo: group asserted by an identity source. It reads nothing, and runs
// before every admission check (Admit), so the identity is refused for what it
// is before its assurance or a provider's allowedGroups is evaluated: a
// system: group is never reported as a step-up or allowedGroups refusal
// (authn#133 review).
func refuseGroups(names GroupNames, strategy storage.Strategy, user userinfo.Info) error {
	if err := checkSystemGroups(user); err != nil {
		return err
	}
	if err := checkPlatformGroups(strategy, user); err != nil {
		return err
	}
	return names.check(strategy, user)
}

// admit asks the name guard, and notes the owner's valid-after for the write on o.
func (g *kubeconfigGenerator) admit(strategy storage.Strategy, user userinfo.Info, o *IssueOptions, log zerolog.Logger) (string, error) {
	if g.lookupErr != nil {
		return "", fmt.Errorf("building the name guard's cluster client: %w", g.lookupErr)
	}
	guard := nameGuard{lookup: g.lookup, log: log, naming: g.naming, refused: g.refusedNames}
	claim, err := guard.admit(context.Background(), strategy, user)
	o.validAfter = guard.validAfter
	return claim, err
}

func (g *kubeconfigGenerator) Generate(strategy storage.Strategy, userInfo userinfo.Info, opts ...IssueOption) (Issued, error) {
	began := time.Now()
	issued, err := g.generate(strategy, userInfo, opts...)
	issued.Claim = verifiedClaim(strategy, userInfo)
	issued.Methods = NewIssueOptions(opts...).Proof.Methods()
	if err == nil {
		issued.Record = func() {
			o := NewIssueOptions(opts...)
			g.countSignIn(userInfo, issued.Secret.Previous)
			g.recordLogin(userInfo, issued.Claim, o)
			g.recordPerson(strategy, userInfo, arrivedOr(o.Arrived, began), issued.NotAfter, issued.Claim, false)
		}
	}
	return issued, err
}

// recordPerson records a person's sign-in (or, with stepUp, step-up) on the
// Person object. The recorder bounds its own time and logs its own failure, so
// nothing here can fail the issuance. Only a person is recorded: a credential
// for a service identity carries no userinfo.HumanGroup.
func (g *kubeconfigGenerator) recordPerson(strategy storage.Strategy, user userinfo.Info, arrived, notAfter time.Time, claim string, stepUp bool) {
	if g.people == nil || !slices.Contains(user.GetGroups(), userinfo.HumanGroup) {
		return
	}
	principal, _ := storage.PrincipalFor(strategy, "")
	if stepUp {
		g.people.SteppedUp(context.Background(), user.GetUserName(), string(strategy), principal, notAfter)
		return
	}
	g.people.SignedIn(context.Background(), user.GetUserName(), string(strategy), principal, arrived, notAfter, user.GetGroups(), claim)
}

// countSignIn counts a person's successful sign-in (SignIns): a credential for a
// service identity carries no userinfo.HumanGroup.
func (g *kubeconfigGenerator) countSignIn(user userinfo.Info, previous storage.Previous) {
	if g.signIns != nil && slices.Contains(user.GetGroups(), userinfo.HumanGroup) {
		g.signIns.SignedIn(previous)
	}
}

// recordLogin stamps a person's successful sign-in (LoginTimes). A failure is
// logged, without naming anyone, and never fails the sign-in. Only a person's
// sign-in is stamped: a credential for a service identity carries no
// userinfo.HumanGroup.
func (g *kubeconfigGenerator) recordLogin(user userinfo.Info, claim string, o IssueOptions) {
	if g.loginTimes == nil || !slices.Contains(user.GetGroups(), userinfo.HumanGroup) {
		return
	}
	if err := g.loginTimes.Record(context.Background(), user.GetUserName(), claim); err != nil {
		log := o.logger(g.log)
		log.Warn().Err(err).Msg("sign-in times not recorded")
	}
}

func (g *kubeconfigGenerator) generate(strategy storage.Strategy, userInfo userinfo.Info, opts ...IssueOption) (Issued, error) {
	began := time.Now()
	target := g.secretFor(userInfo, false)
	o := NewIssueOptions(opts...)
	log := o.logger(g.log)
	if err := g.checkReserved(userInfo, ""); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := g.checkBlocked(strategy, userInfo, log); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := g.checkGroups(strategy, userInfo, groupsSession, log); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := refuseGroups(g.groupNames, strategy, userInfo); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := o.CheckAdmit(userInfo); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := g.groupNames.checkSecondFactor(strategy, userInfo, o.Proof); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	claim, err := g.admit(strategy, userInfo, &o, log)
	if err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}

	if o.Arrived.IsZero() {
		o.Arrived = began
	}
	certInfo, clusterInfo, notAfter, written, err := g.issue(strategy, userInfo, g.certDuration, false, "", o, claim, log)
	if err != nil {
		return Issued{NotAfter: notAfter, Secret: g.orWouldWrite(written, target, err)}, err
	}
	if err := g.checkAfterWrite(strategy, userInfo, o.Arrived, written, log); err != nil {
		return Issued{NotAfter: notAfter, Secret: written}, err
	}

	c := KubeConfig{
		APIVersion: "v1",
		Kind:       "Config",
		Clusters: Clusters{
			0: {
				Cluster: clusterInfo,
				Name:    g.clusterName,
			},
		},
		Contexts: Contexts{
			0: {
				Context: Context{
					Cluster: g.clusterName,
					User:    userInfo.GetUserName(),
				},
				Name: g.clusterName,
			},
		},
		CurrentContext: g.clusterName,
		Users: Users{
			0: {
				CertInfo: certInfo,
				Name:     userInfo.GetUserName(),
			},
		},
	}

	out, err := json.Marshal(c)
	if err != nil {
		// The Secret is stored; only the response document failed.
		return Issued{NotAfter: notAfter, Secret: written}, fmt.Errorf("converting generated config to json: %w", err)
	}

	return Issued{Kubeconfig: out, NotAfter: notAfter, Secret: written}, nil
}

func (g *kubeconfigGenerator) GenerateStepUp(strategy storage.Strategy, userInfo userinfo.Info, ttl time.Duration, opts ...IssueOption) (Issued, error) {
	issued, err := g.generateStepUp(strategy, userInfo, ttl, opts...)
	issued.Claim = verifiedClaim(strategy, userInfo)
	issued.Methods = NewIssueOptions(opts...).Proof.Methods()
	if err == nil {
		issued.Record = func() { g.recordPerson(strategy, userInfo, time.Time{}, issued.NotAfter, issued.Claim, true) }
	}
	return issued, err
}

func (g *kubeconfigGenerator) generateStepUp(strategy storage.Strategy, userInfo userinfo.Info, ttl time.Duration, opts ...IssueOption) (Issued, error) {
	began := time.Now()
	target := g.secretFor(userInfo, true)
	o := NewIssueOptions(opts...)
	log := o.logger(g.log)
	if err := g.checkReserved(userInfo, ""); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := g.checkBlocked(strategy, userInfo, log); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := g.checkGroups(strategy, userInfo, groupsStepUp, log); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := refuseGroups(g.groupNames, strategy, userInfo); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := o.CheckAdmit(userInfo); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	if err := g.groupNames.checkSecondFactor(strategy, userInfo, o.Proof); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	claim, err := g.admit(strategy, userInfo, &o, log)
	if err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	o.Arrived = arrivedOr(o.Arrived, began)
	// A step-up credential has no owner: it expires, and the sweep deletes it.
	_, _, notAfter, written, err := g.issue(strategy, userInfo, ttl, true, "", IssueOptions{Principal: o.Principal, Arrived: o.Arrived, Until: o.Until, Listener: o.Listener, validAfter: o.validAfter}, claim, log)
	if err != nil {
		return Issued{NotAfter: notAfter, Secret: g.orWouldWrite(written, target, err)}, err
	}
	if err := g.checkAfterWrite(strategy, userInfo, o.Arrived, written, log); err != nil {
		return Issued{NotAfter: notAfter, Secret: written}, err
	}
	return Issued{NotAfter: notAfter, Secret: written}, nil
}

// arrivedOr is t, or def when t is not set.
func arrivedOr(t, def time.Time) time.Time {
	if t.IsZero() {
		return def
	}
	return t
}

func (g *kubeconfigGenerator) GenerateDelegated(strategy storage.Strategy, userInfo userinfo.Info, actor, claim string, ttl time.Duration, opts ...IssueOption) (Issued, error) {
	target := ""
	if userInfo.GetUserName() != "" && actor != "" {
		target = storage.DelegatedSecretName(userInfo.GetUserName(), actor, userInfo.GetGroups())
	}
	if err := g.CheckDelegated(strategy, userInfo, actor, opts...); err != nil {
		return Issued{Secret: g.wouldWrite(target)}, err
	}
	o := NewIssueOptions(opts...)
	log := o.logger(g.log)
	stored, unusable, ok := g.storedDelegated(strategy, userInfo, target, actor, claim, ttl, o, log)
	if ok {
		g.tellReaders(strategy, userInfo, stored.Secret)
		return stored, nil
	}
	_, _, notAfter, written, err := g.issue(strategy, userInfo, max(ttl, MinCertDuration), false, actor, IssueOptions{Principal: o.Principal, Until: o.Until, Listener: o.Listener, unusable: unusable}, claim, log)
	if err != nil {
		return Issued{NotAfter: notAfter, Secret: g.orWouldWrite(written, target, err)}, err
	}
	return Issued{NotAfter: notAfter, Secret: written}, nil
}

func (g *kubeconfigGenerator) CheckDelegated(strategy storage.Strategy, userInfo userinfo.Info, actor string, opts ...IssueOption) error {
	o := NewIssueOptions(opts...)
	if actor == "" {
		return status.Failed(status.CauseIssuanceFailed, errors.New("a delegated credential needs its actor"))
	}
	// The token's groups are the certificate's, as they are: a reserved one,
	// which no delegated token carries, is refused rather than dropped, so the
	// two can never differ (endpoints.CheckDelegatedCredential). userinfo
	// drops reserved groups as it builds the identity, so a dropped one is
	// refused too: the caller's groups weren't the ones it would mint.
	if len(userInfo.DroppedGroups()) > 0 {
		return status.Failed(status.CauseIssuanceFailed,
			fmt.Errorf("a delegated credential can't carry a %s group", userinfo.ReservedGroupPrefix))
	}
	if err := g.checkReserved(userInfo, o.ScopedGroup); err != nil {
		return err
	}
	if err := g.checkGroups(strategy, userInfo, groupsDelegated, o.logger(g.log)); err != nil {
		return err
	}
	// The scoped delegated identity's one group is a delegation policy's, which
	// checkReserved vetted; every other delegated credential carries a person's
	// or a service's groups, which the installation may have reserved since
	// they were issued.
	if o.ScopedGroup == "" {
		if err := g.groupNames.check(strategy, userInfo); err != nil {
			return err
		}
	}
	return requireDelegatedMarker(userInfo)
}

// CheckAdmit runs o's admission checks (Admit) on user, in order, and returns
// the first refusal.
func (o IssueOptions) CheckAdmit(user userinfo.Info) error {
	for _, check := range o.Admit {
		if err := check(user); err != nil {
			return err
		}
	}
	return nil
}

// wouldWrite names the Secret an issuance that stopped before writing would
// have written, with the verb it would have sent: update when the Secret
// exists (Put's create is answered 409 and it updates), create otherwise. When
// the namespace or the Secret can't be read, the verb is left empty rather
// than guessed.
func (g *kubeconfigGenerator) wouldWrite(name string) storage.Written {
	w := storage.Written{Name: name}
	if ns, err := util.GetOperatorNamespace(); err == nil {
		w.Namespace = ns
	}
	if name == "" || w.Namespace == "" || g.lookup == nil {
		// With no name (an identity with no username) only the namespace is
		// known; without the namespace or a lookup the Secret can't be read.
		// Either way the verb isn't known, so it is left empty.
		return w
	}
	sec, err := g.lookup.Secret(context.Background(), name)
	switch {
	case err != nil:
	case sec != nil:
		w.Verb = "update"
	default:
		w.Verb = "create"
	}
	return w
}

// secretFor is name(user's username), or "" for an identity with no username,
// which no Secret can be named for.
func secretFor(user userinfo.Info, name func(string) string) string {
	if user.GetUserName() == "" {
		return ""
	}
	return name(user.GetUserName())
}

// secretFor is the Secret a refused or failed issuance's record names, as g's
// naming names it (storage.Naming): the step-up one when stepUp. It names a
// Secret only when that name is the username's own; otherwise the record
// names the Secret resource without a name, as name_missing does, so a query
// for another user's Secret never shows refusals of names that were never
// theirs:
//   - legacy naming: "" unless the derivation leaves the username unchanged
//     (storage.OwnsDerivedName, authn#138);
//   - exact naming: "" for a username its Secrets can't be named after exactly
//     (audit's name_not_issued rule).
//
// It names only the would-be Secret of a record: an issuance that stores one
// reports the Secret it actually wrote.
func (g *kubeconfigGenerator) secretFor(user userinfo.Info, stepUp bool) string {
	if !g.naming.Exact {
		if !storage.OwnsDerivedName(user.GetUserName()) {
			return ""
		}
		if stepUp {
			return secretFor(user, storage.StepUpSecretName)
		}
		return secretFor(user, storage.ClientConfigSecretName)
	}
	if !g.naming.Issuable(user.GetUserName()) {
		return ""
	}
	if stepUp {
		return secretFor(user, g.naming.StepUpName)
	}
	return secretFor(user, g.naming.SessionName)
}

// orWouldWrite is what a failed or refused issuance's record names: written
// when Put sent a request, else wouldWrite(name). A refusal at the write
// (another identity's claim, or an unclaimed Secret holding another name's
// certificate) is a refusal like the guard's: when name is "", the username's
// Secret name isn't its own (secretFor), so the record names the Secret
// resource without a name or a verb, even though Put read the Secret under the
// rewritten name, which may be another user's (authn#138). A failure keeps
// naming the Secret Put actually wrote to.
func (g *kubeconfigGenerator) orWouldWrite(written storage.Written, name string, err error) storage.Written {
	if name == "" && RefusalOf(err) != "" {
		return g.wouldWrite("")
	}
	if written.Verb != "" {
		return written
	}
	return g.wouldWrite(name)
}

// checkGroups refuses, before anything is minted, an identity whose groups
// can't be issued. Reserved groups (userinfo.ReservedGroupPrefix) are authn's
// to grant: the ones an identity source tried to assert are reported, a
// session credential may carry none, and a step-up credential must carry one.
// A session identity that still has one was built without userinfo's guard,
// and must fail loudly rather than be granted.
func (g *kubeconfigGenerator) checkGroups(strategy storage.Strategy, userInfo userinfo.Info, kind groupsKind, log zerolog.Logger) error {
	stepUp := kind == groupsStepUp
	// An identity whose groups cannot be recorded faithfully on its Secret
	// must not be issued at all.
	if err := storage.ValidateGroups(userInfo.GetGroups()); err != nil {
		return err
	}

	if dropped := userInfo.DroppedGroups(); len(dropped) > 0 {
		// The groups are the person's: the line counts them.
		log.Warn().
			Int("dropped", len(dropped)).
			Msg("dropped reserved groups asserted by the identity source")
	}

	reserved, human, delegated := 0, 0, 0
	for _, grp := range userInfo.GetGroups() {
		if grp == userinfo.HumanGroup {
			human++
			continue
		}
		if grp == userinfo.DelegatedGroup {
			delegated++
			continue
		}
		if !userinfo.IsReserved(grp) {
			continue
		}
		if !stepUp {
			return fmt.Errorf("a group carries the %s prefix, which is reserved to authn and cannot be issued by a login", userinfo.ReservedGroupPrefix)
		}
		reserved++
	}
	if stepUp && reserved == 0 {
		return fmt.Errorf("a step-up credential must carry a %s group", userinfo.ReservedGroupPrefix)
	}
	// The human marker is a person's sign-in's, positively matched by
	// admission policies: no credential of a service or a delegation may carry
	// it. (The four person strategies add it, through userinfo.NewHumanUser.)
	person := isPersonStrategy(strategy) && kind != groupsDelegated
	if human > 0 && !person {
		return fmt.Errorf("a group %s marks a person's sign-in and cannot be issued to a service or delegated credential", userinfo.HumanGroup)
	}
	// The delegated marker is the delegation's, positively matched by admission
	// policies: only a delegated credential carries it, and every one carries
	// it once, so the token's groups and the certificate's never differ.
	if kind != groupsDelegated && delegated > 0 {
		return fmt.Errorf("a group %s marks a delegated credential and cannot be issued to a sign-in", userinfo.DelegatedGroup)
	}
	return nil
}

// requireDelegatedMarker refuses a delegated identity that doesn't carry
// userinfo.DelegatedGroup exactly once: every delegated credential carries it,
// so the token's groups and the certificate's never differ, and a reader's
// check (endpoints.CheckDelegatedCredential) finds them the same.
func requireDelegatedMarker(userInfo userinfo.Info) error {
	n := 0
	for _, grp := range userInfo.GetGroups() {
		if grp == userinfo.DelegatedGroup {
			n++
		}
	}
	if n != 1 {
		return status.Failed(status.CauseIssuanceFailed,
			fmt.Errorf("a delegated credential must carry the group %s exactly once", userinfo.DelegatedGroup))
	}
	return nil
}

// groupsKind is the kind of credential checkGroups checks the groups of.
type groupsKind int

const (
	groupsSession groupsKind = iota
	groupsStepUp
	groupsDelegated
)

// isPersonStrategy reports whether strategy signs a person in interactively.
func isPersonStrategy(strategy storage.Strategy) bool {
	switch strategy {
	case storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC:
		return true
	}
	return false
}

// issue mints a certificate for userInfo valid for duration and stores it as
// the user's session or step-up credential.
func (g *kubeconfigGenerator) issue(strategy storage.Strategy, userInfo userinfo.Info, duration time.Duration, stepUp bool, actor string, o IssueOptions, claim string, log zerolog.Logger) (CertInfo, ClusterInfo, time.Time, storage.Written, error) {
	certInfo, clusterInfo, notAfter, err := g.generateCertAndClusterInfo(userInfo, duration, o, log)
	if err != nil {
		return certInfo, clusterInfo, notAfter, storage.Written{}, err
	}

	written, err := g.storeCertAndClusterInfo(strategy, userInfo.GetUserName(), certInfo, clusterInfo, stepUp, actor, o.Owner, o.Principal, claim, o)
	switch {
	case errors.Is(err, storage.ErrClaimedByAnother):
		// Another identity claimed the name between the guard and this write.
		// The certificate just minted is never stored or returned.
		log.Warn().Str("strategy", string(strategy)).Str("refusal", string(RefusalClaimed)).
			Err(err).Msg("username refused")
		err = refused(RefusalClaimed, status.RefusedPrivately(status.CauseUsernameUnavailable, errUsernameUnavailable, err))
	case errors.Is(err, storage.ErrSessionEnded):
		// The person's sign-in was ended after this request arrived: what it
		// read (their groups) is stale, and nothing was stored.
		err = endedWhileUnderWay(strategy, storage.SessionEndedUntil(err), log)
	case errors.Is(err, storage.ErrHeldByAnother):
		// The unclaimed Secret under this name holds another name's
		// certificate: never replaced.
		log.Warn().Str("strategy", string(strategy)).Str("refusal", string(RefusalHeldLegacy)).
			Err(err).Msg("username refused")
		err = refused(RefusalHeldLegacy, status.RefusedPrivately(status.CauseUsernameUnavailable, errUsernameUnavailable, err))
	}
	if err != nil && !errors.Is(err, storage.ErrClaimedByAnother) && !errors.Is(err, storage.ErrHeldByAnother) {
		err = policyRefusal(err, written)
	}
	if err == nil && !written.NotAfter.IsZero() {
		// A delegated credential's stored certificate may be an earlier,
		// longer one (authn#181): it bounds the token, not the one just minted.
		notAfter = written.NotAfter
	}
	if err == nil {
		g.tellReaders(strategy, userInfo, written)
	}
	return certInfo, clusterInfo, notAfter, written, err
}

func (g *kubeconfigGenerator) storeCertAndClusterInfo(strategy storage.Strategy, name string, certInfo CertInfo, clusterInfo ClusterInfo, stepUp bool, actor string, owner *metav1.OwnerReference, principal, claim string, o IssueOptions) (storage.Written, error) {
	nfo := storage.AuthInfo{
		Arrived: o.Arrived, ValidAfter: o.validAfter,
		Unusable:  o.unusable,
		Actor:     actor,
		Claim:     claim,
		Owner:     owner,
		Principal: principal,
		StepUp:    stepUp,
		Strategy:  strategy,
		CertData:  certInfo.ClientCertificateData,
		KeyData:   certInfo.ClientKeyData,
		CAData:    clusterInfo.CertificateAuthorityData,
		Server:    clusterInfo.Server,
		ProxyURL:  clusterInfo.ProxyURL,
	}

	return g.store.Put(name, &nfo)
}

// clusterInfo is where the cluster is, as every credential is stored with it:
// what the generator was given, else what the pod reads of its own cluster.
func (g *kubeconfigGenerator) clusterInfo() (ClusterInfo, error) {
	g.clusterMu.Lock()
	ca, server := g.caData, g.kubernetesURL
	g.clusterMu.Unlock()
	if len(ca) == 0 {
		var err error
		if ca, err = configmaps.CACrt(context.Background(), g.restconfig); err != nil {
			return ClusterInfo{}, err
		}
	}
	if len(server) == 0 {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if len(host) == 0 || len(port) == 0 {
			return ClusterInfo{}, rest.ErrNotInCluster
		}
		server = "https://" + net.JoinHostPort(host, port)
	}
	g.clusterMu.Lock()
	g.caData, g.kubernetesURL = ca, server
	g.clusterMu.Unlock()
	// ProxyURL is not set: no credential carries the generator's.
	return ClusterInfo{CertificateAuthorityData: ca, Server: server}, nil
}

func (g *kubeconfigGenerator) generateCertAndClusterInfo(userInfo userinfo.Info, duration time.Duration, o IssueOptions, log zerolog.Logger) (certInfo CertInfo, clusterInfo ClusterInfo, notAfter time.Time, err error) {
	cluster, err := g.clusterInfo()
	if err != nil {
		return certInfo, clusterInfo, notAfter, err
	}

	cli := g.csrClient
	if cli == nil {
		cs, err := kubernetes.NewForConfig(g.restconfig)
		if err != nil {
			return certInfo, clusterInfo, notAfter, err
		}
		cli = cs
	}

	cert, key, leaf, err := generateClientCertAndKey(cli, log, generateClientCertAndKeyOpts{
		userID:   userInfo.GetID(),
		username: userInfo.GetUserName(),
		groups:   userInfo.GetGroups(),
		duration: duration,
		until:    o.Until,
		listener: o.Listener,
	})
	if err != nil {
		return certInfo, clusterInfo, notAfter, err
	}
	notAfter = leaf.NotAfter

	clusterInfo = cluster

	certInfo.ClientCertificateData = cert
	certInfo.ClientKeyData = key

	return
}
