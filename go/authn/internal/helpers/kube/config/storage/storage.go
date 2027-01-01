package storage

import (
	"context"
	stderrors "errors"
	"fmt"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/secrets"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/kubeutil"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

const (
	ClientCertLabel = "client-certificate-data"
	ClientKeyLabel  = "client-key-data"
	CALabel         = "certificate-authority-data"
	ProxyUrlLabel   = "proxy-url"
	ServerUrlLabel  = "server-url"

	// NotBeforeAnnotation and NotAfterAnnotation record the validity window the
	// signer actually GRANTED, which can be far shorter than the one requested
	// (see internal/helpers/kube/certinfo.go). They are the only place the real
	// expiry of a stored credential is observable without decoding the Secret.
	NotBeforeAnnotation = "authn.krateo.io/certificate-not-before"
	NotAfterAnnotation  = "authn.krateo.io/certificate-not-after"

	// IssuedAtAnnotation is when the credential a Secret holds was issued: RFC 3339,
	// UTC, whole seconds. A write that replaces the credential sets it; a write
	// that keeps the stored one (a delegated credential that is not shortened)
	// leaves it, so it always describes the credential that is stored. It is
	// not authorization content: changing it is no change an audit record is
	// owed for.
	IssuedAtAnnotation = "authn.krateo.io/issued-at"
)

// now is the clock of the issued-at annotation and of previousCredential; tests
// replace it.
var now = time.Now

// IssuedAt is the value of IssuedAtAnnotation for a credential issued now.
func IssuedAt() string { return now().UTC().Truncate(time.Second).Format(time.RFC3339) }

// IssuedAtOf is when the credential sec holds was issued, or the zero time when
// it doesn't say or can't be read.
func IssuedAtOf(sec *corev1.Secret) time.Time {
	at, err := time.Parse(time.RFC3339, sec.GetAnnotations()[IssuedAtAnnotation])
	if err != nil {
		return time.Time{}
	}
	return at
}

// CertValidityAnnotations reports the granted validity window of a base64-PEM
// client certificate, ready to be stamped onto the Secret that stores it. An
// unparseable certificate yields no annotations rather than an error: the
// annotations are observability, never a precondition for storing a credential.
func CertValidityAnnotations(certData string) map[string]string {
	crt, err := kube.ParseCertificateBase64(certData)
	if err != nil {
		return nil
	}

	return map[string]string{
		NotBeforeAnnotation: crt.NotBefore.UTC().Format(time.RFC3339),
		NotAfterAnnotation:  crt.NotAfter.UTC().Format(time.RFC3339),
	}
}

// ClientConfigSecretName names the Secret holding username's session
// credential. The name is plumbing's endpoints.SecretName, its one
// definition, which consumers such as snowplow and core-provider share.
func ClientConfigSecretName(username string) string {
	return endpoints.SecretName(username)
}

// OwnsDerivedName reports whether ClientConfigSecretName(username) is
// username's own name: the derivation (endpoints.SecretName, which is
// kubeutil.MakeDNS1123Compatible plus the suffix) leaves the username
// unchanged. Otherwise the derived name is a rewrite (Alice@Example and
// alice:example both become aliceexample-clientconfig), which can be another
// username's Secret. An audit record of a refusal or a check names the
// derived Secret only when this holds, else the Secret resource without a
// name (snowplow's rule, authn#138). The condition is the derivation's own
// transform, so the two can't drift. An empty username owns nothing.
func OwnsDerivedName(username string) bool {
	return username != "" && kubeutil.MakeDNS1123Compatible(username) == username
}

// StepUpSecretName names the Secret holding username's short-lived step-up
// credential (#49). It ends in "-clientconfig-stepup", which no session
// Secret name can: those always end in "-clientconfig". So no username's
// session Secret can collide with another username's step-up Secret, and
// nothing that lists session credentials by the "-clientconfig" suffix picks
// one up.
func StepUpSecretName(username string) string {
	return ClientConfigSecretName(username) + "-stepup"
}

// stepUpSuffix ends every StepUpSecretName and no session Secret name.
const stepUpSuffix = endpoints.ClientConfigSuffix + "-stepup"

// IsStepUpSecretName reports whether a Secret name is a step-up credential's.
func IsStepUpSecretName(name string) bool {
	return strings.HasSuffix(name, stepUpSuffix) && len(name) > len(stepUpSuffix)
}

type AuthInfo struct {
	Server   string `json:"server"`
	ProxyURL string `json:"proxy-url,omitempty"`
	CAData   string `json:"certificate-authority-data"`
	CertData string `json:"client-certificate-data"`
	KeyData  string `json:"client-key-data"`

	// Strategy is the login strategy that issued this credential. It is
	// recorded as an annotation on the Secret, never in the kubeconfig.
	Strategy Strategy `json:"-"`

	// Claim, when set, is recorded as ClaimAnnotation: the identity this
	// username was issued to (EncodeClaim).
	Claim string `json:"-"`

	// StepUp stores the credential as the user's step-up credential
	// (StepUpSecretName) instead of their session credential.
	StepUp bool `json:"-"`

	// Owner, when set, becomes the Secret's only ownerReference, so the
	// Kubernetes garbage collector deletes the credential once its owner is
	// gone. A service identity's Secret is owned by its ServiceAccount mapping.
	// It must name an object in the operator namespace by its current
	// UID: an owner the collector can't find makes it delete the Secret.
	Owner *metav1.OwnerReference `json:"-"`

	// Actor, when set, stores the credential as the one issued with a
	// delegated token for this person through this actor (authn#167): the
	// Secret endpoints.DelegatedSecretName(name, Actor), carrying
	// endpoints.ActorAnnotation. Neither the session nor the step-up
	// credential is touched. It can't be combined with StepUp or Owner.
	Actor string `json:"-"`

	// Principal is the kind of identity a ServiceAccount mapping declares
	// (spec.principal), recorded as PrincipalLabel with exact naming on. Other
	// strategies' kind follows from the strategy (PrincipalFor).
	Principal string `json:"-"`

	// Arrived is when the request that asks for this credential arrived, zero
	// when it isn't known. With it, a write finds the person's valid-after
	// later than the request and stores nothing (ErrSessionEnded): the sign-in
	// read the person's groups before the sign-in was ended, and what it holds
	// is stale (authn#260).
	Arrived time.Time `json:"-"`

	// ValidAfter is the valid-after the person's Person object says, for a write
	// that makes their Secret anew; "" for none. It counts like one on a Secret of
	// theirs: the later one is kept, and a request that arrived before it stores
	// nothing.
	ValidAfter string `json:"-"`

	// Unusable, when set, is the version of the stored delegated credential that
	// the caller read and found no token may be served by. Put never keeps that
	// version. Any other version is judged as always.
	Unusable *SecretVersion `json:"-"`
}

// SecretVersion names one version of a Secret.
type SecretVersion struct{ UID, ResourceVersion string }

// is reports whether sec is that version. No version is no Secret's.
func (v *SecretVersion) is(sec *corev1.Secret) bool {
	return v != nil && v.UID == string(sec.UID) && v.ResourceVersion == sec.ResourceVersion
}

// VerbKept is Written.Verb of a delegated credential that was read and left as
// it is.
const VerbKept = "kept"

// AuthInfoStorage stores issued credentials. authn never reads one back over
// HTTP: the Secrets are read in-cluster, under RBAC.
type AuthInfoStorage interface {
	// Put stores nfo and reports the write. On an error, Written still names
	// the Secret and, when a request was sent, its verb and the apiserver's
	// status code.
	Put(name string, nfo *AuthInfo) (Written, error)
}

// Written is one credential write: the Secret, the verb that was sent for it,
// and the apiserver's answer (AUDIT-4: an audit record names the object authn
// wrote and the verb it sent). Names only, never data.
type Written struct {
	Namespace string
	Name      string
	// UID and ResourceVersion are the stored Secret's, empty when nothing was
	// stored.
	UID             string
	ResourceVersion string
	// Verb is "create" or "update", the request that stored the Secret or
	// failed to. An existing Secret is first answered 409 to its create; that
	// is a step, not the write, so the verb is update. Empty when nothing was
	// sent. A delegated credential that outlives the new one, or that is used
	// again without a new one, is "kept" (VerbKept): the Secret was read and
	// nothing was written.
	Verb string
	// StatusCode is the apiserver's HTTP status for that request, 0 when no
	// response arrived.
	StatusCode int
	// NotAfter is the expiry of the certificate the Secret holds after the
	// write, set by a delegated credential's (authn#181): the new one's, or
	// the existing one's when it was kept. Zero otherwise.
	NotAfter time.Time
	// IssuedAt is when the credential was issued that a delegated Secret had and
	// kept, zero when it doesn't say. Set only with VerbKept.
	IssuedAt time.Time
	// PreviousLogin is when the session credential this write replaced was
	// issued: the person's sign-in before this one. Zero at a first sign-in,
	// and when the replaced one doesn't say or came from another strategy.
	PreviousLogin time.Time
	// Previous is what had become of the person's session credential before this
	// one. Set by the write of a person's sign-in that stored one, else zero.
	Previous Previous
	// Blocked is whether the Secret stored carries the block
	// (BlockedAnnotation): one set between the check and the write.
	Blocked bool
}

func Default(rc *rest.Config) AuthInfoStorage {
	return &secretStore{rc: rc}
}

// NewStore is Default naming the Secrets as naming says: with exact naming on,
// a Secret is written under Naming.SessionName (or StepUpName), carries the
// identity keys (ExactIdentity), and an existing Secret under that name that
// isn't the username's (endpoints.OwnsSecret) is never overwritten.
func NewStore(rc *rest.Config, naming Naming) AuthInfoStorage {
	return &secretStore{rc: rc, naming: naming}
}

var _ AuthInfoStorage = (*secretStore)(nil)

type secretStore struct {
	rc     *rest.Config
	naming Naming
}

func (st *secretStore) Put(name string, nfo *AuthInfo) (Written, error) {
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		return Written{}, fmt.Errorf("unable to resolve service namespace: %w", err)
	}

	if nfo.Actor != "" {
		return st.putDelegated(ns, name, nfo)
	}

	sec := corev1.Secret{}
	if nfo.StepUp {
		sec.SetName(st.naming.StepUpName(name))
	} else {
		sec.SetName(st.naming.SessionName(name))
	}
	sec.SetNamespace(ns)
	w := Written{Namespace: ns, Name: sec.Name}
	identity, err := IdentityAnnotations(nfo.Strategy, nfo.CertData)
	if err != nil {
		return w, err
	}
	annotations := CertValidityAnnotations(nfo.CertData)
	if annotations == nil {
		annotations = map[string]string{}
	}
	for k, v := range identity {
		annotations[k] = v
	}
	if nfo.Claim != "" {
		annotations[ClaimAnnotation] = nfo.Claim
	}
	annotations[IssuedAtAnnotation] = IssuedAt()
	if st.naming.Exact {
		// The username is the authenticated identity's, never parsed from a
		// Secret name (authn#140, authn#144).
		ann, labels := ExactIdentity(nfo.Strategy, nfo.Principal, name)
		for k, v := range ann {
			annotations[k] = v
		}
		sec.SetLabels(labels)
	}
	sec.SetAnnotations(annotations)
	if nfo.Owner != nil {
		sec.SetOwnerReferences([]metav1.OwnerReference{*nfo.Owner})
	}
	sec.StringData = map[string]string{
		CALabel:         nfo.CAData,
		ClientCertLabel: nfo.CertData,
		ClientKeyLabel:  nfo.KeyData,
		ServerUrlLabel:  nfo.Server,
		ProxyUrlLabel:   nfo.ProxyURL,
	}

	// What the person's other session Secrets say, before anything is stored: a
	// step-up copies the session's valid-after and block, and the first write
	// under the exact name the legacy Secret's. A request that arrived before
	// the limit stores nothing, whether or not the target exists yet.
	keep, blocked, other, err := st.sessionLimits(ns, name, sec.Name, nfo)
	if err != nil {
		if stderrors.Is(err, ErrClaimedByAnother) {
			w.Verb = "create" // nothing sent; it is what this login would have
		}
		return w, err
	}
	setLimits(annotations, keep, blocked)

	// The Secret is named after its user, and so are the apiserver's errors
	// about it: each one returned is wrapped to name neither (kerr).
	code, err := secrets.Create(context.TODO(), st.rc, &sec)
	if err == nil {
		w.Previous = previousCredential(nil, other, name, keep, SplitGroups(identity[GroupsAnnotation]), nfo)
		return written(w, "create", code, &sec), nil
	}

	if !errors.IsAlreadyExists(err) {
		return written(w, "create", code, nil), kerr.Wrap("creating the credential Secret", err)
	}

	return st.replace(ns, name, &sec, nfo, w)
}

// previousLogin is when the credential in have was issued. A name that moved to
// a new identity (docs/behavior.md) keeps its Secret, so a credential of another
// strategy says nothing about this person.
func previousLogin(have *corev1.Secret, strategy Strategy) time.Time {
	ann := have.GetAnnotations()
	if ann[StrategyAnnotation] != string(strategy) {
		return time.Time{}
	}
	at, _ := time.Parse(time.RFC3339, ann[IssuedAtAnnotation])
	return at
}

// ErrSessionEnded: the person's sign-in was ended (valid-after) after the
// request that asks for this credential arrived. Nothing was stored. The
// person signs in again.
var ErrSessionEnded = stderrors.New("the sign-in was ended while this request was under way")

// sessionEndedError is ErrSessionEnded with the valid-after that refused.
type sessionEndedError struct{ limit time.Time }

func (e sessionEndedError) Error() string        { return ErrSessionEnded.Error() }
func (e sessionEndedError) Is(target error) bool { return target == ErrSessionEnded }

// SessionEndedUntil is the valid-after behind an ErrSessionEnded: a request that
// arrives from then on is no longer refused by it. The zero time when err says
// none.
func SessionEndedUntil(err error) time.Time {
	var e sessionEndedError
	if stderrors.As(err, &e) {
		return e.limit
	}
	return time.Time{}
}

// ErrValidAfterUnreadable: the annotation is on the Secret and can't be parsed.
// A limit that can't be read is not "no limit": nothing is stored.
var ErrValidAfterUnreadable = stderrors.New("the valid-after of the credential Secret can't be read")

// validAfterOf is what have says about valid-after: the value to keep ("" for
// none) and an error when the request, which arrived at arrived (zero: not
// known), is older than it (ErrSessionEnded) or the value can't be read.
func validAfterOf(have *corev1.Secret, arrived time.Time) (string, error) {
	if have == nil {
		return "", nil
	}
	raw, ok := have.GetAnnotations()[endpoints.ValidAfterAnnotation]
	if !ok {
		return "", nil
	}
	return checkLimit(raw, arrived)
}

// checkLimit is validAfterOf for the value raw.
func checkLimit(raw string, arrived time.Time) (string, error) {
	limit, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return "", ErrValidAfterUnreadable
	}
	if !arrived.IsZero() && arrived.Before(limit) {
		return "", sessionEndedError{limit: limit}
	}
	return raw, nil
}

// sessionLimits is what username's session Secrets say, under every name one
// may have (naming.SessionNames) except skip, which the caller judges itself:
// the latest valid-after and the block, "" for none. A person can have two, the
// legacy one and the exact one, and the limit may be on either. A Secret that
// isn't the username's (a lossy legacy name) is not consulted: its limits are
// another person's.
//
// One that is the username's with another identity's claim refuses the write
// (ErrClaimedByAnother): the name moved to that identity since the name guard
// was asked, and a Secret written now beside it would keep both out.
//
// The valid-after of the Person object, when nfo brings it, counts as well.
//
// other is the first of these Secrets that is the username's, nil for none.
func (st *secretStore) sessionLimits(ns, username, skip string, nfo *AuthInfo) (keep, blocked string, other *corev1.Secret, err error) {
	if nfo.ValidAfter != "" {
		if keep, err = checkLimit(nfo.ValidAfter, nfo.Arrived); err != nil {
			return "", "", nil, err
		}
	}
	for _, n := range st.naming.SessionNames(username) {
		if n == skip {
			continue
		}
		have, err := secrets.Get(context.TODO(), st.rc, &core.SecretKeySelector{Name: n, Namespace: ns})
		if errors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return "", "", nil, kerr.Wrap("reading the person's session Secret", err)
		}
		if !st.naming.Owns(have, username) {
			continue
		}
		v, err := validAfterOf(have, nfo.Arrived)
		if err != nil {
			return "", "", nil, err
		}
		if c := have.GetAnnotations()[ClaimAnnotation]; c != "" && nfo.Claim != "" && !SameClaim(c, nfo.Claim) {
			return "", "", nil, fmt.Errorf("%w: the claim on the person's other session Secret belongs to another identity", ErrClaimedByAnother)
		}
		keep = laterValidAfter(keep, v)
		if blocked == "" {
			blocked = have.GetAnnotations()[BlockedAnnotation]
		}
		if other == nil {
			other = have
		}
	}
	return keep, blocked, other, nil
}

// setLimits writes valid-after and the block on annotations, and removes the
// one that is "".
func setLimits(annotations map[string]string, keep, blocked string) {
	for k, v := range map[string]string{endpoints.ValidAfterAnnotation: keep, BlockedAnnotation: blocked} {
		if v != "" {
			annotations[k] = v
		} else {
			delete(annotations, k)
		}
	}
}

// laterValidAfter is the later of two valid-after values written by this
// package ("" for none); both were already parsed by validAfterOf.
func laterValidAfter(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	if later, err := endpoints.LaterValidAfter(a, b); err == nil {
		return later
	}
	return a
}

// replace updates the existing Secret sec names. It reads it first and sends
// the resourceVersion read, so a write that lost a race (an "end" that stripped
// the credential, a sign-in that wrote it) is read again and checked again:
// valid-after is kept at every write, and a request that arrived before it
// stores nothing (limitsToKeep). Two sign-ins of one person at the same moment
// are the ordinary case of a conflict: both succeed.
func (st *secretStore) replace(ns, name string, sec *corev1.Secret, nfo *AuthInfo, w Written) (Written, error) {
	race := newContention()
	for {
		have, err := secrets.Get(context.TODO(), st.rc, &core.SecretKeySelector{Name: sec.Name, Namespace: ns})
		if err != nil {
			return w, kerr.Wrap("reading the existing credential Secret", err)
		}
		if err := st.checkOwner(have, name, nfo, &w); err != nil {
			return w, err
		}
		keep, blocked, other, err := st.limitsToKeep(ns, name, have, nfo)
		if err != nil {
			if stderrors.Is(err, ErrClaimedByAnother) {
				w.Verb = "update"
			}
			return w, err
		}
		setLimits(sec.Annotations, keep, blocked)
		sec.ResourceVersion = have.ResourceVersion
		// From what this update replaces; the answer to it is decoded into sec.
		previous := previousCredential(have, other, name, keep, SplitGroups(sec.Annotations[GroupsAnnotation]), nfo)

		code, err := secrets.Update(context.TODO(), st.rc, sec)
		if errors.IsConflict(err) && race.again() {
			continue
		}
		if err != nil {
			return written(w, "update", code, nil), kerr.Wrap("updating the credential Secret", err)
		}
		if !nfo.StepUp {
			w.PreviousLogin = previousLogin(have, nfo.Strategy)
		}
		w.Previous = previous
		return written(w, "update", code, sec), nil
	}
}

// limitsToKeep is the valid-after and the block (BlockedAnnotation) the
// replacing Secret carries: the stored ones when have is the username's, and
// those of the person's other session Secrets (sessionLimits), the later
// valid-after of all. A request that arrived before it is refused. other is
// sessionLimits'.
func (st *secretStore) limitsToKeep(ns, username string, have *corev1.Secret, nfo *AuthInfo) (keep, blocked string, other *corev1.Secret, err error) {
	keep, blocked, other, err = st.sessionLimits(ns, username, have.Name, nfo)
	if err != nil {
		return "", "", nil, err
	}
	if st.naming.Owns(have, username) || have.GetAnnotations()[ClaimAnnotation] != "" && SameClaim(have.GetAnnotations()[ClaimAnnotation], nfo.Claim) {
		v, err := validAfterOf(have, nfo.Arrived)
		if err != nil {
			return "", "", nil, err
		}
		keep = laterValidAfter(keep, v)
		if blocked == "" {
			blocked = have.GetAnnotations()[BlockedAnnotation]
		}
	}
	return keep, blocked, other, nil
}

// checkOwner is the rule of whose Secret this is, before a write replaces it.
func (st *secretStore) checkOwner(have *corev1.Secret, name string, nfo *AuthInfo, w *Written) error {
	// The Secret exists. If it is claimed by another identity, this write would
	// hand that identity's name to this one: two first logins of the same new
	// name can both pass the name guard, and only one may be stored.
	if nfo.Claim == "" && !st.naming.Exact {
		return nil
	}
	// Whose the Secret is (endpoints.OwnsSecret: the username annotation,
	// else the certificate's CN). One that isn't this username's is never
	// replaced when it carries no claim (authn#148: written before claims,
	// under a name that is a lossy rewrite, so john.doe's is
	// johndoe-clientconfig) or, with exact naming, at all (authn#140).
	// With legacy naming a claimed one is decided by its claim, below.
	c := have.GetAnnotations()[ClaimAnnotation]
	if !st.naming.Owns(have, name) && (c == "" || st.naming.Exact) {
		w.Verb = "update"
		if c != "" {
			return fmt.Errorf("%w: the credential Secret under this name holds another username's credential", ErrClaimedByAnother)
		}
		return fmt.Errorf("%w: the credential Secret holds a certificate issued to another name", ErrHeldByAnother)
	}
	if c != "" && !SameClaim(c, nfo.Claim) {
		// Nothing written; the update this login would have sent is its verb.
		w.Verb = "update"
		return fmt.Errorf("%w: the claim on the credential Secret belongs to another identity", ErrClaimedByAnother)
	}
	return nil
}

// written completes w with the request sent and, when it stored one, the
// stored Secret's uid and resourceVersion.
func written(w Written, verb string, code int, stored *corev1.Secret) Written {
	w.Verb, w.StatusCode = verb, code
	if stored != nil {
		w.UID, w.ResourceVersion = string(stored.UID), stored.ResourceVersion
		w.Blocked = stored.GetAnnotations()[BlockedAnnotation] != ""
	}
	return w
}

// ErrClaimedByAnother: Put found the Secret claimed by another identity, and
// stored nothing.
var ErrClaimedByAnother = stderrors.New("the username is claimed by another identity")

// ErrHeldByAnother: Put found an unclaimed Secret, written before claims
// existed, whose certificate was issued to another name, and wrote nothing.
var ErrHeldByAnother = stderrors.New("the username's Secret holds another name's credential")
