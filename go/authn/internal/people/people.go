// Package people reads and writes the Person object: what authn knows about one
// person's name (held for them, signed in, blocked), in a namespace of its own
// (people.namespace in the chart).
//
// It is a copy, written by authn alone, so a rule may act on it (prepare something
// for a new person); it is no answer to whether somebody may do something now: the
// token and the certificate are. A
// missing object means "unknown", never "has not signed in": nothing is
// written ahead of the person's next sign-in: the leader reconciles the objects
// from the session Secrets (Reconcile), so a person who signed in before the
// upgrade gets one too. It holds no credential and no address, and the groups and
// the account only when the chart asks for them (IssuedGroups, AccountOf).
//
// The object's name is "person-" and the first 16 hex characters of the SHA-256
// of the exact username (the derivation the sign-in times use, which a
// RESTAction can compute with a sha256 builtin). spec.username holds the
// username and never changes; a name that is already held by another
// username (a hash collision) is never written.
//
// The status is an ordinary field and not a subresource: only authn writes the
// object, and the labels and the status go in one update, so no object ever has
// a state label and no state.
//
// No error here names an object or a person (kerr.Wrap).
package people

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

// The Person kind.
const (
	Group    = "person.authn.krateo.io"
	Version  = "v1alpha1"
	Resource = "people"
	Kind     = "Person"

	// NamePrefix starts every object's name.
	NamePrefix = "person-"

	// StateLabel is the label a reader selects by state with (the blocked ones,
	// above all). UsernameLabel is the one on every credential Secret:
	// storage.UsernameLabelLabel.
	StateLabel    = "authn.krateo.io/state"
	UsernameLabel = storage.UsernameLabelLabel

	// MaxConflicts bounds the retries of a write that lost a race with another
	// one for the same person. It counts attempts; it is not a time.
	MaxConflicts = 5

	managedBy = "authn"
)

// GVR is the resource the object is read and written through.
var GVR = schema.GroupVersionResource{Group: Group, Version: Version, Resource: Resource}

// State is what authn knows about a name.
type State string

const (
	// Reserved: the name is held for an identity and nobody has signed in.
	Reserved State = "Reserved"
	// Active: the person has signed in at least once.
	Active State = "Active"
	// Blocked: no new sign-in is accepted until it is lifted. Step 1 never sets
	// it, and never overwrites it.
	Blocked State = "Blocked"
)

// Errors a caller may tell apart; none names a person.
var (
	// ErrNameHeld: the object under the derived name belongs to another
	// username. Nothing is written.
	ErrNameHeld = errors.New("the object under this name holds another username")
	// ErrChanged: the object kept changing under the write.
	ErrChanged = errors.New("the object kept changing")
	// ErrKindMissing: the apiserver doesn't know the Person kind (its CRD isn't
	// installed): a different answer from "no such object".
	ErrKindMissing = errors.New("the Person kind is not installed")
	// ErrRetired: the username is retired. Its object is never written again.
	ErrRetired = errors.New("the username is retired")
)

// Person is the object's content, as the status keeps it. The times are RFC 3339
// text (Stamp), as stored.
type Person struct {
	Username string
	State    State
	// Strategy and Principal are those of the last sign-in.
	Strategy, Principal string
	// CredentialUntil and StepUpUntil are when the last issued credentials end.
	CredentialUntil, StepUpUntil string
	// ValidAfter is kept as found: step 1 never sets it.
	ValidAfter string
	// SignInEnded says whether the last sign-in was ended; Unknown for an object
	// that doesn't say.
	SignInEnded Ended
	// IssuedGroups are the groups of the last session credential, as issued,
	// without authn's marks. Nil means not known (the option is off, say); an
	// empty list that isn't nil means that there was none.
	IssuedGroups []string
	// GroupsIncomplete: a group isn't in IssuedGroups, because it is too long or
	// one too many. Never set without the list.
	GroupsIncomplete bool
	// Account is the oidc account of the last sign-in; zero unless the option is on.
	Account Account
	// OwnerHash says whose the username is (storage.OwnerHash), "" when the object
	// doesn't say.
	OwnerHash string
	// RetiredAt is when the username was retired, "" when it isn't (Retired).
	RetiredAt string

	// UID and ResourceVersion are those of the object read; empty for a new one.
	UID, ResourceVersion string
}

// Ended is status.signInEnded: true, false, or missing.
type Ended string

const (
	EndedUnknown Ended = ""
	EndedYes     Ended = "true"
	EndedNo      Ended = "false"
)

// endedAt is whether a sign-in of the moment at was ended by validAfter. It is
// the rule a sign-in is let through by: one that arrived before the limit is
// refused, so one that was let through is not ended until a later limit. The
// zero time, a credential that doesn't say when it was issued, counts as before
// the limit, as it does for the "end" itself.
func endedAt(at time.Time, validAfter string) Ended {
	if validAfter == "" {
		return EndedNo
	}
	limit, err := time.Parse(time.RFC3339, validAfter)
	switch {
	case err != nil:
		return EndedUnknown
	case at.Before(limit):
		return EndedYes
	}
	return EndedNo
}

// The bounds of IssuedGroups, which the CRD declares too.
const (
	MaxGroups   = 256
	MaxGroupLen = 256
)

// IsMark reports whether group is one of authn's own marks (the principal and
// the assurance level), which are not a group the person was given.
func IsMark(group string) bool {
	return strings.HasPrefix(group, "krateo:principal:") || strings.HasPrefix(group, userinfo.ReservedGroupPrefix)
}

// IssuedGroups is the list the object keeps for groups, which are known: authn's
// marks left out, a group longer than MaxGroupLen left out, at most MaxGroups, in
// order. It is empty and never nil when nothing is left. incomplete is whether a
// group of the person was left out or cut; a mark or an empty string is none.
// The length is in characters, as the CRD counts it.
func IssuedGroups(groups []string) (out []string, incomplete bool) {
	out = []string{}
	for _, g := range groups {
		switch {
		case g == "" || IsMark(g):
		case utf8.RuneCountInString(g) > MaxGroupLen || len(out) == MaxGroups:
			incomplete = true
		default:
			out = append(out, g)
		}
	}
	return out, incomplete
}

// forgetGroups makes the groups unknown.
func (p *Person) forgetGroups() { p.IssuedGroups, p.GroupsIncomplete = nil, false }

// sameGroups reports whether a and b say the same about the groups. Not known
// and none are two different things, which slices.Equal takes for one.
func sameGroups(a, b *Person) bool {
	return (a.IssuedGroups == nil) == (b.IssuedGroups == nil) &&
		slices.Equal(a.IssuedGroups, b.IssuedGroups) && a.GroupsIncomplete == b.GroupsIncomplete
}

// Retired reports whether the username is retired: only the name is kept, and
// nobody gets it.
func (p *Person) Retired() bool { return p != nil && p.RetiredAt != "" }

// bare leaves out what a Blocked person's object doesn't hold: the groups and
// the account. After an unblock the next sign-in, or the reconcile, writes them
// again.
func (p *Person) bare() {
	if p.State == Blocked {
		p.forgetGroups()
		p.Account = Account{}
	}
}

// Account is an account at an OpenID Connect provider.
type Account struct{ Issuer, ID string }

// The bounds of Account, which the CRD declares too.
const (
	MaxIssuerLen    = 1024
	MaxAccountIDLen = 255
)

// AccountOf is the account a claim (storage.EncodeClaim) names. It is zero for
// another strategy, for a claim that doesn't parse, and for one the object
// can't hold unchanged: an id is never cut, since a cut one could be another's.
func AccountOf(claim string) Account {
	parts, ok := storage.ParseClaim(claim)
	if !ok || parts[0] != string(storage.StrategyOIDC) {
		return Account{}
	}
	a := Account{Issuer: parts[1], ID: parts[2]}
	if a.Issuer == "" || a.ID == "" || len(a.Issuer) > MaxIssuerLen || len(a.ID) > MaxAccountIDLen ||
		strings.ContainsFunc(a.Issuer+a.ID, unicode.IsControl) {
		return Account{}
	}
	return a
}

// Stamp is t as the object keeps a time: RFC 3339, UTC, whole seconds. The zero
// time is "".
func Stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// Name is the name of username's object.
func Name(username string) string {
	sum := sha256.Sum256([]byte(username))
	return NamePrefix + hex.EncodeToString(sum[:])[:16]
}

// Store reads and writes the objects of one namespace.
type Store interface {
	// Get returns username's object, nil and no error when there is none.
	Get(ctx context.Context, username string) (*Person, error)
	// Upsert reads username's object (cur is nil when there is none), asks
	// apply for the next content, and writes it: a create or an update, both
	// carrying the labels and the status together. apply returning nil writes
	// nothing. A write that lost a race is repeated from a fresh read, up to
	// MaxConflicts times. A retired object is never written: ErrRetired.
	Upsert(ctx context.Context, username string, apply func(cur *Person) *Person) error
	// DeleteReserved deletes username's object only when its state is Reserved,
	// with its uid and resourceVersion as preconditions. It reports whether it
	// deleted; a missing, active or blocked object is left alone, and so is one that
	// says whose the name is, unless it says owner (a Person's OwnerHash).
	DeleteReserved(ctx context.Context, username, owner string) (bool, error)
	// List lists every object, page by page: what the reconcile compares in
	// memory, so it asks the apiserver for one list and not one read each.
	List(ctx context.Context) ([]Person, error)
}

// NewStore is the Store of namespace, through client.
func NewStore(client dynamic.Interface, namespace string) Store {
	return &dynStore{client: client, ns: namespace}
}

type dynStore struct {
	client dynamic.Interface
	ns     string
}

func (s *dynStore) res() dynamic.ResourceInterface { return s.client.Resource(GVR).Namespace(s.ns) }

func (s *dynStore) Get(ctx context.Context, username string) (*Person, error) {
	u, err := s.res().Get(ctx, Name(username), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if kindMissing(err) {
			return nil, kerr.Described("reading the person", ErrKindMissing)
		}
		return nil, nil
	}
	if err != nil {
		return nil, kerr.Wrap("reading the person", err)
	}
	return fromObject(u)
}

func (s *dynStore) Upsert(ctx context.Context, username string, apply func(cur *Person) *Person) error {
	name := Name(username)
	var err error
	for attempt := 0; attempt < MaxConflicts; attempt++ {
		var existing *unstructured.Unstructured
		existing, err = s.res().Get(ctx, name, metav1.GetOptions{})
		var cur *Person
		switch {
		case apierrors.IsNotFound(err):
			existing = nil
		case err != nil:
			return kerr.Wrap("reading the person", err)
		default:
			if cur, err = fromObject(existing); err != nil {
				return err
			}
			if cur.Username != username {
				return kerr.Described("writing the person: the name is held by another username", ErrNameHeld)
			}
			if cur.Retired() {
				return kerr.Described("writing the person: the username is retired", ErrRetired)
			}
		}
		next := apply(cur)
		if next == nil {
			return nil
		}
		next.Username = username
		if existing == nil {
			_, err = s.res().Create(ctx, toObject(s.ns, name, next, nil), metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				continue // another write created it first: read it again
			}
			return kerr.Wrap("writing the person", err)
		}
		_, err = s.res().Update(ctx, toObject(s.ns, name, next, existing), metav1.UpdateOptions{})
		if apierrors.IsConflict(err) {
			continue
		}
		return kerr.Wrap("writing the person", err)
	}
	return kerr.Wrap("writing the person", fmt.Errorf("%w: %v", ErrChanged, err))
}

func (s *dynStore) DeleteReserved(ctx context.Context, username, owner string) (bool, error) {
	name := Name(username)
	for attempt := 0; attempt < MaxConflicts; attempt++ {
		u, err := s.res().Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, kerr.Wrap("reading the person", err)
		}
		p, err := fromObject(u)
		if err != nil {
			return false, err
		}
		if p.Username != username || p.State != Reserved || p.Retired() || p.OwnerHash != "" && p.OwnerHash != owner {
			return false, nil
		}
		uid, rv := k8stypes.UID(p.UID), p.ResourceVersion
		err = s.res().Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &rv}})
		switch {
		case err == nil:
			return true, nil
		case apierrors.IsNotFound(err):
			return false, nil
		case apierrors.IsConflict(err):
			continue // it changed since the read: decide again
		}
		return false, kerr.Wrap("deleting the person", err)
	}
	return false, kerr.Wrap("deleting the person", ErrChanged)
}

func (s *dynStore) List(ctx context.Context) ([]Person, error) {
	var out []Person
	opts := metav1.ListOptions{Limit: 500}
	for {
		list, err := s.res().List(ctx, opts)
		if err != nil {
			return nil, kerr.Wrap("listing the people", err)
		}
		for i := range list.Items {
			p, err := fromObject(&list.Items[i])
			if err != nil {
				continue
			}
			out = append(out, *p)
		}
		if list.GetContinue() == "" {
			return out, nil
		}
		opts.Continue = list.GetContinue()
	}
}

// kindMissing reports whether a NotFound answer is the apiserver's "no such
// resource" and not "no such object": the first carries no object name.
func kindMissing(err error) bool {
	var st apierrors.APIStatus
	if !errors.As(err, &st) {
		return false
	}
	d := st.Status().Details
	return d == nil || d.Name == ""
}

// fromObject reads an object. A malformed one is an error that names nothing.
func fromObject(u *unstructured.Unstructured) (*Person, error) {
	str := func(path ...string) string {
		v, _, _ := unstructured.NestedString(u.Object, path...)
		return v
	}
	p := &Person{
		Username:        str("spec", "username"),
		State:           State(str("status", "state")),
		Strategy:        str("status", "strategy"),
		Principal:       str("status", "principal"),
		CredentialUntil: str("status", "credentialUntil"),
		StepUpUntil:     str("status", "stepUpUntil"),
		ValidAfter:      str("status", "validAfter"),
		UID:             string(u.GetUID()),
		ResourceVersion: u.GetResourceVersion(),
	}
	if v, ok, _ := unstructured.NestedBool(u.Object, "status", "signInEnded"); ok {
		p.SignInEnded = EndedNo
		if v {
			p.SignInEnded = EndedYes
		}
	}
	// Nil when it is missing or no list of strings, and not nil when it is empty.
	p.IssuedGroups, _, _ = unstructured.NestedStringSlice(u.Object, "status", "issuedGroups")
	if p.IssuedGroups != nil {
		p.GroupsIncomplete, _, _ = unstructured.NestedBool(u.Object, "status", "issuedGroupsIncomplete")
	}
	p.Account = Account{Issuer: str("status", "account", "issuer"), ID: str("status", "account", "id")}
	if v, found, _ := unstructured.NestedFieldNoCopy(u.Object, "status", "ownerHash"); found {
		// Whatever it holds: a value that can't be read is somebody's, not nobody's.
		p.OwnerHash = fmt.Sprint(v)
	}
	if v, found, _ := unstructured.NestedFieldNoCopy(u.Object, "status", "retiredAt"); found {
		// Whatever it holds: a value that can't be read is a retired one too.
		p.RetiredAt = fmt.Sprint(v)
	}
	if p.Username == "" {
		return nil, kerr.Described("reading the person: the object has no username", errors.New("malformed person"))
	}
	return p, nil
}

// toObject is the object for p: a new one, or existing with its spec, labels and
// status replaced (its other metadata and its resourceVersion kept).
func toObject(namespace, name string, p *Person, existing *unstructured.Unstructured) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{}}
	if existing != nil {
		u = existing.DeepCopy()
	}
	u.SetAPIVersion(Group + "/" + Version)
	u.SetKind(Kind)
	u.SetName(name)
	u.SetNamespace(namespace)
	labels := u.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	labels["app.kubernetes.io/managed-by"] = managedBy
	if v, ok := storage.UsernameLabel(p.Username); ok {
		labels[UsernameLabel] = v
	}
	labels[StateLabel] = string(p.State)
	u.SetLabels(labels)
	status := map[string]any{"state": string(p.State)}
	for k, v := range map[string]string{
		"strategy": p.Strategy, "principal": p.Principal,
		"credentialUntil": p.CredentialUntil, "stepUpUntil": p.StepUpUntil, "validAfter": p.ValidAfter,
		"ownerHash": p.OwnerHash, "retiredAt": p.RetiredAt,
	} {
		if v != "" {
			status[k] = v
		}
	}
	if p.SignInEnded != EndedUnknown {
		status["signInEnded"] = p.SignInEnded == EndedYes
	}
	if p.IssuedGroups != nil {
		gs := make([]any, len(p.IssuedGroups))
		for i, g := range p.IssuedGroups {
			gs[i] = g
		}
		status["issuedGroups"] = gs
		if p.GroupsIncomplete {
			status["issuedGroupsIncomplete"] = true
		}
	}
	if p.Account != (Account{}) {
		status["account"] = map[string]any{"issuer": p.Account.Issuer, "id": p.Account.ID}
	}
	u.Object["spec"] = map[string]any{"username": p.Username}
	u.Object["status"] = status
	return u
}

// AuthnRules is what authn's own Role in the people namespace grants, and the
// chart renders exactly this (TestChartPeopleGrantsAuthnExactlyThat): the
// people objects, read, written and deleted; delete is narrowed by the chart's
// admission policy to a Reserved object. Namespaced; nothing else.
func AuthnRules() []rbacv1.PolicyRule {
	return []rbacv1.PolicyRule{{
		APIGroups: []string{Group},
		Resources: []string{Resource},
		Verbs:     []string{"get", "list", "watch", "create", "update", "delete"},
	}}
}

// ReaderRules is what the chart's reader Role grants, bound to nobody.
func ReaderRules() []rbacv1.PolicyRule {
	return []rbacv1.PolicyRule{{
		APIGroups: []string{Group},
		Resources: []string{Resource},
		Verbs:     []string{"get", "list", "watch"},
	}}
}
