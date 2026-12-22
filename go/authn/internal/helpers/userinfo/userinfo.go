package userinfo

import (
	"fmt"
	"slices"
	"strings"
)

// ReservedGroupPrefix marks groups that only authn grants, never an identity
// source. krateo:loa:<n> records the assurance level of a step-up login
// (#49), and admission policies trust it. A user must not be able to assert it
// through an IdP groups claim, a RESTAction, a basic User or a ServiceAccount
// mapping, so every Info built here drops it.
const ReservedGroupPrefix = "krateo:loa:"

// ScopedUsernamePrefix starts the username of an identity that exists for one
// namespace only (delegation.policies, docs/design/namespace-scoped-delegation.md).
// authn issues such a username to nobody but the delegation endpoint: no
// identity source may take a "krateo:" name (usernames.Reserved), and the
// generator refuses it on every other path.
const ScopedUsernamePrefix = "krateo:delegated:"

// PAMPrefix starts the usernames and groups of the platform's privileged-access
// identities, which a later exchange grants. It is reserved NOW, on every
// path, as a built-in (never configured, never removable), so no login,
// mapping or client can already hold an identity under it when that exchange
// arrives.
const PAMPrefix = "krateo:pam:"

// ReservedUsernamePrefixes are the username prefixes no login, mapping or
// client may assert: only the exchange that grants them may issue one.
var ReservedUsernamePrefixes = []string{ScopedUsernamePrefix, PAMPrefix}

// BuiltinReservedGroupPrefixes are the group prefixes reserved on every path
// whatever the configuration (delegation.reservedPrefixes adds to them).
var BuiltinReservedGroupPrefixes = []string{PAMPrefix}

// ReservedUsername reports whether name starts a reserved username prefix, and
// which.
func ReservedUsername(name string) (string, bool) {
	for _, p := range ReservedUsernamePrefixes {
		if strings.HasPrefix(name, p) {
			return p, true
		}
	}
	return "", false
}

// ScopedUsername is the username of the identity policy gives namespace.
func ScopedUsername(policy, namespace string) string {
	return ScopedUsernamePrefix + policy + ":" + namespace
}

// HumanGroup marks a credential issued for a person's interactive sign-in.
// Cluster admission policies match it positively (for example to require
// krateo:loa:2 for dangerous actions), so the contract is strict:
//   - authn adds it to every credential issued for a sign-in through the basic,
//     ldap, oauth and oidc strategies, and to their step-up credentials, and
//     only through NewHumanUser and NewStepUpUser;
//   - authn never adds it to a serviceaccount login, to a delegated token or
//     credential, or to anything an administrator provisions;
//   - no identity source can assert it: it is dropped, like ReservedGroupPrefix
//     groups, from an IdP groups claim, an LDAP group, a RESTAction, a basic
//     User's spec.groups, a ServiceAccount mapping's spec.groups, and from the
//     groups a delegated request derives from a person's token.
//
// It is hard-coded and not configurable.
const HumanGroup = "krateo:principal:human"

// NewHumanUser returns a copy of base that also carries HumanGroup. It is
// the one way a session credential gets the marker: call it only for a
// person's sign-in through basic, ldap, oauth or oidc.
func NewHumanUser(base Info) *DefaultUser {
	groups := append([]string{}, base.GetGroups()...)
	if !slices.Contains(groups, HumanGroup) {
		groups = append(groups, HumanGroup)
	}
	return &DefaultUser{
		Name:       base.GetUserName(),
		ID:         base.GetID(),
		Groups:     groups,
		Extensions: base.GetExtensions(),
		Subject:    base.GetSubject(),
		dropped:    base.DroppedGroups(),
	}
}

// DelegatedGroup marks a credential issued by POST /delegate or
// POST /delegate/token, so admission policies can select delegated credentials
// as they select a person's by HumanGroup. The contract:
//   - authn adds it to every delegated token (its groups claim) and to the
//     certificate of the credential issued with it (its O), exactly once, and
//     only through NewDelegatedUser and WithDelegatedGroup; this covers a
//     subject that is authn's own session token, an identity provider's access
//     token, a client-assertion caller's, a delegated token (re-delegation:
//     the marker the subject carries is stripped, then added once) and a
//     namespace-scoped delegated identity;
//   - authn never adds it to a person's sign-in or step-up, to /exchange, to
//     pam, or to a ServiceAccount sign-in;
//   - no source can assert it: it is dropped, like HumanGroup, from every
//     groups claim, LDAP group, RESTAction answer, User spec, mapping and
//     client, and from the groups of a subject token a delegation reads;
//   - it is authn's: groups.reserved, groups.requireFullPath and an
//     OIDCConfig's allowedGroups never count it.
//
// It is hard-coded and not configurable.
const DelegatedGroup = "krateo:principal:delegated"

// WithDelegatedGroup returns groups with DelegatedGroup exactly once, at the
// end: any other copy is removed first.
func WithDelegatedGroup(groups []string) []string {
	out := make([]string, 0, len(groups)+1)
	for _, g := range groups {
		if g != DelegatedGroup {
			out = append(out, g)
		}
	}
	return append(out, DelegatedGroup)
}

// NewDelegatedUser returns a copy of base that also carries DelegatedGroup
// once. It is the one way an identity gets the marker: call it only for a
// credential POST /delegate or POST /delegate/token issues.
func NewDelegatedUser(base Info) *DefaultUser {
	return &DefaultUser{
		Name:       base.GetUserName(),
		ID:         base.GetID(),
		Groups:     WithDelegatedGroup(base.GetGroups()),
		Extensions: base.GetExtensions(),
		Subject:    base.GetSubject(),
		dropped:    base.DroppedGroups(),
	}
}

// StepUpGroup is the reserved group recording a step-up login at level, e.g.
// krateo:loa:2.
func StepUpGroup(level int) string {
	return fmt.Sprintf("%s%d", ReservedGroupPrefix, level)
}

// NewStepUpUser returns a copy of base that also carries StepUpGroup(level)
// and HumanGroup: a step-up is a person's. With NewHumanUser it is the only way
// an Info gets a reserved group. Call it only after the
// login has proven that assurance level.
func NewStepUpUser(base Info, level int) *DefaultUser {
	up := NewHumanUser(base)
	up.Groups = append(up.Groups, StepUpGroup(level))
	return up
}

// Subject names the identity an identity source authenticated, stably across
// logins and renames, so authn can tell whether a username it is about to issue
// belongs to the same identity it was issued to before. Issuer scopes ID: two
// identity sources may reuse each other's IDs, never the same Issuer.
//   - basic: the User's namespace, and its name;
//   - ldap: the LDAPConfig's name, and the entry's DN;
//   - oauth: the OAuthConfig's name, and the RESTAction's `subject`;
//   - oidc: the ID token's `iss`, and its `sub`;
//   - serviceaccount: the ServiceAccount's namespace, and its name.
type Subject struct {
	Issuer string
	ID     string
}

// IsZero reports whether no identity source set s.
func (s Subject) IsZero() bool { return s.Issuer == "" && s.ID == "" }

// IsReserved reports whether group is one only authn may grant.
func IsReserved(group string) bool {
	return strings.HasPrefix(group, ReservedGroupPrefix) || group == HumanGroup || group == DelegatedGroup
}

// withoutReserved splits groups into those an identity source may assert and
// the reserved ones it may not.
func withoutReserved(groups []string) (kept, dropped []string) {
	for _, g := range groups {
		if IsReserved(g) {
			dropped = append(dropped, g)
			continue
		}
		kept = append(kept, g)
	}
	return kept, dropped
}

// Info describes a user that has been authenticated to the system.
type Info interface {
	// GetUserName returns the name that uniquely identifies this user among all
	// other active users.
	GetUserName() string
	// SetUserName set the name that uniquely identifies this user among all
	// other active users.
	SetUserName(string)
	// GetID returns a unique value identify a particular user.
	GetID() string
	// SetID set a unique value identify a particular user.
	SetID(string)
	// GetGroups returns the names of the groups the user is a member of
	GetGroups() []string
	// SetGroups set the names of the groups the user is a member of.
	// Reserved groups (see ReservedGroupPrefix) are dropped.
	SetGroups(groups []string)
	// DroppedGroups returns the reserved groups an identity source asserted
	// and that were dropped, so the issuer can report them.
	DroppedGroups() []string
	// Extensions can contain any additional information.
	GetExtensions() Extensions
	// SetExtensions to contain additional information.
	SetExtensions(exts Extensions)
	// GetSubject returns the identity the identity source authenticated (see
	// Subject). Unlike GetID, it is the same at every login.
	GetSubject() Subject
}

// DefaultUser implement Info interface and provides a simple user information.
type DefaultUser struct {
	Name       string
	ID         string
	Groups     []string
	Extensions Extensions
	Subject    Subject

	dropped []string
}

// GetSubject returns the identity the identity source authenticated.
func (d *DefaultUser) GetSubject() Subject {
	return d.Subject
}

// GetUserName returns the name that uniquely identifies this user among all
// other active users.
func (d *DefaultUser) GetUserName() string {
	return d.Name
}

// SetUserName set the name that uniquely identifies this user among all
// other active users.
func (d *DefaultUser) SetUserName(name string) {
	d.Name = name
}

// GetID returns a unique value identify a particular user
func (d *DefaultUser) GetID() string {
	return d.ID
}

// SetID set a unique value identify a particular user.
func (d *DefaultUser) SetID(id string) {
	d.ID = id
}

// GetGroups returns the names of the groups the user is a member of
func (d *DefaultUser) GetGroups() []string {
	return d.Groups
}

// SetGroups set the names of the groups the user is a member of. Reserved
// groups are dropped and remembered (see DroppedGroups).
func (d *DefaultUser) SetGroups(groups []string) {
	d.Groups, d.dropped = withoutReserved(groups)
}

// DroppedGroups returns the reserved groups dropped from what the identity
// source asserted.
func (d *DefaultUser) DroppedGroups() []string {
	return d.dropped
}

// GetExtensions return additional information.
func (d *DefaultUser) GetExtensions() Extensions {
	if d.Extensions == nil {
		d.Extensions = Extensions{}
	}
	return d.Extensions
}

// SetExtensions to contain additional information.
func (d *DefaultUser) SetExtensions(exts Extensions) {
	d.Extensions = exts
}

// NewDefaultUser return new default user. Reserved groups are dropped (see
// ReservedGroupPrefix): groups come from identity sources, which may not
// grant them.
func NewDefaultUser(name, id string, groups []string, extensions Extensions) *DefaultUser {
	d := &DefaultUser{
		Name:       name,
		ID:         id,
		Extensions: extensions,
	}
	d.SetGroups(groups)
	return d
}
