package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
)

// kubeadmGroupPrefix is the prefix of the groups Kubernetes' own cluster
// tooling binds (kubeadm:cluster-admins, kubeadm:nodes). An identity source
// may never assert one; an administrator-provisioned identity (basic,
// serviceaccount) may, unless GroupNames.Reserved lists it.
const kubeadmGroupPrefix = "kubeadm:"

// SelfGroup is the group of authn's own identity (its renewed certificate), which
// the chart lets read RESTActions (the ClusterRoleBinding to the ClusterRole
// "<fullname>-group-<namespace>"). No identity source may assert it: an LDAP
// group of that name would give its members that read access. The chart binds the
// same name (TestChartBindsAuthnsOwnGroup pins it).
const SelfGroup = "authn"

// GroupNames is the operator's rule about which group names an identity may
// carry (the chart's groups.reserved and groups.requireFullPath). A group name
// goes into the certificate and the token as it is, and the cluster grants
// whatever its bindings name: a person must never receive a group of the
// cluster's own by coincidence. The zero value reserves nothing beyond what is
// built in.
type GroupNames struct {
	// reserved are the entries, verbatim: an entry ending in ":" is a prefix,
	// any other an exact name. No slash is trimmed on either side: Kubernetes
	// compares names exactly, so the full-path group "/viewers" can never match
	// a binding for "viewers", and is reserved only by an entry "/viewers".
	reserved        []string
	requireFullPath bool
	// secondFactor are secondFactor.requiredGroups (WithSecondFactor).
	secondFactor []string
}

// NewGroupNames validates the reserved entries (ValidateReservedGroup) and
// returns the rule. Entries are compared verbatim with the groups: "ops:"
// reserves "ops:x" and not "/ops:x", which an entry "/ops:" reserves. An invalid
// entry is an error that names its position, never its text: authn refuses to
// start with it.
func NewGroupNames(reserved []string, requireFullPath bool) (GroupNames, error) {
	n := GroupNames{requireFullPath: requireFullPath}
	for i, e := range reserved {
		if err := ValidateReservedGroup(e); err != nil {
			return GroupNames{}, fmt.Errorf("groups.reserved entry %d: %w", i+1, err)
		}
		n.reserved = append(n.reserved, e)
	}
	return n, nil
}

// ValidateReservedGroup says why e can't be an entry of groups.reserved: it
// is empty, has whitespace around it or a control character, or is only ":" or
// "/" (a prefix of everything, or of nothing).
func ValidateReservedGroup(e string) error {
	switch {
	case e == "":
		return errors.New("is empty")
	case strings.TrimSpace(e) != e:
		return errors.New("has whitespace at its start or end")
	case strings.IndexFunc(e, unicode.IsControl) >= 0:
		return errors.New("has a control character")
	}
	if e == ":" || e == "/" || e == "/:" {
		return errors.New(`is only "/" or ":", which names no group`)
	}
	return nil
}

// RequireFullPath reports whether groups from an identity source must start
// with "/".
func (n GroupNames) RequireFullPath() bool { return n.requireFullPath }

// matches reports whether group, as it is, is one of the entries. Kubernetes group names are case-sensitive, so is the comparison.
func (n GroupNames) matches(group string) bool {
	for _, e := range n.reserved {
		if strings.HasSuffix(e, ":") {
			if strings.HasPrefix(group, e) {
				return true
			}
		} else if group == e {
			return true
		}
	}
	return false
}

// refuseGroupName answers every refusal of a group name. It names neither the
// group (the person's data: the audit record lists it) nor the entry.
func refuseGroupName(why string) error {
	return refused(RefusalReservedGroup, status.Refused(status.CauseGroupNameNotAllowed, errors.New(why)))
}

// check refuses an identity carrying a group it may not, by the rules that
// need the operator's list (the built-in ones are checkSystemGroups and
// checkPlatformGroups):
//   - a group in the list, from any sign-in method;
//   - a `kubeadm:` group or authn's own group (SelfGroup), from an identity
//     source;
//   - with requireFullPath, a group from an identity source without a leading
//     "/".
//
// authn's own markers (userinfo.IsReserved: the step-up's krateo:loa: group,
// the human marker) are authn's, added after the identity source spoke, and
// are exempt from all three. It reads nothing.
func (n GroupNames) check(strategy storage.Strategy, user userinfo.Info) error {
	external := fromIdentitySource(strategy)
	for _, g := range user.GetGroups() {
		if userinfo.IsReserved(g) {
			continue
		}
		if n.matches(g) {
			return refuseGroupName("a group is reserved by the installation's groups.reserved")
		}
		if !external {
			continue
		}
		// authn's own group is compared verbatim, like the list's entries: the
		// chart binds "authn", which "/authn" never matches.
		if g == SelfGroup {
			return refuseGroupName("a group is authn's own, which an identity source can't assert")
		}
		// kubeadm: is a built-in prefix, matched with one leading slash trimmed, as
		// system: and krateo: are.
		if strings.HasPrefix(Unslash(g), kubeadmGroupPrefix) {
			return refuseGroupName("a group carries the " + kubeadmGroupPrefix + " prefix, which an identity source can't assert: it is Kubernetes' own")
		}
		if n.requireFullPath && !strings.HasPrefix(g, "/") {
			return refuseGroupName("a group from an identity source doesn't start with \"/\", and groups.requireFullPath is on")
		}
	}
	return nil
}
