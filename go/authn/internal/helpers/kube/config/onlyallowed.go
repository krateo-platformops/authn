package config

import (
	"errors"
	"slices"
)

// ErrOnlyAllowedGroupsNeedsGroups refuses an OIDCConfig that asks to issue only
// the admitted groups (spec.onlyAllowedGroups) and names none
// (spec.allowedGroups): the CRD's schema refuses it too, and this is the same
// check for an object that bypassed the schema.
var ErrOnlyAllowedGroupsNeedsGroups = errors.New("spec.onlyAllowedGroups needs at least one spec.allowedGroups entry")

// ValidateOnlyAllowedGroups checks spec.onlyAllowedGroups against
// spec.allowedGroups.
func ValidateOnlyAllowedGroups(only bool, allowed []string) error {
	if only && len(allowed) == 0 {
		return ErrOnlyAllowedGroupsNeedsGroups
	}
	return nil
}

// KeepAllowedGroups is what spec.onlyAllowedGroups does, for every route that
// builds an identity from a provider: the groups that are in allowed, compared
// exactly and in their order, and how many were left out. It runs on the
// person's final groups, before every other check, so a group that isn't
// issued isn't judged either.
func KeepAllowedGroups(allowed, groups []string) (kept []string, leftOut int) {
	for _, g := range groups {
		if slices.Contains(allowed, g) {
			kept = append(kept, g)
		}
	}
	return kept, len(groups) - len(kept)
}
