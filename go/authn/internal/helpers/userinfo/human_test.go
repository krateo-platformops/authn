package userinfo

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// No identity source may assert HumanGroup, whichever way the identity is
// built: admission policies match it positively, and only authn adds it.
//
// okf-feature: groups-in-credentials
func TestHumanGroupIsDroppedFromEverySource(t *testing.T) {
	for _, source := range []string{
		"an IdP groups claim",
		"an LDAP group",
		"a RESTAction's groups",
		"a basic User's spec.groups",
		"a ServiceAccount mapping's spec.groups",
		"the groups of a delegated request's person token",
	} {
		t.Run(source, func(t *testing.T) {
			groups := []string{"devs", HumanGroup, "ops"}

			u := NewDefaultUser("alice", "1", groups, nil)
			assert.Equal(t, []string{"devs", "ops"}, u.GetGroups())
			assert.Equal(t, []string{HumanGroup}, u.DroppedGroups(), "reported, so the issuer can warn")
			assert.True(t, IsReserved(HumanGroup))

			u = NewDefaultUser("alice", "1", nil, nil)
			u.SetGroups(groups)
			assert.Equal(t, []string{"devs", "ops"}, u.GetGroups(), "SetGroups applies the same guard")
		})
	}
}

// Similar names are not the marker.
func TestHumanGroupIsExact(t *testing.T) {
	groups := []string{"krateo:principal:humans", "krateo:principal", "x:krateo:principal:human", "krateo:principal:service"}
	u := NewDefaultUser("alice", "1", groups, nil)
	assert.Equal(t, groups, u.GetGroups())
	assert.Empty(t, u.DroppedGroups())
}

// NewHumanUser is how a person's sign-in gets the marker: once, whatever the
// source asserted, and without touching the base identity.
//
// okf-feature: groups-in-credentials
func TestNewHumanUser(t *testing.T) {
	base := NewDefaultUser("alice", "1", []string{"devs", HumanGroup}, Extensions{"name": {"Alice"}})
	base.Subject = Subject{Issuer: "kc", ID: "a"}
	human := NewHumanUser(base)

	assert.Equal(t, "alice", human.GetUserName())
	assert.Equal(t, "1", human.GetID())
	assert.Equal(t, "Alice", human.GetExtensions().Get("name"))
	assert.Equal(t, Subject{Issuer: "kc", ID: "a"}, human.GetSubject())
	assert.Equal(t, []string{"devs", HumanGroup}, human.GetGroups(), "the asserted copy was dropped; one granted copy")
	assert.Equal(t, []string{HumanGroup}, human.DroppedGroups(), "the assertion is still reported")
	assert.Equal(t, []string{"devs"}, base.GetGroups(), "base untouched")

	again := NewHumanUser(human)
	assert.Equal(t, []string{"devs", HumanGroup}, again.GetGroups(), "idempotent")

	assert.Equal(t, []string{HumanGroup}, NewHumanUser(NewDefaultUser("bob", "2", nil, nil)).GetGroups())
}

// A step-up credential is a person's: it carries both groups.
func TestStepUpUserCarriesTheHumanMarker(t *testing.T) {
	up := NewStepUpUser(NewDefaultUser("alice", "1", []string{"devs"}, nil), 2)
	assert.Equal(t, []string{"devs", HumanGroup, StepUpGroup(2)}, up.GetGroups())

	up = NewStepUpUser(NewHumanUser(NewDefaultUser("alice", "1", []string{"devs"}, nil)), 2)
	assert.Equal(t, []string{"devs", HumanGroup, StepUpGroup(2)}, up.GetGroups(), "never twice")
}
