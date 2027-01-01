package userinfo

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// No identity source may assert DelegatedGroup, whichever way the identity is
// built: admission policies match it positively, and only authn adds it.
func TestDelegatedGroupIsDroppedFromEverySource(t *testing.T) {
	groups := []string{"devs", DelegatedGroup, "ops"}

	u := NewDefaultUser("alice", "1", groups, nil)
	assert.Equal(t, []string{"devs", "ops"}, u.GetGroups())
	assert.Equal(t, []string{DelegatedGroup}, u.DroppedGroups(), "reported, so the issuer can warn")
	assert.True(t, IsReserved(DelegatedGroup))

	u = NewDefaultUser("alice", "1", nil, nil)
	u.SetGroups(groups)
	assert.Equal(t, []string{"devs", "ops"}, u.GetGroups(), "SetGroups applies the same guard")
}

// A similar name is not the marker.
func TestDelegatedGroupIsExact(t *testing.T) {
	for _, g := range []string{"krateo:principal:delegated2", "krateo:principal:Delegated", "/krateo:principal:delegated", "krateo:principal:"} {
		assert.False(t, IsReserved(g), g)
	}
}

// The marker is added once, whatever the groups already hold, and the
// person's marker is no delegated one.
//
// okf-feature: groups-in-credentials
func TestWithDelegatedGroupAddsItOnce(t *testing.T) {
	assert.Equal(t, []string{DelegatedGroup}, WithDelegatedGroup(nil))
	assert.Equal(t, []string{"devs", DelegatedGroup}, WithDelegatedGroup([]string{"devs"}))
	assert.Equal(t, []string{"devs", DelegatedGroup}, WithDelegatedGroup([]string{DelegatedGroup, "devs", DelegatedGroup}))
	in := []string{"devs"}
	_ = WithDelegatedGroup(in)
	assert.Equal(t, []string{"devs"}, in, "the input is not changed")

	u := NewDelegatedUser(NewDefaultUser("alice", "1", []string{"devs"}, nil))
	assert.Equal(t, []string{"devs", DelegatedGroup}, u.GetGroups())
	assert.NotContains(t, u.GetGroups(), HumanGroup)
	assert.Equal(t, []string{"devs", DelegatedGroup}, NewDelegatedUser(u).GetGroups(), "twice is once")
}

// A person's sign-in and step-up never carry the delegated marker.
func TestPersonsCredentialsDoNotCarryTheDelegatedMarker(t *testing.T) {
	base := NewDefaultUser("alice", "1", []string{"devs", DelegatedGroup}, nil)
	assert.NotContains(t, NewHumanUser(base).GetGroups(), DelegatedGroup)
	assert.NotContains(t, NewStepUpUser(base, 2).GetGroups(), DelegatedGroup)
}
