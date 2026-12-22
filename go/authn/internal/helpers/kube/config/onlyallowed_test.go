package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestKeepAllowedGroups(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed []string
		groups  []string
		kept    []string
		left    int
	}{
		{"one of two", []string{"/devs"}, []string{"/admins", "/devs"}, []string{"/devs"}, 1},
		{"the order of the person's groups", []string{"/b", "/a"}, []string{"/a", "/x", "/b"}, []string{"/a", "/b"}, 1},
		{"nothing admitted", []string{"/devs"}, []string{"/admins"}, nil, 1},
		{"no groups", []string{"/devs"}, nil, nil, 0},
		{"exact: a path is not its bare name", []string{"/admins"}, []string{"admins", "/admins2", "/admins/x", "/Admins"}, nil, 4},
		{"exact: a bare name is not a path", []string{"admins"}, []string{"/admins", "admins"}, []string{"admins"}, 1},
		{"all admitted", []string{"/a", "/b"}, []string{"/a", "/b"}, []string{"/a", "/b"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kept, left := KeepAllowedGroups(tc.allowed, tc.groups)
			assert.Equal(t, tc.kept, kept)
			assert.Equal(t, tc.left, left)
		})
	}
}

func TestValidateOnlyAllowedGroups(t *testing.T) {
	assert.NoError(t, ValidateOnlyAllowedGroups(false, nil))
	assert.NoError(t, ValidateOnlyAllowedGroups(false, []string{"/a"}))
	assert.NoError(t, ValidateOnlyAllowedGroups(true, []string{"/a"}))
	assert.ErrorIs(t, ValidateOnlyAllowedGroups(true, nil), ErrOnlyAllowedGroupsNeedsGroups)
	assert.ErrorIs(t, ValidateOnlyAllowedGroups(true, []string{}), ErrOnlyAllowedGroupsNeedsGroups)
}
