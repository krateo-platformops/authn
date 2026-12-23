package ldap

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// An LDAP sign-in carries no avatar address: the portal draws the initials.
func TestEntryHasNoAvatarAddress(t *testing.T) {
	entry := ldap.NewEntry("uid=jdoe,ou=people,dc=example,dc=org", map[string][]string{
		"uid": {"jdoe"}, "cn": {"Jane Doe"}, "mail": {"jdoe@example.org"},
	})

	exts := ldapEntryToUserInfo(entry, nil, "example").GetExtensions()

	if got := exts.Get("avatarUrl"); got != "" {
		t.Errorf("avatarUrl = %q, want none", got)
	}
	if got := exts.Get("name"); got != "Jane Doe" {
		t.Errorf("name = %q, want the entry's cn", got)
	}
}
