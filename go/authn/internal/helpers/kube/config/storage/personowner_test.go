package storage

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The two values were computed outside this code, from the definition. They are
// stored on objects: another value would make every owner a stranger.
func TestOwnerHashIsPinned(t *testing.T) {
	assert.Equal(t, "9934c41c3db3848146ce351a1e0c264405424a705c3d7c44664d6fb94293303b",
		OwnerHash("john.doe", EncodeClaim(StrategyOIDC, "https://idp.example/realms/r", "9f1")))
	assert.Equal(t, "c2673eca40bb01f0a9782ecbf37eb87a89c824b0a1b9204df26e853e586a8d06",
		OwnerHash("zoë", EncodeClaim(StrategyLDAP, "", "cn=Zoë,dc=example")), "lengths in bytes, an empty issuer counts")
}

func TestOwnerHashTellsIdentitiesApart(t *testing.T) {
	seen := map[string]string{}
	for name, v := range map[string][2]string{
		"base":             {"alice", `["oidc","ab","c"]`},
		"moved boundary":   {"alice", `["oidc","a","bc"]`},
		"into the issuer":  {"alice", `["oidca","b","c"]`},
		"no issuer":        {"alice", `["oidc","","abc"]`},
		"no id":            {"alice", `["oidc","abc",""]`},
		"another username": {"aliceoidc", `["","ab","c"]`},
		"another strategy": {"alice", `["ldap","ab","c"]`},
		"another case":     {"Alice", `["oidc","ab","c"]`},
	} {
		h := OwnerHash(v[0], v[1])
		assert.Regexp(t, `^[0-9a-f]{64}$`, h, name)
		assert.Empty(t, seen[h], name)
		seen[h] = name
	}
	assert.Equal(t, OwnerHash("alice", `["oidc","a","b"]`), OwnerHash("alice", ` [ "oidc" , "\u0061", "b" ] `), "as SameClaim: spacing and escaping don't matter")
}

// What isn't a claim is nobody's, and never the owner.
func TestOwnerIs(t *testing.T) {
	claim := EncodeClaim(StrategyOIDC, "kc", "1")
	o := Owner{Username: "alice", Hash: OwnerHash("alice", claim)}
	assert.True(t, o.Is(claim))
	assert.False(t, o.Is(EncodeClaim(StrategyOIDC, "kc", "2")))
	assert.False(t, Owner{Username: "bob", Hash: o.Hash}.Is(claim), "the hash holds for one username")
	for _, bad := range []string{"", "x", `["oidc","kc"]`, `["oidc",null,"1"]`} {
		assert.Empty(t, OwnerHash("alice", bad))
		assert.False(t, Owner{Username: "alice"}.Is(bad))
		assert.False(t, o.Is(bad))
	}
}
