package storage

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const own = `["oidc","https://idp.example/realms/r","9f1"]`

// Claims are compared as the three strings they hold: spacing and escaping
// don't matter, order does, and anything that isn't three strings in an array
// is never the same as anything.
func TestSameClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		have string
		want bool
	}{
		{"authn's own form", own, true},
		{"spaces after the commas", `["oidc", "https://idp.example/realms/r", "9f1"]`, true},
		{"newlines and tabs between tokens", "[\n\t\"oidc\",\n\t\"https://idp.example/realms/r\",\n\t\"9f1\"\n]", true},
		{"padding around the array", `  ["oidc","https://idp.example/realms/r","9f1"]  `, true},
		{"an escaped slash", `["oidc","https:\/\/idp.example\/realms\/r","9f1"]`, true},
		{"a unicode escape", `["oidc","https://idp.example/realms/r","9\u0066\u0031"]`, true},
		{"wrong order", `["https://idp.example/realms/r","oidc","9f1"]`, false},
		{"another subject", `["oidc","https://idp.example/realms/r","9f2"]`, false},
		{"another strategy", `["ldap","https://idp.example/realms/r","9f1"]`, false},
		{"four elements", `["oidc","https://idp.example/realms/r","9f1","x"]`, false},
		{"two elements", `["oidc","9f1"]`, false},
		{"a number", `["oidc","https://idp.example/realms/r",9]`, false},
		{"a null", `["oidc","https://idp.example/realms/r",null]`, false},
		{"an object", `{"strategy":"oidc"}`, false},
		{"not JSON", `oidc,https://idp.example/realms/r,9f1`, false},
		{"trailing text", own + ` x`, false},
		{"two arrays", own + own, false},
		{"empty", ``, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SameClaim(tc.have, own), "have vs own")
			assert.Equal(t, tc.want, SameClaim(own, tc.have), "own vs have: the comparison is symmetric")
		})
	}
	t.Run("a claim that doesn't parse is not the same as itself", func(t *testing.T) {
		assert.False(t, SameClaim(`not json`, `not json`))
		assert.False(t, SameClaim("", ""))
	})
	t.Run("what authn writes always parses and equals itself", func(t *testing.T) {
		for _, id := range []string{`a,b`, `with "quotes"`, `uni\u00e9`, `CN=a,DC=b`, `"]`} {
			c := EncodeClaim(StrategyLDAP, "dc=example", id)
			parts, ok := ParseClaim(c)
			require.True(t, ok, c)
			assert.Equal(t, [3]string{"ldap", "dc=example", id}, parts)
			assert.True(t, SameClaim(c, c))
		}
	})
}

// A reservation is the Secret authn writes for one, and nothing a sign-in
// leaves behind.
func TestIsReservation(t *testing.T) {
	shell := func(mut func(*corev1.Secret)) *corev1.Secret {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{
			UsernameAnnotation: "alice", ClaimAnnotation: own, ReservedAtAnnotation: "2026-12-22T10:00:00Z"}}}
		if mut != nil {
			mut(s)
		}
		return s
	}
	assert.True(t, IsReservation(shell(nil)))
	assert.False(t, IsReservation(nil))
	assert.True(t, IsReservation(shell(func(s *corev1.Secret) { delete(s.Annotations, ReservedAtAnnotation) })), "no marker: one made by hand, the same shape")
	assert.False(t, IsReservation(shell(func(s *corev1.Secret) { delete(s.Annotations, ClaimAnnotation) })), "no claim: written before claims")
	assert.False(t, IsReservation(shell(func(s *corev1.Secret) { s.Data = map[string][]byte{ClientCertLabel: []byte("x")} })), "a certificate")
	assert.False(t, IsReservation(shell(func(s *corev1.Secret) { s.StringData = map[string]string{ClientKeyLabel: "x"} })), "a key")
	assert.False(t, IsReservation(shell(func(s *corev1.Secret) { s.Annotations[CredentialStrippedAtAnnotation] = "2026-12-22T10:00:00Z" })), "stripped: it was a session")
	assert.False(t, IsReservation(shell(func(s *corev1.Secret) { s.Annotations[StrategyAnnotation] = "oidc" })), "a strategy: a sign-in wrote it")
}
