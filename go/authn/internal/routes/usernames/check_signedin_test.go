package usernames

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
)

// both opts in: a caller that reserves and checks.
const optedInBoth = optedIn + optedInReserve

// checkAs sends POST /usernames/check through the real route, over the real
// lookup, and returns the raw JSON.
func checkAs(t *testing.T, rc *rest.Config, naming storage.Naming, body string) (map[string]json.RawMessage, string) {
	t.Helper()
	h := Route(rc, Options{Audience: "authn", Naming: naming}).Handler()
	req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer projected-sa-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out, rec.Body.String()
}

// signedIn is the answer's signedIn: its value, and whether it is there.
func signedIn(t *testing.T, out map[string]json.RawMessage) (value, present bool) {
	t.Helper()
	raw, ok := out["signedIn"]
	if !ok {
		return false, false
	}
	require.NoError(t, json.Unmarshal(raw, &value))
	return value, true
}

// session is a name's session Secret as a sign-in leaves it: strategy, groups
// and a credential, with the claim kept.
func session(s corev1.Secret) corev1.Secret {
	delete(s.Annotations, storage.ReservedAtAnnotation)
	s.Annotations[storage.StrategyAnnotation] = "oidc"
	s.Data = map[string][]byte{storage.ClientCertLabel: []byte("c")}
	return s
}

// A name claimed by the asking identity says whether it has signed in: false
// for a reservation nobody has used (from the endpoint or by hand), true once
// it signs in, and for a session whose credential was stripped; and nothing
// at all, not even a hint, for another's name or a request with no claimant.
func TestCheckSaysWhetherTheClaimantHasSignedIn(t *testing.T) {
	for _, naming := range []storage.Naming{{}, exactNaming} {
		// reserve, then check: false
		c, rc := newCluster(t, optedInBoth)
		require.True(t, changed(t, reserve(t, rc, naming, oidcBody("alice", "9f1"))))
		out, _ := checkAs(t, rc, naming, oidcBody("alice", "9f1"))
		in, present := signedIn(t, out)
		assert.True(t, present, "false is written")
		assert.False(t, in, "reserved, never used")
		assert.JSONEq(t, `"you"`, string(out["claimedBy"]))
		assert.JSONEq(t, `"name_claimed"`, string(out["reason"]))
		assert.JSONEq(t, `false`, string(out["available"]))

		// the first sign-in (the real Put): true
		require.NoError(t, signIn(t, rc, naming, "alice", "9f1"))
		out, _ = checkAs(t, rc, naming, oidcBody("alice", "9f1"))
		in, present = signedIn(t, out)
		assert.True(t, present)
		assert.True(t, in, "signed in")

		// another's name, and no claimant: the field is absent
		for _, body := range []string{oidcBody("alice", "someone-else"), `{"username":"alice"}`} {
			out, raw := checkAs(t, rc, naming, body)
			_, present = signedIn(t, out)
			assert.False(t, present, "no field: %s", raw)
			assert.NotContains(t, raw, "signed", raw)
		}
		_ = c
	}
}

// A reservation made by hand (no marker, spaced claim) is no sign-in; a
// stripped session still is one.
func TestCheckHandMadeAndStripped(t *testing.T) {
	for _, naming := range []storage.Naming{{}, exactNaming} {
		hand := shell(naming, "carol", "7")
		hand.Annotations = map[string]string{
			storage.UsernameAnnotation: "carol",
			storage.ClaimAnnotation:    `["oidc", "` + issuer + `", "7"]`}
		_, rc := newCluster(t, optedInBoth, hand)
		out, _ := checkAs(t, rc, naming, oidcBody("carol", "7"))
		in, present := signedIn(t, out)
		assert.True(t, present)
		assert.False(t, in, "a hand-made reservation is no sign-in")

		stripped := session(shell(naming, "dave", "8"))
		stripped.Annotations[storage.CredentialStrippedAtAnnotation] = "2026-12-22T09:00:00Z"
		stripped.Data = nil
		_, rc = newCluster(t, optedInBoth, stripped)
		out, _ = checkAs(t, rc, naming, oidcBody("dave", "8"))
		in, present = signedIn(t, out)
		assert.True(t, present)
		assert.True(t, in, "a stripped session still has signed in")
	}
}

// With exact naming every name the session may have is read: a reservation
// under the first and the person's own session under the legacy name is a
// sign-in, as SessionIdentity and the guard see it.
func TestCheckSignedInUnderAnyOfTheNames(t *testing.T) {
	user := "john.doe"
	reserved := shell(exactNaming, user, "9f1")
	require.NotEqual(t, exactNaming.SessionNames(user)[0], exactNaming.SessionNames(user)[1])
	legacy := session(shell(exactNaming, user, "9f1"))
	legacy.Name = exactNaming.SessionNames(user)[1]
	// (a stripped session: no certificate whose subject a fixture would have to fake)
	legacy.Annotations[storage.CredentialStrippedAtAnnotation] = "2026-12-22T09:00:00Z"
	legacy.Data = nil
	_, rc := newCluster(t, optedInBoth, reserved, legacy)
	out, _ := checkAs(t, rc, exactNaming, oidcBody(user, "9f1"))
	in, present := signedIn(t, out)
	assert.True(t, present)
	assert.True(t, in, "an own session under the second name")

	// the same reservation alone: not signed in
	_, rc = newCluster(t, optedInBoth, shell(exactNaming, user, "9f1"))
	out, _ = checkAs(t, rc, exactNaming, oidcBody(user, "9f1"))
	in, present = signedIn(t, out)
	assert.True(t, present)
	assert.False(t, in)
}

// Callers that ignore the field get the body they always had: the same keys,
// the same values, and the field only when it applies.
func TestCheckBodyUnchangedForOldCallers(t *testing.T) {
	_, rc := newCluster(t, optedInBoth)
	out, _ := checkAs(t, rc, storage.Naming{}, oidcBody("alice", "9f1"))
	assert.Len(t, out, 1, "an available name: available only")
	assert.JSONEq(t, `true`, string(out["available"]))
	out, _ = checkAs(t, rc, storage.Naming{}, oidcBody("admin", "9f1"))
	assert.Len(t, out, 2)
	assert.JSONEq(t, `"reserved"`, string(out["reason"]))
}
