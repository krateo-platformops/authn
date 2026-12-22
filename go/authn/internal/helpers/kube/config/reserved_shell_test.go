package config

import (
	"context"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// reservedFor is the shell POST /usernames/reserve writes for claim.
func reservedFor(username, claim string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: username + "-clientconfig", Annotations: map[string]string{
		storage.UsernameAnnotation: username, storage.ClaimAnnotation: claim, storage.ReservedAtAnnotation: "2026-12-22T09:00:00Z"}}}
}

const kcIssuer = "https://kc.example/realms/krateo"

// What a first sign-in of a reserved name decides, whatever the spacing of the
// claim the reservation was written with: the same identity is admitted (and
// no RBAC binding on the name gets in its way), another identity, or a claim
// that isn't an identity at all, is name_claimed.
func TestAdmitOverAReservation(t *testing.T) {
	spaced := `["oidc", "` + kcIssuer + `", "uid-alice"]`
	for _, tc := range []struct {
		name  string
		claim string
		bound bool
		want  Refusal
	}{
		{"the same identity", storage.EncodeClaim(storage.StrategyOIDC, kcIssuer, "uid-alice"), false, ""},
		{"the same identity, spaced", spaced, false, ""},
		{"the same identity, with a binding already on the name", spaced, true, ""},
		{"another subject", `["oidc", "` + kcIssuer + `", "uid-mallory"]`, false, RefusalClaimed},
		{"the order of the elements matters", `["` + kcIssuer + `", "oidc", "uid-alice"]`, false, RefusalClaimed},
		{"four elements", `["oidc", "` + kcIssuer + `", "uid-alice", "x"]`, false, RefusalClaimed},
		{"not JSON", `oidc ` + kcIssuer + ` uid-alice`, false, RefusalClaimed},
	} {
		for _, naming := range []storage.Naming{{}, {Exact: true}} {
			t.Run(tc.name, func(t *testing.T) {
				l := &fakeLookup{secret: reservedFor("alice", tc.claim), bound: tc.bound}
				g := nameGuard{lookup: l, log: zerolog.Nop(), naming: naming}
				claim, err := g.admit(context.Background(), storage.StrategyOIDC, userAs("alice", kcIssuer, "uid-alice"))
				assert.Equal(t, tc.want, RefusalOf(err))
				if tc.want == "" {
					require.NoError(t, err)
					assert.Equal(t, storage.EncodeClaim(storage.StrategyOIDC, kcIssuer, "uid-alice"), claim,
						"authn's own form is what the sign-in records")
				}
			})
		}
	}
}

// A reservation is not a sign-in: an exchange of a person's token (/delegate)
// for a name whose only Secret is a reservation says the person never signed
// in, and so does reading the session's identity for one. Another identity's
// reservation is name_claimed, as another's session is.
func TestExchangeNeverRestsOnAReservation(t *testing.T) {
	mine := storage.EncodeClaim(storage.StrategyOIDC, kcIssuer, "uid-alice")
	spaced := `["oidc", "` + kcIssuer + `", "uid-alice"]`
	alice := userAs("alice", kcIssuer, "uid-alice")
	for _, naming := range []storage.Naming{{}, {Exact: true}} {
		for _, claim := range []string{mine, spaced} {
			l := &fakeLookup{secret: reservedFor("alice", claim)}
			_, err := VouchForExchange(context.Background(), l, naming, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, alice)
			assert.Equal(t, RefusalNotSignedIn, RefusalOf(err), claim)
			_, _, err = SessionIdentity(context.Background(), l, naming, zerolog.Nop(), "alice")
			assert.Equal(t, RefusalNotSignedIn, RefusalOf(err), claim)
		}
		l := &fakeLookup{secret: reservedFor("alice", `["oidc","`+kcIssuer+`","uid-mallory"]`)}
		_, err := VouchForExchange(context.Background(), l, naming, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, alice)
		assert.Equal(t, RefusalClaimed, RefusalOf(err))
	}
}

// /usernames/check on a reserved name: name_claimed, and with a claimant,
// "you" for the identity it is reserved for, however the claim is spaced.
func TestCheckOverAReservation(t *testing.T) {
	mine := storage.EncodeClaim(storage.StrategyOIDC, kcIssuer, "uid-alice")
	for _, naming := range []storage.Naming{{}, {Exact: true}} {
		for _, claim := range []string{mine, `["oidc", "` + kcIssuer + `", "uid-alice"]`} {
			l := &stepLookup{secret: reservedFor("alice", claim)}
			why, by, err := CheckUsernameFor(context.Background(), l, naming, "alice", mine)
			require.NoError(t, err)
			assert.Equal(t, UnavailableClaimed, why)
			assert.Equal(t, ClaimedByYou, by)

			why, by, err = CheckUsernameFor(context.Background(), l, naming, "alice", storage.EncodeClaim(storage.StrategyOIDC, kcIssuer, "uid-other"))
			require.NoError(t, err)
			assert.Equal(t, UnavailableClaimed, why)
			assert.Equal(t, ClaimedByAnother, by)

			why, by, err = CheckUsernameFor(context.Background(), l, naming, "alice", "")
			require.NoError(t, err)
			assert.Equal(t, UnavailableClaimed, why, "with no claimant a reserved name is name_claimed")
			assert.Empty(t, by)
		}
	}
}

// A name reserved by hand (the username and the claim, no marker) is a
// reservation too: no exchange rests on it, in authn's form or spaced, while a
// stripped session (strategy and the stripped marker) is still a sign-in.
func TestHandMadeReservationIsNoSignIn(t *testing.T) {
	mine := storage.EncodeClaim(storage.StrategyOIDC, kcIssuer, "uid-alice")
	alice := userAs("alice", kcIssuer, "uid-alice")
	for _, naming := range []storage.Naming{{}, {Exact: true}} {
		for _, claim := range []string{mine, `["oidc", "` + kcIssuer + `", "uid-alice"]`} {
			hand := reservedFor("alice", claim)
			delete(hand.Annotations, storage.ReservedAtAnnotation)
			l := &fakeLookup{secret: hand}
			_, err := VouchForExchange(context.Background(), l, naming, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, alice)
			assert.Equal(t, RefusalNotSignedIn, RefusalOf(err), claim)
			_, _, err = SessionIdentity(context.Background(), l, naming, zerolog.Nop(), "alice")
			assert.Equal(t, RefusalNotSignedIn, RefusalOf(err), claim)
		}
		stripped := reservedFor("alice", mine)
		delete(stripped.Annotations, storage.ReservedAtAnnotation)
		stripped.Annotations[storage.StrategyAnnotation] = "oidc"
		stripped.Annotations[storage.CredentialStrippedAtAnnotation] = "2026-12-22T09:00:00Z"
		claim, err := VouchForExchange(context.Background(), &fakeLookup{secret: stripped}, naming, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, alice)
		require.NoError(t, err, "a stripped session is still a sign-in")
		assert.Equal(t, mine, claim)
	}
}
