package config

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func refusing(t testing.TB, prefixes, parts []string) RefusedNames {
	t.Helper()
	n, err := NewRefusedNames(prefixes, parts)
	require.NoError(t, err)
	return n
}

// The entries are compared as they are with the name's shortened form, the one
// the username label carries.
func TestRefusedNamesCompareTheShortenedForm(t *testing.T) {
	names := refusing(t, []string{"team-"}, []string{"-ops-"})
	for _, tc := range []struct {
		name, username, label string
		want                  bool
	}{
		{"prefix", "team-a", "team-a", true},
		{"prefix, further on", "my-team-a", "my-team-a", false},
		{"without the dash", "teammate", "teammate", false},
		{"part", "a-ops-b", "a-ops-b", true},
		{"part at the end only", "a-ops", "a-ops", false},
		{"a dot becomes a dash: prefix", "team.a", "team-a--", true},
		{"a dot becomes a dash: part", "a.ops.b", "a-ops-b--", true},
		{"rewriting adds what follows the part", "a.ops", "a-ops--", true},
		{"two dashes, matched", "team--a", "team--a--", true},
		{"two dashes, not matched", "a--b", "a--b--", false},
		{"another letter case", "Team-a", "-eam-a--", false},
		{"long, prefix", "team-" + strings.Repeat("x", 60), "team-" + strings.Repeat("x", 37) + "--", true},
		{"long, part kept", strings.Repeat("x", 37) + "-ops-" + strings.Repeat("y", 30), strings.Repeat("x", 37) + "-ops-" + "--", true},
		{"long, part cut off", strings.Repeat("x", 45) + "-ops-" + strings.Repeat("y", 30), strings.Repeat("x", 42) + "--", false},
		{"56 characters are not cut", strings.Repeat("x", 50) + "-ops-y", strings.Repeat("x", 50) + "-ops-y", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			label, _ := storage.UsernameLabel(tc.username)
			if label != "" { // the label is left off a name that starts with a dash there
				assert.True(t, strings.HasPrefix(label, tc.label), label)
			}
			assert.Equal(t, tc.want, names.Refuses(tc.username))
			assert.False(t, RefusedNames{}.Refuses(tc.username), "empty lists refuse nothing")
		})
	}
}

func TestNewRefusedNamesValidates(t *testing.T) {
	for _, e := range []string{"", " ", "team a", "Team-", "team.", "team_", "té", "*", strings.Repeat("a", 57)} {
		_, err := NewRefusedNames([]string{"team-", e}, nil)
		require.ErrorContains(t, err, "usernames.refusedPrefixes entry 2", "%q", e)
		_, err = NewRefusedNames(nil, []string{e})
		require.ErrorContains(t, err, "usernames.refusedParts entry 1", "%q", e)
	}
	_, err := NewRefusedNames([]string{"-team"}, nil)
	require.ErrorContains(t, err, `starts with "-"`)
	refusing(t, []string{"team-", "a", strings.Repeat("a", 56)}, []string{"-ops-", "-", "--", "0"})
	refusing(t, nil, nil)
}

// The guard's order: who holds the name decides first, whatever the lists say;
// then the lists, for people only; then what it checked before.
func TestNameGuardWithRefusedNames(t *testing.T) {
	const name = "team-a"
	names := refusing(t, []string{"team-"}, nil)
	person := userAs(name, "kc", "1")
	mine := func(s storage.Strategy) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: reservedFor(name, storage.EncodeClaim(s, "kc", "1")).ObjectMeta}
	}
	people := []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC}
	for _, naming := range []storage.Naming{{}, exact} {
		admit := func(n RefusedNames, s storage.Strategy, l *fakeLookup, u userinfo.Info) error {
			g := nameGuard{lookup: l, log: zerolog.Nop(), naming: naming, refused: n}
			_, err := g.admit(context.Background(), s, u)
			return err
		}
		for _, s := range people {
			err := admit(names, s, &fakeLookup{}, person)
			assert.Equal(t, RefusalReserved, RefusalOf(err), "%s: a new name", s)
			st := status.FromError(err)
			assert.Equal(t, http.StatusForbidden, st.Code)
			assert.Equal(t, status.CauseUsernameUnavailable, st.Details.Causes[0].Type)
			assert.NotContains(t, st.Message+st.Details.Causes[0].Message, "refused", "the answer names no list")

			assert.NoError(t, admit(RefusedNames{}, s, &fakeLookup{}, person), "%s: empty lists", s)
			assert.NoError(t, admit(names, s, &fakeLookup{}, userAs("alice", "kc", "1")), "%s: another name", s)

			// Reserved and never used, signed in, and stripped: each holds the name.
			l := &fakeLookup{secret: mine(s), bound: fromIdentitySource(s)}
			assert.NoError(t, admit(names, s, l, person), "%s: an open reservation", s)
			l.secret.Annotations[storage.StrategyAnnotation] = string(s)
			delete(l.secret.Annotations, storage.ReservedAtAnnotation)
			assert.NoError(t, admit(names, s, l, person), "%s: signed in before", s)
			l.secret.Annotations[storage.CredentialStrippedAtAnnotation] = "2026-12-22T09:00:00Z"
			assert.NoError(t, admit(names, s, l, person), "%s: the credential was stripped", s)
			assert.NoError(t, admit(names, s, &fakeLookup{secret: issuedTo(t, name, map[string]string{storage.StrategyAnnotation: string(s)})}, person),
				"%s: a credential from before claims", s)

			assert.Equal(t, RefusalClaimed, RefusalOf(admit(names, s, l, userAs(name, "kc", "2"))), "%s: another holds it", s)
		}
		assert.NoError(t, admit(names, storage.StrategyServiceAccount, &fakeLookup{}, person), "a ServiceAccount mapping may have it")
		// Before the reads that follow: a provisioned or bound name is refused for the list.
		assert.Equal(t, RefusalReserved, RefusalOf(admit(names, storage.StrategyOIDC, &fakeLookup{provisioned: true, bound: true}, person)))
	}
}

// The log line says which rule refused, and names neither the user nor an entry.
func TestRefusedNameLogsNoIdentity(t *testing.T) {
	logs, l := logtest.Capture()
	names := refusing(t, []string{logtest.User[:3]}, nil)
	g := nameGuard{lookup: &fakeLookup{}, log: l, refused: names}
	_, err := g.admit(context.Background(), storage.StrategyOIDC, sentinelUser(logtest.User))
	require.Equal(t, RefusalReserved, RefusalOf(err))
	assert.Contains(t, logs.String(), "usernames.refusedPrefixes")
	logtest.NoIdentity(t, logs)
}

// The basic User's condition asks the same question.
func TestNameRefusalWithRefusedNames(t *testing.T) {
	names := refusing(t, nil, []string{"am-"})
	who := Claimant{Strategy: storage.StrategyBasic, Issuer: "kc", Subject: "1"}
	for _, naming := range []storage.Naming{{}, exact} {
		ask := func(n RefusedNames, w Claimant, l *fakeLookup) Refusal {
			why, err := NameRefusal(context.Background(), l, naming, n, w, "team-a")
			require.NoError(t, err)
			return why
		}
		held := &fakeLookup{secret: reservedFor("team-a", who.Claim())}
		assert.Equal(t, RefusalReserved, ask(names, who, &fakeLookup{}))
		assert.Empty(t, ask(RefusedNames{}, who, &fakeLookup{}))
		assert.Empty(t, ask(names, who, held))
		assert.Equal(t, RefusalClaimed, ask(names, Claimant{Strategy: storage.StrategyBasic, Issuer: "kc", Subject: "2"}, held))
	}
}

// A check answers who holds the name first, so its holder is told that it is
// their own; a name nobody holds is reserved, before provisioned and bound.
func TestCheckWithRefusedNames(t *testing.T) {
	names := refusing(t, []string{"team-"}, nil)
	mine := storage.EncodeClaim(storage.StrategyOIDC, "kc", "1")
	for _, naming := range []storage.Naming{{}, exact} {
		check := func(n RefusedNames, l NameLookup, username, expected string) NameCheck {
			got, err := CheckUsernameDetail(context.Background(), l, naming, n, username, expected)
			require.NoError(t, err)
			return got
		}
		held := &fakeLookup{secret: reservedFor("team-a", mine)}
		no := false
		assert.Equal(t, NameCheck{Unavailable: UnavailableReserved}, check(names, &fakeLookup{provisioned: true, bound: true}, "team-a", mine))
		assert.Equal(t, NameCheck{Unavailable: UnavailableClaimed, ClaimedBy: ClaimedByYou, SignedIn: &no}, check(names, held, "team-a", mine))
		assert.Equal(t, NameCheck{Unavailable: UnavailableClaimed, ClaimedBy: ClaimedByAnother}, check(names, held, "team-a", "x"))
		assert.Equal(t, NameCheck{Unavailable: UnavailableClaimed}, check(names, held, "team-a", ""))
		assert.Equal(t, NameCheck{}, check(names, &fakeLookup{}, "alice", ""))
		assert.Equal(t, NameCheck{}, check(RefusedNames{}, &fakeLookup{}, "team-a", ""))
		assert.Equal(t, NameCheck{Unavailable: UnavailableInvalid}, check(names, &fakeLookup{}, "Team_a", ""))
	}
}

// A person who has signed in is exchanged, and gets the delegated and the
// step-up credential, although their name is on a list set since; the first
// step-up of a name nobody holds is refused like a first sign-in.
func TestRefusedNamesLeaveAHoldersCredentials(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	const name = "team-a"
	mine := storage.EncodeClaim(storage.StrategyOIDC, "kc", "1")
	sec := issuedTo(t, name, map[string]string{storage.UsernameAnnotation: name, storage.ClaimAnnotation: mine, storage.StrategyAnnotation: "oidc"})
	sec.Name = name + "-clientconfig"
	held := map[string]*corev1.Secret{sec.Name: sec}

	claim, err := VouchForExchange(t.Context(), &namesLookup{secrets: held}, exact, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, userAs(name, "kc", "1"))
	require.NoError(t, err)
	_, _, err = SessionIdentity(t.Context(), &namesLookup{secrets: held}, exact, zerolog.Nop(), name)
	require.NoError(t, err)

	_, rc := newStoreAPI(t, held)
	gen := exactGenerator(t, rc, held)
	WithRefusedNames(refusing(t, []string{"team-"}, nil))(gen)
	_, err = gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs(name, "kc", "1", "devs"), "dispatcher", claim, time.Minute)
	require.NoError(t, err)
	stepUp := userinfo.NewStepUpUser(userAs(name, "kc", "1", "devs"), 2)
	_, err = gen.GenerateStepUp(storage.StrategyOIDC, stepUp, MinCertDuration)
	require.NoError(t, err)

	gen.lookup = &namesLookup{}
	_, err = gen.GenerateStepUp(storage.StrategyOIDC, stepUp, MinCertDuration)
	assert.Equal(t, RefusalReserved, RefusalOf(err))
}
