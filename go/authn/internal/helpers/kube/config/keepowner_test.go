package config

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// ownerIs is a Person object that says username is claim's, who has signed in.
func ownerIs(username, claim string) storage.Owner {
	return storage.Owner{Username: username, Hash: storage.OwnerHash(username, claim), SignedIn: true}
}

// lookupWith is a lookup for naming, which finds secrets by name.
func lookupWith(naming storage.Naming, owner storage.Owner, ownerErr error, secrets map[string]*corev1.Secret) NameLookup {
	if naming.Exact {
		return &namesLookup{secrets: secrets, owner: owner, ownerErr: ownerErr}
	}
	l := &fakeLookup{owner: owner, ownerErr: ownerErr}
	for _, s := range secrets {
		l.secret = s
	}
	return l
}

func askedFor(l NameLookup) []string {
	if n, ok := l.(*namesLookup); ok {
		return n.asked
	}
	return l.(*fakeLookup).asked
}

// A name without a Secret whose Person object says whose it is goes to that
// identity only, whatever else the guard looks at for a new name; to nobody when
// the object can't be read.
func TestTheOwnerDecidesANameWithoutASecret(t *testing.T) {
	down := errors.New("down")
	for _, naming := range []storage.Naming{{}, exact} {
		for _, tc := range []struct {
			strategy storage.Strategy
			issuer   string
		}{
			{storage.StrategyBasic, ""}, {storage.StrategyServiceAccount, ""}, {storage.StrategyLDAP, "ldap"},
			{storage.StrategyOAuth, "github"}, {storage.StrategyOIDC, "kc"},
		} {
			mine := ownerIs(userX, storage.EncodeClaim(tc.strategy, tc.issuer, "1"))
			mine.ValidAfter = "2026-12-14T10:00:00Z"
			admit := func(l NameLookup, id string) (string, string, error) {
				g := nameGuard{lookup: l, log: zerolog.Nop(), naming: naming, refused: refusing(t, []string{"john"}, nil)}
				claim, err := g.admit(t.Context(), tc.strategy, userAs(userX, tc.issuer, id))
				return claim, g.validAfter, err
			}
			msg := string(tc.strategy)

			// Bound, provisioned and refused by a list: for a new name only.
			var l NameLookup = &fakeLookup{owner: mine, bound: true, provisioned: true}
			if naming.Exact {
				l = &namesLookup{owner: mine, bound: true, provisioned: true}
			}
			claim, validAfter, err := admit(l, "1")
			require.NoError(t, err, msg)
			assert.True(t, storage.SameClaim(claim, storage.EncodeClaim(tc.strategy, tc.issuer, "1")), msg)
			assert.Equal(t, mine.ValidAfter, validAfter, msg)

			_, _, err = admit(lookupWith(naming, mine, nil, nil), "2")
			assert.Equal(t, RefusalClaimed, RefusalOf(err), msg)
			assert.Equal(t, http.StatusForbidden, status.FromError(err).Code, msg)

			_, _, err = admit(lookupWith(naming, storage.Owner{}, down, nil), "1")
			require.Error(t, err, msg)
			assert.Empty(t, RefusalOf(err), msg)
			assert.Equal(t, http.StatusServiceUnavailable, status.FromError(err).Code, msg)
		}
	}
}

// The same id at another issuer or strategy, and the same identity under another
// username, isn't the owner. A field that isn't a hash is nobody's.
func TestOnlyTheWholeIdentityIsTheOwner(t *testing.T) {
	owner := ownerIs("alice", storage.EncodeClaim(storage.StrategyOIDC, "kc", "1"))
	other := owner
	other.Username = "bob"
	for name, tc := range map[string]struct {
		owner    storage.Owner
		strategy storage.Strategy
		issuer   string
		username string
	}{
		"another issuer":    {owner, storage.StrategyOIDC, "kc2", "alice"},
		"another strategy":  {owner, storage.StrategyOAuth, "kc", "alice"},
		"another username":  {other, storage.StrategyOIDC, "kc", "bob"},
		"not a hash at all": {storage.Owner{Username: "alice", Hash: "x"}, storage.StrategyOIDC, "kc", "alice"},
	} {
		_, err := (&nameGuard{lookup: &fakeLookup{owner: tc.owner}, log: zerolog.Nop()}).admit(t.Context(), tc.strategy, userAs(tc.username, tc.issuer, "1"))
		assert.Equal(t, RefusalClaimed, RefusalOf(err), name)
	}
}

// Where there is a Secret of the username it decides, and the object isn't asked,
// also when the Secret says no claim. Another username's Secret under a shared
// name says nothing about this one.
func TestASecretDecidesAndTheOwnerIsNotAsked(t *testing.T) {
	mine, theirs := claims(storage.StrategyOIDC, "1"), claims(storage.StrategyOIDC, "2")
	for name, tc := range map[string]struct {
		naming storage.Naming
		secret *corev1.Secret
		owner  string
		want   Refusal
		asked  bool
	}{
		"legacy: the Secret is mine":            {storage.Naming{}, ownedBy(t, sharedY, userX, map[string]string{storage.ClaimAnnotation: mine}), theirs, "", false},
		"legacy: the Secret is theirs":          {storage.Naming{}, ownedBy(t, sharedY, userX, map[string]string{storage.ClaimAnnotation: theirs}), mine, RefusalClaimed, false},
		"legacy: no claim":                      {storage.Naming{}, ownedBy(t, sharedY, userX, map[string]string{storage.StrategyAnnotation: "ldap"}), mine, RefusalHeldLegacy, false},
		"legacy: no claim and no username":      {storage.Naming{}, secretWith(map[string]string{storage.StrategyAnnotation: "ldap"}), mine, RefusalHeldLegacy, false},
		"legacy: another username's":            {storage.Naming{}, ownedBy(t, sharedY, userY, map[string]string{storage.ClaimAnnotation: theirs}), mine, RefusalClaimed, true},
		"exact: the exact one is mine":          {exact, ownedBy(t, exactX, userX, map[string]string{storage.ClaimAnnotation: mine}), theirs, "", false},
		"exact: the legacy one is mine":         {exact, ownedBy(t, sharedY, userX, map[string]string{storage.ClaimAnnotation: mine}), theirs, "", false},
		"exact: another username's, I own it":   {exact, ownedBy(t, sharedY, userY, map[string]string{storage.ClaimAnnotation: theirs}), mine, "", true},
		"exact: another username's, theirs too": {exact, ownedBy(t, sharedY, userY, map[string]string{storage.ClaimAnnotation: mine}), theirs, RefusalClaimed, true},
	} {
		t.Run(name, func(t *testing.T) {
			l := lookupWith(tc.naming, ownerIs(userX, tc.owner), nil, map[string]*corev1.Secret{tc.secret.Name: tc.secret})
			_, err := (&nameGuard{lookup: l, log: zerolog.Nop(), naming: tc.naming}).admit(t.Context(), storage.StrategyOIDC, userAs(userX, "kc", "1"))
			assert.Equal(t, tc.want, RefusalOf(err))
			assert.Equal(t, tc.want == "", err == nil, "%v", err)
			assert.Equal(t, tc.asked, contains(askedFor(l), "owner"))
		})
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// ownerGenerator is a generator of alice's, who has no Secret, with what her
// Person object says.
func ownerGenerator(t *testing.T, naming storage.Naming, owner storage.Owner, ownerErr error) (*kubeconfigGenerator, *storeAPI) {
	t.Helper()
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	cli, _ := fakeSigner(t)
	gen := NewGenerator(rc, Naming(naming), CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
		Log(zerolog.Nop()), Lookup(lookupWith(naming, owner, ownerErr, nil))).(*kubeconfigGenerator)
	gen.csrClient = cli
	return gen, api
}

// The owner's new Secret, a step-up's too, carries the valid-after of their Person
// object, and a request that arrived before it stores nothing. Nor does one whose
// object can't be read, or somebody else's.
func TestTheOwnersNewSecretKeepsValidAfter(t *testing.T) {
	limit := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	alice := person("alice", storage.StrategyOIDC)
	owner := ownerIs("alice", verifiedClaim(storage.StrategyOIDC, alice))
	owner.ValidAfter = endpoints.FormatValidAfter(limit)
	for _, naming := range []storage.Naming{{}, exact} {
		for _, stepUp := range []bool{false, true} {
			gen, api := ownerGenerator(t, naming, owner, nil)
			_, err := signInOrStepUp(gen, "alice", stepUp, ArrivedAt(limit.Add(-time.Second)))
			require.Error(t, err, "stepUp %v: it arrived before the end", stepUp)
			assert.Empty(t, api.written)

			_, err = signInOrStepUp(gen, "alice", stepUp, ArrivedAt(limit.Add(time.Second)))
			require.NoError(t, err)
			require.NotEmpty(t, api.stored)
			for name, sec := range api.stored {
				assert.Equal(t, owner.ValidAfter, sec.Annotations[endpoints.ValidAfterAnnotation], name)
			}

			other := owner
			other.Hash = storage.OwnerHash("alice", claims(storage.StrategyOIDC, "somebody"))
			gen, api = ownerGenerator(t, naming, other, nil)
			_, err = signInOrStepUp(gen, "alice", stepUp)
			assert.Equal(t, RefusalClaimed, RefusalOf(err))
			assert.Empty(t, api.written)

			gen, api = ownerGenerator(t, naming, storage.Owner{}, errors.New("down"))
			_, err = signInOrStepUp(gen, "alice", stepUp)
			require.Error(t, err)
			assert.Empty(t, api.written)
		}
	}
}

// What only looks the person up compares the owner too: another's is claimed, the
// owner hasn't a sign-in to vouch for.
func TestVouchAndSessionIdentityWithAnOwner(t *testing.T) {
	mine, theirs := claims(storage.StrategyOIDC, "1"), claims(storage.StrategyOIDC, "2")
	for _, tc := range []struct {
		owner string
		want  Refusal
	}{{mine, RefusalNotSignedIn}, {theirs, RefusalClaimed}} {
		l := &namesLookup{owner: ownerIs("alice", tc.owner)}
		_, err := VouchForExchange(t.Context(), l, exact, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, userAs("alice", "kc", "1"))
		assert.Equal(t, tc.want, RefusalOf(err))
	}
	_, _, err := SessionIdentity(t.Context(), &namesLookup{owner: ownerIs("alice", mine)}, exact, zerolog.Nop(), "alice")
	assert.Equal(t, RefusalNotSignedIn, RefusalOf(err))
	_, err = VouchForExchange(t.Context(), &namesLookup{ownerErr: errors.New("down")}, exact, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, userAs("alice", "kc", "1"))
	require.Error(t, err)
	assert.Empty(t, RefusalOf(err))
}

// The check answers as the guard would decide.
func TestCheckWithAnOwner(t *testing.T) {
	mine, theirs := claims(storage.StrategyOIDC, "1"), claims(storage.StrategyOIDC, "2")
	for username, naming := range map[string]storage.Naming{userY: {}, userX: exact} {
		check := func(l NameLookup, expected string) NameCheck {
			t.Helper()
			got, err := CheckUsernameDetail(t.Context(), l, naming, refusing(t, []string{"john"}, nil), username, expected)
			require.NoError(t, err)
			return got
		}
		owner := ownerIs(username, mine)
		got := check(lookupWith(naming, owner, nil, nil), mine)
		assert.Equal(t, UnavailableClaimed, got.Unavailable)
		assert.Equal(t, ClaimedByYou, got.ClaimedBy)
		got = check(lookupWith(naming, owner, nil, nil), theirs)
		assert.Equal(t, UnavailableClaimed, got.Unavailable)
		assert.NotEqual(t, ClaimedByYou, got.ClaimedBy)
		got = check(lookupWith(naming, owner, nil, nil), "")
		assert.Equal(t, UnavailableClaimed, got.Unavailable)

		_, err := CheckUsernameDetail(t.Context(), lookupWith(naming, storage.Owner{}, errors.New("down"), nil), naming, RefusedNames{}, username, mine)
		assert.Error(t, err)

		ok, err := signedInUnder(t.Context(), lookupWith(naming, owner, nil, nil), naming, username, mine)
		require.NoError(t, err)
		assert.True(t, ok)
		owner.SignedIn, owner.Reserved = false, true
		ok, err = signedInUnder(t.Context(), lookupWith(naming, owner, nil, nil), naming, username, mine)
		require.NoError(t, err)
		assert.False(t, ok, "reserved only")
	}
}

// A name authn doesn't issue is its owner's own in the check, and for everybody else
// one it doesn't issue.
func TestCheckOfANameNotIssuedWithAnOwner(t *testing.T) {
	mine, theirs := claims(storage.StrategyOIDC, "1"), claims(storage.StrategyOIDC, "2")
	for _, tc := range []struct {
		naming   storage.Naming
		username string
		why      Unavailable
	}{{storage.Naming{}, userX, UnavailableInvalid}, {exact, "Alice.Smith", UnavailableInvalid}, {exact, "kube-alice", UnavailableReserved}} {
		owner := ownerIs(tc.username, mine)
		for expected, want := range map[string]NameCheck{mine: {Unavailable: UnavailableClaimed, ClaimedBy: ClaimedByYou}, theirs: {Unavailable: tc.why}, "": {Unavailable: tc.why}} {
			why, by, err := CheckUsernameFor(t.Context(), lookupWith(tc.naming, owner, nil, nil), tc.naming, tc.username, expected)
			require.NoError(t, err, tc.username)
			assert.Equal(t, want, NameCheck{Unavailable: why, ClaimedBy: by}, tc.username)
		}
		_, _, err := CheckUsernameFor(t.Context(), lookupWith(tc.naming, storage.Owner{}, errors.New("down"), nil), tc.naming, tc.username, mine)
		assert.Error(t, err, tc.username)
	}
}

// Under a name two usernames share, the check finds the other one's Secret: it says
// nothing about whose this username is, and the Person object does.
func TestCheckUnderAnothersSecretWithAnOwner(t *testing.T) {
	mine, theirs := claims(storage.StrategyOIDC, "1"), claims(storage.StrategyOIDC, "2")
	you, another := NameCheck{Unavailable: UnavailableClaimed, ClaimedBy: ClaimedByYou}, NameCheck{Unavailable: UnavailableClaimed, ClaimedBy: ClaimedByAnother}
	for name, tc := range map[string]struct {
		naming             storage.Naming
		username, issuedTo string
		owner              string // "": the object doesn't say
		want               NameCheck
	}{
		"legacy: not noted":       {storage.Naming{}, userY, userX, "", you},
		"legacy: mine":            {storage.Naming{}, userY, userX, mine, you},
		"legacy: somebody else's": {storage.Naming{}, userY, userX, theirs, another},
		"exact: not noted":        {exact, userX, userY, "", NameCheck{Unavailable: UnavailableHeldLegacy}},
		"exact: mine":             {exact, userX, userY, mine, you},
		"exact: somebody else's":  {exact, userX, userY, theirs, another},
	} {
		t.Run(name, func(t *testing.T) {
			secrets := map[string]*corev1.Secret{sharedY: ownedBy(t, sharedY, tc.issuedTo, map[string]string{storage.ClaimAnnotation: mine})}
			owner := storage.Owner{Username: tc.username}
			if tc.owner != "" {
				owner = ownerIs(tc.username, tc.owner)
			}
			why, by, err := CheckUsernameFor(t.Context(), lookupWith(tc.naming, owner, nil, secrets), tc.naming, tc.username, mine)
			require.NoError(t, err)
			assert.Equal(t, tc.want, NameCheck{Unavailable: why, ClaimedBy: by})
			_, _, err = CheckUsernameFor(t.Context(), lookupWith(tc.naming, storage.Owner{}, errors.New("down"), secrets), tc.naming, tc.username, mine)
			assert.Error(t, err)
		})
	}
}

// A token's session is the one of a Secret issued to another username only when the
// Person object doesn't say another owner.
func TestSessionIdentityUnderAnothersSecretWithAnOwner(t *testing.T) {
	onSecret := claims(storage.StrategyOIDC, "1")
	sec := ownedBy(t, sharedY, userY, map[string]string{storage.ClaimAnnotation: onSecret, storage.StrategyAnnotation: "oidc"})
	for owner, want := range map[string]Refusal{onSecret: "", claims(storage.StrategyOIDC, "2"): RefusalClaimed} {
		_, claim, err := SessionIdentity(t.Context(), &fakeLookup{secret: sec, owner: ownerIs(userX, owner)}, storage.Naming{}, zerolog.Nop(), userX)
		assert.Equal(t, want, RefusalOf(err), owner)
		assert.Equal(t, want == "", err == nil && claim == onSecret, "%v", err)
	}
}

// reservations is a ReservationStore that keeps what it was asked.
type reservations struct {
	created []*corev1.Secret
	deleted []string
}

func (r *reservations) Create(_ context.Context, sec *corev1.Secret) (*corev1.Secret, error) {
	r.created = append(r.created, sec)
	return sec, nil
}

func (r *reservations) Delete(_ context.Context, name, _, _ string) error {
	r.deleted = append(r.deleted, name)
	return nil
}

// A reservation made again for the owner keeps what was ended ended.
func TestTheOwnersNewReservationKeepsValidAfter(t *testing.T) {
	who := Claimant{Strategy: storage.StrategyOIDC, Issuer: "kc", Subject: "1"}
	for _, naming := range []storage.Naming{{}, exact} {
		for _, limit := range []string{"2026-12-14T10:00:00Z", ""} {
			owner := ownerIs("alice", who.Claim())
			owner.ValidAfter = limit
			store := &reservations{}
			_, err := ReserveUsername(t.Context(), lookupWith(naming, owner, nil, nil), store, naming, RefusedNames{}, zerolog.Nop(), "alice", who, time.Unix(0, 0))
			require.NoError(t, err)
			require.Len(t, store.created, 1)
			have, there := store.created[0].Annotations[endpoints.ValidAfterAnnotation]
			assert.Equal(t, limit, have)
			assert.Equal(t, limit != "", there)
		}
	}
}

// failingName is a namesLookup that can't read one Secret.
type failingName struct {
	*namesLookup
	name string
}

func (f failingName) Secret(ctx context.Context, name string) (*corev1.Secret, error) {
	if name == f.name {
		return nil, errors.New("down")
	}
	return f.namesLookup.Secret(ctx, name)
}

// A release looks at the object only without a Secret of the username, the one
// under the legacy name too, and frees nothing that it can't read.
func TestReleaseWithAnOwner(t *testing.T) {
	who := Claimant{Strategy: storage.StrategyOIDC, Issuer: "kc", Subject: "1"}
	reserved := ownerIs(userX, who.Claim())
	reserved.SignedIn, reserved.Reserved = false, true
	another := reserved
	another.Hash = storage.OwnerHash(userX, claims(storage.StrategyOIDC, "2"))
	reservation := map[string]*corev1.Secret{exactX: reservedFor(userX, who.Claim())}
	signedIn := map[string]*corev1.Secret{sharedY: ownedBy(t, sharedY, userX, map[string]string{storage.ClaimAnnotation: who.Claim(), storage.StrategyAnnotation: "oidc"})}
	down := errors.New("down")
	for name, tc := range map[string]struct {
		lookup                 NameLookup
		changed, freed, failed bool
	}{
		"only the object":                        {&namesLookup{owner: reserved}, false, true, false},
		"only the object, another's":             {&namesLookup{owner: another}, false, false, false},
		"only the object, unreadable":            {&namesLookup{ownerErr: down}, false, false, true},
		"its reservation":                        {&namesLookup{secrets: reservation, owner: reserved}, true, false, false},
		"its reservation, an older object":       {&namesLookup{secrets: reservation, owner: another}, true, false, false},
		"its reservation, unreadable object":     {&namesLookup{secrets: reservation, ownerErr: down}, false, false, true},
		"a session under the legacy name":        {&namesLookup{secrets: signedIn, owner: reserved}, false, false, false},
		"the legacy name's Secret is unreadable": {failingName{&namesLookup{owner: reserved}, sharedY}, false, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			store := &reservations{}
			got, err := ReleaseUsername(t.Context(), tc.lookup, store, exact, userX, who)
			assert.Equal(t, tc.failed, err != nil, "%v", err)
			assert.Equal(t, tc.changed, got.Changed)
			assert.Equal(t, tc.freed, got.Freed)
			assert.Equal(t, tc.changed, len(store.deleted) == 1)
		})
	}
}

type owners struct {
	storage.OwnersReader
	owned []storage.Owner
	err   error
}

func (o owners) Owned(context.Context, string) ([]storage.Owner, error) { return o.owned, o.err }

// The usernames of an identity include the ones only their Person object says,
// and not one whose Secret is another identity's.
func TestNamesOfWithOwners(t *testing.T) {
	const ns = "krateo-system"
	mine, theirs := claims(storage.StrategyOIDC, "me"), claims(storage.StrategyOIDC, "you")
	sec := func(username, claim string) *corev1.Secret {
		s := secretWith(map[string]string{storage.UsernameAnnotation: username, storage.StrategyAnnotation: "oidc", storage.ClaimAnnotation: claim})
		s.Name, s.Namespace = username+"-clientconfig", ns
		return s
	}
	reserved := ownerIs("carol", mine)
	reserved.SignedIn, reserved.Reserved = false, true
	cli := fake.NewSimpleClientset(sec("alice", mine), sec("bob", theirs))
	who := Claimant{Strategy: storage.StrategyOIDC, Issuer: "kc", Subject: "me"}
	got, err := NamesOf(t.Context(), cli, ns, owners{owned: []storage.Owner{ownerIs("alice", mine), ownerIs("bob", mine), reserved, ownerIs("dave", mine)}}, who)
	require.NoError(t, err)
	assert.Equal(t, []IdentityName{{"alice", true}, {"carol", false}, {"dave", true}}, got.Names)
	_, err = NamesOf(t.Context(), cli, ns, owners{err: errors.New("down")}, who)
	assert.Error(t, err)
}
