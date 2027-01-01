package sessions

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// keepingOwners is a's options with people.keepOwner.
func keepingOwners(a *objectAPI) Options {
	o := a.options()
	o.Owners = &people.Blocker{Store: o.People}
	return o
}

func activeOf(who Claimant) map[string]any {
	s := map[string]any{"state": "Active", "strategy": "oidc", "principal": "human"}
	if who != (Claimant{}) {
		s["ownerHash"] = storage.OwnerHash(john, who.claim())
	}
	return s
}

func secretOf(name string, who Claimant) *corev1.Secret {
	s := endedSession(name, john)
	delete(s.Annotations, storage.BlockedAnnotation)
	return claimed(s, who)
}

// A move writes the owner after the Secrets: always with the setting on, and with
// it off only where one is noted.
func TestMoveNotesTheNewOwner(t *testing.T) {
	to := storage.OwnerHash(john, newAccount.claim())
	for name, tc := range map[string]struct {
		on    bool
		there map[string]any
		want  any
	}{
		"on":                   {true, activeOf(oldAccount), to},
		"on, none noted":       {true, activeOf(Claimant{}), to},
		"on, no object":        {true, nil, to},
		"on, an older account": {true, activeOf(thirdAccount), to},
		"off":                  {false, activeOf(oldAccount), to},
		"off, none noted":      {false, activeOf(Claimant{}), nil},
		"off, no object":       {false, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(secretOf(moveExact, oldAccount), secretOf(moveLegacy, oldAccount))
			if tc.there != nil {
				a.putPerson(john, tc.there)
			}
			o := a.options()
			if tc.on {
				o = keepingOwners(a)
			}
			_, err := Move(t.Context(), o, theMove)
			require.NoError(t, err)
			assert.Equal(t, tc.want, a.status(john)["ownerHash"])
			lastSecret, owner := 0, 0
			for i, c := range a.calls {
				if strings.HasPrefix(c, "update secrets") {
					lastSecret = i
				}
				if strings.HasPrefix(c, "update people") || strings.HasPrefix(c, "create people") {
					owner = i
				}
			}
			if tc.want != nil {
				assert.NotEmpty(t, a.status(john)["validAfter"])
				assert.Less(t, lastSecret, owner, "the Secrets first")
			}
			if tc.there == nil {
				return
			}
			writes := a.writes()
			_, err = Move(t.Context(), o, theMove)
			require.NoError(t, err)
			assert.Equal(t, writes, a.writes(), "a repeat has nothing to do")
		})
	}
}

// Stopped at any write, a move is finished by a repeat, and the owner is never the
// new account before the Secrets are.
func TestMoveStoppedAnywhereNotesTheOwnerAtLast(t *testing.T) {
	to := storage.OwnerHash(john, newAccount.claim())
	for stopAt := 1; ; stopAt++ {
		a := newAPI(secretOf(moveExact, oldAccount), secretOf(moveLegacy, oldAccount))
		a.putPerson(john, activeOf(oldAccount))
		n := 0
		a.before = func(call string, _ int) error {
			if strings.HasPrefix(call, "update") || strings.HasPrefix(call, "create") {
				if n++; n >= stopAt {
					return errors.New("stopped")
				}
			}
			return nil
		}
		_, err := Move(t.Context(), keepingOwners(a), theMove)
		if err == nil {
			require.Greater(t, stopAt, 3, "two Secrets and the object")
			return
		}
		if stopAt > 1 {
			require.ErrorIs(t, err, ErrPartial)
		}
		assert.NotEqual(t, to, a.status(john)["ownerHash"])
		a.before = nil
		_, err = Move(t.Context(), keepingOwners(a), theMove)
		require.NoError(t, err)
		assert.Equal(t, to, a.status(john)["ownerHash"])
		require.Less(t, stopAt, 20)
	}
}

// Without a Secret the object decides who the name is moved from, and is all
// that is written. What the old account had ends before the name is the new one's.
func TestMoveOfANameWithoutASecret(t *testing.T) {
	a := newAPI()
	a.putPerson(john, activeOf(oldAccount))
	_, err := Move(t.Context(), a.options(), theMove)
	require.ErrorIs(t, err, ErrNotHeld, "off: as ever")

	var limitFirst bool
	a.before = func(call string, _ int) error {
		if strings.HasPrefix(call, "update people") && a.status(john)["validAfter"] != nil {
			limitFirst = true
		}
		return nil
	}
	res, err := Move(t.Context(), keepingOwners(a), theMove)
	require.NoError(t, err)
	assert.True(t, res.Moved)
	assert.True(t, res.Changed)
	assert.Equal(t, oldAccount.claim(), res.Held)
	assert.True(t, limitFirst, "valid-after is there before the owner changes")
	assert.Equal(t, storage.OwnerHash(john, newAccount.claim()), a.status(john)["ownerHash"])
	assert.NotEmpty(t, a.status(john)["validAfter"])
	assert.Empty(t, a.secretNames())

	writes, before := a.writes(), a.status(john)["validAfter"]
	res, err = Move(t.Context(), keepingOwners(a), theMove)
	require.NoError(t, err, "a repeat")
	assert.False(t, res.Moved)
	assert.Equal(t, writes, a.writes())
	assert.Equal(t, before, a.status(john)["validAfter"])
}

func TestMoveOfANameWithoutASecretRefusals(t *testing.T) {
	reserved := activeOf(oldAccount)
	reserved["state"] = "Reserved"
	delete(reserved, "strategy")
	blocked := activeOf(oldAccount)
	blocked["state"] = "Blocked"
	for name, tc := range map[string]struct {
		status map[string]any
		want   error
	}{
		"no object":         {nil, ErrNotHeld},
		"no owner":          {activeOf(Claimant{}), ErrNotHeld},
		"reserved":          {reserved, ErrNotHeld},
		"another account's": {activeOf(thirdAccount), ErrNotFrom},
		"blocked":           {blocked, ErrBlocked},
	} {
		a := newAPI()
		if tc.status != nil {
			a.putPerson(john, tc.status)
		}
		_, err := Move(t.Context(), keepingOwners(a), theMove)
		require.ErrorIs(t, err, tc.want, name)
		assert.Zero(t, a.writes(), name)
	}
	a := newAPI()
	a.putPerson(john, activeOf(oldAccount))
	a.before = func(call string, _ int) error {
		if strings.HasPrefix(call, "get people") {
			return errors.New("down")
		}
		return nil
	}
	_, err := Move(t.Context(), keepingOwners(a), theMove)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotHeld)
	assert.Zero(t, a.writes())
}

// An end, an unblock and a retire for an identity the name isn't: refused, with
// nothing written. With the setting off as ever: no Secret, nobody to compare with.
func TestAClaimantIsComparedWithTheOwner(t *testing.T) {
	calls := map[string]func(Options, Claimant) error{
		"end": func(o Options, who Claimant) error {
			_, err := End(t.Context(), o, EndRequest{Username: john, Claimant: &who, Block: true})
			return err
		},
		"unblock": func(o Options, who Claimant) error {
			_, err := Unblock(t.Context(), o, UnblockRequest{Username: john, Claimant: &who})
			return err
		},
		"retire": func(o Options, who Claimant) error {
			req := johnsRetire()
			req.Claimant = who
			_, err := Retire(t.Context(), o, req)
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			noted := func() *objectAPI {
				a := newAPI()
				s := blockedStatus()
				s["ownerHash"] = storage.OwnerHash(john, oldAccount.claim())
				a.putPerson(john, s)
				return a
			}
			a := noted()
			require.ErrorIs(t, call(keepingOwners(a), newAccount), ErrNameClaimed)
			assert.Zero(t, a.writes())
			require.NoError(t, call(keepingOwners(a), oldAccount))
			require.NoError(t, call(noted().options(), newAccount), "off")
		})
	}
}

// A retired name has no owner left, and says whose it was.
func TestRetireTakesTheOwnerAway(t *testing.T) {
	a := newAPI()
	s := blockedStatus()
	s["ownerHash"] = storage.OwnerHash(john, oldAccount.claim())
	a.putPerson(john, s)
	res, err := Retire(t.Context(), keepingOwners(a), johnsRetire())
	require.NoError(t, err)
	assert.Equal(t, oldAccount.claim(), res.Claim)
	assert.False(t, res.NoAccount)
	wantRetired(t, a)
}

// An object without the last move: the next move or repeat puts the owner right
// from the Secrets.
func TestAnOlderObjectAfterAMove(t *testing.T) {
	a := newAPI(secretOf(moveExact, newAccount))
	a.secrets[moveExact].Annotations[endpoints.ValidAfterAnnotation] = stamp(t0.Add(time.Minute))
	a.putPerson(john, activeOf(oldAccount))
	_, err := Move(t.Context(), keepingOwners(a), theMove)
	require.NoError(t, err)
	assert.Equal(t, storage.OwnerHash(john, newAccount.claim()), a.status(john)["ownerHash"])

	a = newAPI()
	a.putPerson(john, activeOf(oldAccount))
	back := MoveRequest{Username: john, From: newAccount, To: oldAccount}
	res, err := Move(t.Context(), keepingOwners(a), back)
	require.NoError(t, err)
	assert.False(t, res.Moved, "it says the old account's already")
}

// A repeat later on ends nothing again: what the new account was given meanwhile
// stays.
func TestARepeatedMoveWithoutASecretKeepsTheEnd(t *testing.T) {
	a := newAPI()
	a.putPerson(john, activeOf(oldAccount))
	o := keepingOwners(a)
	_, err := Move(t.Context(), o, theMove)
	require.NoError(t, err)
	writes, before := a.writes(), a.status(john)["validAfter"]
	o.Now = func() time.Time { return retireAt.Add(time.Hour) }
	_, err = Move(t.Context(), o, theMove)
	require.NoError(t, err)
	assert.Equal(t, before, a.status(john)["validAfter"])
	assert.Equal(t, writes, a.writes())
}

// The object says the new owner only when nobody else got the name since the move's
// other writes: a third account on the Secret, or, with no other Secret than a
// step-up's, on the object.
func TestMoveNotesNoOwnerWhenTheNameChangedMeanwhile(t *testing.T) {
	for name, tc := range map[string]struct {
		secret *corev1.Secret
		when   string // the write before the last look
		change func(*objectAPI)
		owner  Claimant
	}{
		"the Secret": {secretOf(moveExact, oldAccount), "update people",
			func(a *objectAPI) { a.putSecret(secretOf(moveExact, thirdAccount)) }, oldAccount},
		"the object": {secretOf(moveStepUp, oldAccount), "update secrets",
			func(a *objectAPI) { a.putPerson(john, activeOf(thirdAccount)) }, thirdAccount},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(tc.secret)
			a.putPerson(john, activeOf(oldAccount))
			done := false
			a.after = func(call string, _ int) error {
				if !done && strings.HasPrefix(call, tc.when) {
					done = true
					tc.change(a)
				}
				return nil
			}
			_, err := Move(t.Context(), keepingOwners(a), theMove)
			require.True(t, done)
			require.ErrorIs(t, err, people.ErrChanged)
			require.ErrorIs(t, err, ErrPartial)
			assert.Equal(t, storage.OwnerHash(john, tc.owner.claim()), a.status(john)["ownerHash"])
		})
	}
}

// A step-up Secret alone doesn't say whose the username is, whoever it names.
func TestAStepUpSecretAloneDoesNotDecide(t *testing.T) {
	a := newAPI(secretOf(moveStepUp, newAccount))
	a.putPerson(john, activeOf(oldAccount))
	_, err := End(t.Context(), keepingOwners(a), EndRequest{Username: john, Claimant: &newAccount, Block: true})
	require.ErrorIs(t, err, ErrNameClaimed)
	_, err = Unblock(t.Context(), keepingOwners(a), UnblockRequest{Username: john, Claimant: &newAccount})
	require.ErrorIs(t, err, ErrNameClaimed)
	assert.Zero(t, a.writes())
}

// A move without a Secret that stops between its two writes says that it wrote, so
// that it is repeated, and the repeat finishes it.
func TestAMoveWithoutASecretStoppedHalfwayIsPartial(t *testing.T) {
	a := newAPI()
	a.putPerson(john, activeOf(oldAccount))
	n := 0
	a.before = func(call string, _ int) error {
		if strings.HasPrefix(call, "update people") {
			if n++; n > 1 {
				return errors.New("stopped")
			}
		}
		return nil
	}
	res, err := Move(t.Context(), keepingOwners(a), theMove)
	require.ErrorIs(t, err, ErrPartial)
	assert.True(t, res.Changed)
	assert.False(t, res.Moved)
	assert.NotEmpty(t, a.status(john)["validAfter"])
	a.before = nil
	res, err = Move(t.Context(), keepingOwners(a), theMove)
	require.NoError(t, err)
	assert.True(t, res.Moved)
}
