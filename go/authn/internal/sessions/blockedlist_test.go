package sessions

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/people/peopletest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const at0 = "2026-12-23T10:00:00Z" // t0

func listOpts(c *fake.Clientset, st people.Store, api *peopletest.ListAPI, mode people.ListMode) Options {
	o := opts(c, st)
	o.BlockedList = people.NewBlockedList(mode, api.Client(), "people", st, zerolog.Nop())
	return o
}

// failingStore fails its writes while err is set.
type failingStore struct {
	*memStore
	err error
}

func (s *failingStore) Upsert(ctx context.Context, u string, apply func(*people.Person) *people.Person) error {
	if s.err != nil {
		return s.err
	}
	return s.memStore.Upsert(ctx, u, apply)
}

// Blocking: the Person, the list, the Secrets.
//
// okf-feature: blocked-people-policy
func TestBlockWritesTheListBetweenThePersonAndTheSecrets(t *testing.T) {
	c, st, api := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice")), newMem(), &peopletest.ListAPI{}
	written := false
	api.Before = func(verb string) {
		if verb != "create" {
			return
		}
		written = true
		require.NotNil(t, st.objs["alice"])
		assert.Equal(t, people.Blocked, st.objs["alice"].State)
		assert.True(t, storage.HasCredential(get(t, c, "alice-clientconfig")), "the Secrets come after the list")
	}
	_, err := End(t.Context(), listOpts(c, st, api, people.ListRefuse), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	assert.True(t, written)
	assert.Equal(t, map[string]string{"alice": at0}, api.Entries())
	assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
}

// An end without a block, and a refused one, leave the list alone.
//
// okf-feature: blocked-people-policy
func TestAnEndWithoutABlockLeavesTheListAlone(t *testing.T) {
	c, st, api := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice")), newMem(), &peopletest.ListAPI{}
	api.Before = func(verb string) { t.Errorf("unexpected %s", verb) }
	o := listOpts(c, st, api, people.ListRefuse)
	_, err := End(t.Context(), o, EndRequest{Username: "alice"})
	require.NoError(t, err)
	_, err = End(t.Context(), o, EndRequest{Username: "alice", Block: true, Claimant: &Claimant{Strategy: storage.StrategyOIDC, Issuer: "idp", Subject: "x"}})
	require.ErrorIs(t, err, ErrNameClaimed)
}

// Every step of a block fails once: the call says so, and a repeat finishes.
func TestABlockThatFailedAtAnyStepIsFinishedByARepeat(t *testing.T) {
	boom := errors.New("boom")
	for step, want := range map[string]struct{ blocked, listed, ended bool }{
		"person": {},
		"list":   {blocked: true, ended: true}, // the sign-in is ended all the same
		"secret": {blocked: true, listed: true},
	} {
		t.Run(step, func(t *testing.T) {
			c, st, api := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice")), &failingStore{memStore: newMem()}, &peopletest.ListAPI{}
			failSecret := step == "secret"
			c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return failSecret, nil, boom })
			switch step {
			case "person":
				st.err = boom
			case "list":
				api.Fail = map[string]error{"create": boom}
			}
			o, req := listOpts(c, st, api, people.ListRefuse), EndRequest{Username: "alice", Block: true}
			_, err := End(t.Context(), o, req)
			require.ErrorIs(t, err, ErrPartial)
			p := st.objs["alice"]
			assert.Equal(t, want.blocked, p != nil && p.State == people.Blocked)
			_, listed := api.Entries()["alice"]
			assert.Equal(t, want.listed, listed)
			assert.Equal(t, want.ended, !storage.HasCredential(get(t, c, "alice-clientconfig")))

			st.err, api.Fail, failSecret = nil, nil, false
			_, err = End(t.Context(), o, req)
			require.NoError(t, err)
			assert.Equal(t, people.Blocked, st.objs["alice"].State)
			assert.Equal(t, map[string]string{"alice": at0}, api.Entries())
			assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
		})
	}
}

// Unblocking: the list last, when nothing says blocked any more. Every step fails
// once: the name stays listed until a repeat finishes, also when only the list
// still has it.
func TestAnUnblockThatFailedAtAnyStepIsFinishedByARepeat(t *testing.T) {
	boom := errors.New("boom")
	for _, step := range []string{"first secrets", "person", "second secrets", "list"} {
		t.Run(step, func(t *testing.T) {
			c, st, api := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice")), &failingStore{memStore: newMem()}, &peopletest.ListAPI{}
			o := listOpts(c, st, api, people.ListRefuse)
			_, err := End(t.Context(), o, EndRequest{Username: "alice", Block: true})
			require.NoError(t, err)

			updates, failAt := 0, map[string]int{"first secrets": 1, "second secrets": 2}[step]
			c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
				updates++
				return updates == failAt, nil, boom
			})
			switch step {
			case "person":
				st.err = boom
			case "list":
				api.Fail = map[string]error{"update": boom}
			}
			_, err = Unblock(t.Context(), o, UnblockRequest{Username: "alice"})
			require.ErrorIs(t, err, ErrPartial)
			assert.Contains(t, api.Entries(), "alice", "nothing is taken off the list before the last step")

			st.err, api.Fail = nil, nil
			api.Before = func(verb string) {
				if verb == "update" {
					assert.Equal(t, people.Active, st.objs["alice"].State)
					assert.Empty(t, get(t, c, "alice-clientconfig").Annotations[storage.BlockedAnnotation])
				}
			}
			res, err := Unblock(t.Context(), o, UnblockRequest{Username: "alice"})
			require.NoError(t, err)
			assert.True(t, res.Changed)
			assert.NotContains(t, api.Entries(), "alice")

			writes := api.Writes()
			res, err = Unblock(t.Context(), o, UnblockRequest{Username: "alice"})
			require.NoError(t, err)
			assert.False(t, res.Changed)
			assert.Equal(t, writes, api.Writes(), "nobody is blocked: nothing is written")
		})
	}
}

// With "report" a list that can't be read or written fails no call: a line in the
// log says so, without the name.
func TestReportOnlyLogsAListThatFails(t *testing.T) {
	c, st, api := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice")), newMem(), &peopletest.ListAPI{}
	boom := errors.New("alice boom")
	api.Fail = map[string]error{"get": boom, "create": boom, "update": boom}
	var logs bytes.Buffer
	o := listOpts(c, st, api, people.ListReport)
	o.Log = zerolog.New(&logs)
	res, err := End(t.Context(), o, EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	assert.True(t, res.Blocked)
	assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
	un, err := Unblock(t.Context(), o, UnblockRequest{Username: "alice"})
	require.NoError(t, err)
	assert.True(t, un.Changed)
	assert.Equal(t, people.Active, st.objs["alice"].State)
	un, err = Unblock(t.Context(), o, UnblockRequest{Username: "alice"})
	require.NoError(t, err)
	assert.False(t, un.Changed)
	assert.Equal(t, 3, bytes.Count(logs.Bytes(), []byte("\n")), logs.String())
	assert.NotContains(t, logs.String(), "alice")
}

// A Secret that fails says "repeat" also when the list is full: the repeat has
// work to do.
func TestARepeatableFailureIsAnsweredBeforeAFullList(t *testing.T) {
	c, st, api := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice")), newMem(), &peopletest.ListAPI{}
	api.Set(map[string]string{string(bytes.Repeat([]byte("x"), 1<<20)): at0})
	fail := true
	c.PrependReactor("update", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		_ = a.(k8stesting.UpdateAction).GetObject().(*corev1.Secret)
		return fail, nil, errors.New("boom")
	})
	o := listOpts(c, st, api, people.ListRefuse)
	_, err := End(t.Context(), o, EndRequest{Username: "alice", Block: true})
	require.ErrorIs(t, err, ErrPartial)
	assert.NotErrorIs(t, err, people.ErrListFull)
	fail = false
	_, err = End(t.Context(), o, EndRequest{Username: "alice", Block: true})
	require.ErrorIs(t, err, people.ErrListFull)
	assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
}
