package people

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memStore is a Store in memory, with a hook for a failing read.
type memStore struct {
	objs    map[string]*Person
	getErr  []error // returned by successive Gets, then none
	gets    int
	deleted []string
}

func newMemStore() *memStore { return &memStore{objs: map[string]*Person{}} }

func (m *memStore) Get(_ context.Context, u string) (*Person, error) {
	i := m.gets
	m.gets++
	if i < len(m.getErr) && m.getErr[i] != nil {
		return nil, m.getErr[i]
	}
	if p := m.objs[u]; p != nil {
		c := *p
		return &c, nil
	}
	return nil, nil
}

func (m *memStore) Upsert(_ context.Context, u string, apply func(*Person) *Person) error {
	var cur *Person
	if p := m.objs[u]; p != nil {
		c := *p
		cur = &c
	}
	if n := apply(cur); n != nil {
		n.Username = u
		m.objs[u] = n
	}
	return nil
}

func (m *memStore) DeleteReserved(_ context.Context, u, _ string) (bool, error) {
	if p := m.objs[u]; p != nil && p.State == Reserved {
		delete(m.objs, u)
		m.deleted = append(m.deleted, u)
		return true, nil
	}
	return false, nil
}

func (m *memStore) List(context.Context) ([]Person, error) {
	var out []Person
	for _, p := range m.objs {
		out = append(out, *p)
	}
	return out, nil
}

// Block creates the object for a name nobody has used, and records valid-after
// on it, forward only.
func TestBlockCreatesTheObjectForAnUnusedName(t *testing.T) {
	m := newMemStore()
	changed, already, err := Block(context.Background(), m, "alice", "2026-12-23T10:00:00Z")
	require.NoError(t, err)
	assert.True(t, changed)
	assert.False(t, already)
	assert.Equal(t, Blocked, m.objs["alice"].State)
	assert.Equal(t, "2026-12-23T10:00:00Z", m.objs["alice"].ValidAfter)

	// Again: nothing changes. An earlier valid-after never moves it back; a
	// later one moves it on.
	changed, already, err = Block(context.Background(), m, "alice", "2026-12-23T09:00:00Z")
	require.NoError(t, err)
	assert.False(t, changed)
	assert.True(t, already)
	assert.Equal(t, "2026-12-23T10:00:00Z", m.objs["alice"].ValidAfter)
	changed, already, _ = Block(context.Background(), m, "alice", "2026-12-23T11:00:00Z")
	assert.True(t, changed)
	assert.True(t, already, "also when valid-after moves")
	assert.Equal(t, "2026-12-23T11:00:00Z", m.objs["alice"].ValidAfter)
}

// Blocking an Active person keeps what the object said about the person.
func TestBlockKeepsTheRestOfThePerson(t *testing.T) {
	m := newMemStore()
	m.objs["alice"] = &Person{Username: "alice", State: Active, Strategy: "oidc", Principal: "human", CredentialUntil: "2026-12-23T12:00:00Z"}
	changed, _, err := Block(context.Background(), m, "alice", "2026-12-23T10:00:00Z")
	require.NoError(t, err)
	assert.True(t, changed)
	p := m.objs["alice"]
	assert.Equal(t, Blocked, p.State)
	assert.Equal(t, "oidc", p.Strategy)
	assert.Equal(t, "2026-12-23T12:00:00Z", p.CredentialUntil)
}

// Unblock restores nothing: Active with a session, Reserved with only a
// reservation, and for a name nobody used the object goes (Reserved, then
// deleted). Not blocked, or no object: nothing changes.
func TestUnblock(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name                 string
		session, reservation bool
		want                 State
		gone                 bool
	}{
		{"session", true, false, Active, false},
		{"reservation", false, true, Reserved, false},
		{"unused name", false, false, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMemStore()
			m.objs["alice"] = &Person{Username: "alice", State: Blocked, ValidAfter: "2026-12-23T10:00:00Z"}
			changed, err := Unblock(ctx, m, "alice", tc.session, tc.reservation)
			require.NoError(t, err)
			assert.True(t, changed)
			if tc.gone {
				assert.Nil(t, m.objs["alice"])
				assert.Equal(t, []string{"alice"}, m.deleted)
				return
			}
			assert.Equal(t, tc.want, m.objs["alice"].State)
			assert.Equal(t, "2026-12-23T10:00:00Z", m.objs["alice"].ValidAfter, "valid-after stays: it restores nothing")
		})
	}
	m := newMemStore()
	changed, err := Unblock(ctx, m, "nobody", true, false)
	require.NoError(t, err)
	assert.False(t, changed)
	m.objs["bob"] = &Person{Username: "bob", State: Active}
	changed, _ = Unblock(ctx, m, "bob", true, false)
	assert.False(t, changed, "not blocked")
}

// NoteValidAfter writes only where an object exists, and forward only.
func TestNoteValidAfter(t *testing.T) {
	m := newMemStore()
	require.NoError(t, NoteValidAfter(context.Background(), m, "alice", "2026-12-23T10:00:00Z", false))
	assert.Empty(t, m.objs, "nothing is written ahead of the person")
	m.objs["alice"] = &Person{Username: "alice", State: Active}
	require.NoError(t, NoteValidAfter(context.Background(), m, "alice", "2026-12-23T10:00:00Z", false))
	require.NoError(t, NoteValidAfter(context.Background(), m, "alice", "2026-12-23T09:00:00Z", false))
	assert.Equal(t, "2026-12-23T10:00:00Z", m.objs["alice"].ValidAfter)
}

// The Blocker: blocked only for a Blocked object; a missing object and a
// missing kind are "nobody blocked" (the kind with a warning); a read that
// fails is retried once and then an error.
func TestBlocker(t *testing.T) {
	ctx := context.Background()
	m := newMemStore()
	m.objs["alice"] = &Person{Username: "alice", State: Blocked}
	m.objs["bob"] = &Person{Username: "bob", State: Active}
	var logs logBuf
	b := &Blocker{Store: m, Log: zerolog.New(&logs)}

	for u, want := range map[string]bool{"alice": true, "bob": false, "carol": false} {
		got, err := b.Blocked(ctx, u)
		require.NoError(t, err)
		assert.Equal(t, want, got, u)
	}

	m.getErr = []error{errors.New("down"), nil}
	m.gets = 0
	got, err := b.Blocked(ctx, "alice")
	require.NoError(t, err, "one retry")
	assert.True(t, got)

	m.getErr = []error{errors.New("down"), errors.New("down")}
	m.gets = 0
	_, err = b.Blocked(ctx, "alice")
	assert.Error(t, err, "twice: refuse")

	m.getErr = []error{ErrKindMissing}
	m.gets = 0
	got, err = b.Blocked(ctx, "alice")
	require.NoError(t, err)
	assert.False(t, got, "a missing kind blocks nobody")
	assert.Contains(t, logs.String(), "not installed")
	assert.NotContains(t, logs.String(), "alice")

	var nilBlocker *Blocker
	got, err = nilBlocker.Blocked(ctx, "alice")
	require.NoError(t, err)
	assert.False(t, got)
}

type logBuf struct{ b []byte }

func (l *logBuf) Write(p []byte) (int, error) { l.b = append(l.b, p...); return len(p), nil }
func (l *logBuf) String() string              { return string(l.b) }

var _ = time.Second

// The reconcile copies a session Secret's valid-after onto the object, forward
// only, and never undoes a block.
func TestReconcileCopiesValidAfterAndKeepsTheBlock(t *testing.T) {
	s := session{username: "alice", strategy: "oidc", principal: "human", validAfter: "2026-12-23T10:00:00Z"}
	next := applySession(s, false, false)(&Person{Username: "alice", State: Blocked, ValidAfter: "2026-12-23T09:00:00Z"})
	require.NotNil(t, next)
	assert.Equal(t, Blocked, next.State)
	assert.Equal(t, "2026-12-23T10:00:00Z", next.ValidAfter)

	// An older Secret never moves the object's back.
	next = applySession(session{username: "alice", strategy: "oidc", principal: "human", validAfter: "2026-12-23T08:00:00Z"}, false, false)(
		&Person{Username: "alice", State: Active, Strategy: "oidc", Principal: "human", ValidAfter: "2026-12-23T09:00:00Z", SignInEnded: EndedYes})
	assert.Nil(t, next, "nothing differs")

	// A Secret without one never removes the object's.
	next = applySession(session{username: "alice", strategy: "oidc", principal: "human"}, false, false)(
		&Person{Username: "alice", State: Active, Strategy: "oidc", Principal: "human", ValidAfter: "2026-12-23T09:00:00Z", SignInEnded: EndedYes})
	assert.Nil(t, next)
}
