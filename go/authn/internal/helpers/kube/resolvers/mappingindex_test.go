package resolvers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers/mappingtest"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// serve serves api until the test ends.
func serve(t *testing.T, api *mappingtest.API) *rest.Config {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL}
}

// runIndex runs an index until the test ends, and fails the test when it
// doesn't end with its context.
func runIndex(t *testing.T, rc *rest.Config, log zerolog.Logger) *MappingIndex {
	t.Helper()
	index := NewMappingIndex(log)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		index.Run(ctx, rc)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("the index doesn't end with its context")
		}
	})
	return index
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, 30*time.Second, 5*time.Millisecond, what)
}

// knows waits until the index has name, and only it, for the ServiceAccount.
func knows(t *testing.T, index *MappingIndex, sa, name string) {
	t.Helper()
	eventually(t, "the index knows "+name, func() bool {
		got, ok := index.nameFor(mappingtest.SANamespace, sa)
		return ok && got == name
	})
}

func open(index *MappingIndex) bool {
	index.mu.RLock()
	defer index.mu.RUnlock()
	return index.watching
}

// found looks the ServiceAccount's mapping up and checks the answer: name, or
// the error when it is empty.
func found(t *testing.T, rc *rest.Config, index *MappingIndex, sa, name string, want error) {
	t.Helper()
	got, err := ServiceAccountForSA(rc, index, mappingtest.SANamespace, sa)
	if want != nil {
		require.ErrorIs(t, err, want)
		assert.Nil(t, got)
		return
	}
	require.NoError(t, err)
	assert.Equal(t, name, got.Name)
	require.NotNil(t, got.Spec.ServiceAccountRef)
	assert.Equal(t, sa, got.Spec.ServiceAccountRef.Name)
}

// okf-feature: service-account-sign-in
func TestMappingIsFoundWithoutAList(t *testing.T) {
	api := mappingtest.New(t, map[string]string{"bot": "sa", "x": "other"})
	rc := serve(t, api)
	index := runIndex(t, rc, zerolog.Nop())
	knows(t, index, "sa", "bot")

	found(t, rc, index, "sa", "bot", nil)
	found(t, rc, index, "other", "x", nil)
	assert.Equal(t, 2, api.Reads(), "each is read by its name")

	// The watch brings what changes after the first list.
	api.Set("new", "third")
	knows(t, index, "third", "new")
	found(t, rc, index, "third", "new", nil)
	api.Set("new", "fourth")
	knows(t, index, "fourth", "new")
	found(t, rc, index, "fourth", "new", nil)
	assert.Zero(t, api.LoginLists())

	api.Delete("new")
	eventually(t, "the index forgets a deleted mapping", func() bool {
		_, ok := index.nameFor(mappingtest.SANamespace, "fourth")
		return !ok
	})
	found(t, rc, index, "fourth", "", ErrNoMapping)
}

// Whatever the index still holds, the current mappings decide.
func TestAnOldIndexDecidesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*mappingtest.API)
		want   map[string]string // ServiceAccount to its mapping, "" for none
	}{
		"deleted": {func(a *mappingtest.API) { a.Delete("bot") }, map[string]string{"sa": ""}},
		"for another ServiceAccount": {func(a *mappingtest.API) { a.Set("bot", "owner") },
			map[string]string{"sa": "", "owner": "bot"}},
		"replaced": {func(a *mappingtest.API) { a.Delete("bot"); a.Set("next", "sa") }, map[string]string{"sa": "next"}},
		"created":  {func(a *mappingtest.API) { a.Set("new", "third") }, map[string]string{"sa": "bot", "third": "new"}},
	} {
		t.Run(name, func(t *testing.T) {
			api := mappingtest.New(t, map[string]string{"bot": "sa"})
			rc := serve(t, api)
			index := runIndex(t, rc, zerolog.Nop())
			knows(t, index, "sa", "bot")

			api.Hold()
			tc.change(api)
			for sa, mapping := range tc.want {
				if mapping == "" {
					found(t, rc, index, sa, "", ErrNoMapping)
				} else {
					found(t, rc, index, sa, mapping, nil)
				}
			}
			got, ok := index.nameFor(mappingtest.SANamespace, "sa")
			assert.True(t, ok && got == "bot", "the index didn't know of the change")

			// Once it does, no list is needed.
			api.Release()
			for sa, mapping := range tc.want {
				if mapping != "" {
					knows(t, index, sa, mapping)
				}
			}
			lists := api.LoginLists()
			for sa, mapping := range tc.want {
				if mapping != "" {
					found(t, rc, index, sa, mapping, nil)
				}
			}
			assert.Equal(t, lists, api.LoginLists())
		})
	}
}

// okf-feature: service-account-sign-in
func TestTwoMappingsOfOneServiceAccountAreAmbiguous(t *testing.T) {
	api := mappingtest.New(t, map[string]string{"bot": "sa", "bot2": "sa", "x": "other"})
	rc := serve(t, api)
	index := runIndex(t, rc, zerolog.Nop())
	knows(t, index, "other", "x")

	found(t, rc, index, "sa", "", ErrAmbiguousMapping)
	api.Delete("bot2")
	knows(t, index, "sa", "bot")
	found(t, rc, index, "sa", "bot", nil)
}

// Without a filled index, a list decides, as it does without any index.
func TestWithoutAnIndexTheListDecides(t *testing.T) {
	for name, start := range map[string]func(*testing.T, *mappingtest.API, *rest.Config) *MappingIndex{
		"none":    func(*testing.T, *mappingtest.API, *rest.Config) *MappingIndex { return nil },
		"not run": func(*testing.T, *mappingtest.API, *rest.Config) *MappingIndex { return NewMappingIndex(zerolog.Nop()) },
		"its list is refused": func(t *testing.T, a *mappingtest.API, rc *rest.Config) *MappingIndex {
			a.Refuse(http.StatusForbidden, 0)
			return runIndex(t, rc, zerolog.Nop())
		},
		"its watch is refused": func(t *testing.T, a *mappingtest.API, rc *rest.Config) *MappingIndex {
			a.Refuse(0, http.StatusForbidden)
			return runIndex(t, rc, zerolog.Nop())
		},
	} {
		t.Run(name, func(t *testing.T) {
			api := mappingtest.New(t, map[string]string{"bot": "sa", "a": "two", "b": "two"})
			rc := serve(t, api)
			index := start(t, api, rc)

			found(t, rc, index, "sa", "bot", nil)
			found(t, rc, index, "two", "", ErrAmbiguousMapping)
			found(t, rc, index, "nobody", "", ErrNoMapping)
			api.Delete("bot")
			found(t, rc, index, "sa", "", ErrNoMapping)
			api.Set("new", "sa")
			found(t, rc, index, "sa", "new", nil)
			assert.Equal(t, 5, api.LoginLists())
			assert.Zero(t, api.Reads())
		})
	}
}

// An index whose watch ended can't know of a second mapping, so it answers
// nothing until a watch is open again. The log says so once, without a name.
func TestABrokenWatchOnlyCostsAList(t *testing.T) {
	api := mappingtest.New(t, map[string]string{logtest.User: "sa"})
	rc := serve(t, api)
	lines, log := logtest.Capture()
	index := runIndex(t, rc, log)
	knows(t, index, "sa", logtest.User)

	api.Refuse(http.StatusForbidden, http.StatusForbidden)
	api.EndWatches()
	eventually(t, "the refusal is in the log", func() bool { return strings.Contains(lines.String(), "Forbidden (403)") })
	require.False(t, open(index))

	found(t, rc, index, "sa", logtest.User, nil)
	api.Set("second", "sa")
	found(t, rc, index, "sa", "", ErrAmbiguousMapping)
	api.Delete(logtest.User)
	found(t, rc, index, "sa", "second", nil)
	assert.Equal(t, 3, api.LoginLists())

	api.Refuse(0, 0)
	knows(t, index, "sa", "second")
	found(t, rc, index, "sa", "second", nil)
	assert.Equal(t, 3, api.LoginLists())
	assert.Equal(t, 1, strings.Count(lines.String(), "index not ready"), lines.String())
	assert.Equal(t, 2, strings.Count(lines.String(), "index ready"), lines.String())
	logtest.NoIdentity(t, lines)
}

// Many logins while the mappings change and the watch ends once: a mapping that
// stays is always found, and one that moves is only ever given to the
// ServiceAccount it references.
func TestManyLookupsWhileMappingsChange(t *testing.T) {
	api := mappingtest.New(t, map[string]string{"stays": "sa", "moves": "a"})
	rc := serve(t, api)
	index := runIndex(t, rc, zerolog.Nop())
	knows(t, index, "sa", "stays")

	stop := make(chan struct{})
	var lookups sync.WaitGroup
	for _, sa := range []string{"sa", "sa", "a", "b", "a", "b"} {
		lookups.Add(1)
		go func() {
			defer lookups.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				got, err := ServiceAccountForSA(rc, index, mappingtest.SANamespace, sa)
				switch {
				case sa == "sa":
					if err != nil || got.Name != "stays" {
						t.Errorf("the mapping that stays isn't found: %v", err)
						return
					}
				case err == nil:
					if got.Name != "moves" || got.Spec.ServiceAccountRef.Name != sa {
						t.Errorf("%s got a mapping of %s", sa, got.Spec.ServiceAccountRef.Name)
						return
					}
				case !errors.Is(err, ErrNoMapping):
					t.Errorf("%s: %v", sa, err)
					return
				}
			}
		}()
	}
	for i := range 50 {
		// Each step waits for some lookups, so they run between the changes.
		before := api.Reads() + api.LoginLists()
		switch i % 3 {
		case 0:
			api.Set("moves", "b")
		case 1:
			api.Delete("moves")
		case 2:
			api.Set("moves", "a")
		}
		if i == 25 {
			api.EndWatches()
		}
		if !assert.Eventually(t, func() bool { return api.Reads()+api.LoginLists() >= before+5 },
			30*time.Second, time.Millisecond, "the lookups go on") {
			break
		}
	}
	close(stop)
	lookups.Wait()

	api.Set("moves", "b")
	knows(t, index, "b", "moves")
	knows(t, index, "sa", "stays")
	lists := api.LoginLists()
	found(t, rc, index, "b", "moves", nil)
	found(t, rc, index, "a", "", ErrNoMapping)
	assert.Equal(t, lists+1, api.LoginLists(), "only the ServiceAccount without a mapping needs a list")
}
