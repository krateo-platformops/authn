package usernames

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

const (
	optedInReserve = `,"usernameReserve":{"allowed":true}`
	issuer         = "https://idp.example/realms/r"
)

// body is a reserve or release request for username and the claimant.
func claimantBody(username, strategy, iss, sub string) string {
	b, _ := json.Marshal(map[string]any{"username": username, "claimant": map[string]string{"strategy": strategy, "issuer": iss, "subject": sub}})
	return string(b)
}

func oidcBody(username, sub string) string { return claimantBody(username, "oidc", issuer, sub) }

var exactNaming = storage.Naming{Exact: true}

// post sends body to the route at path, as the caller, and decodes the answer.
func post(t *testing.T, rc *rest.Config, naming storage.Naming, path, reqBody string, now time.Time) *httptest.ResponseRecorder {
	t.Helper()
	opts := Options{Audience: "authn", Naming: naming, Now: func() time.Time { return now }}
	var h http.HandlerFunc
	if path == ReservePath {
		h = ReserveRoute(rc, opts).Handler()
	} else {
		h = ReleaseRoute(rc, opts).Handler()
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer projected-sa-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func reserve(t *testing.T, rc *rest.Config, naming storage.Naming, reqBody string) *httptest.ResponseRecorder {
	return post(t, rc, naming, ReservePath, reqBody, time.Date(2026, 12, 22, 10, 30, 0, 0, time.FixedZone("x", 3600)))
}

func release(t *testing.T, rc *rest.Config, naming storage.Naming, reqBody string) *httptest.ResponseRecorder {
	return post(t, rc, naming, ReleasePath, reqBody, time.Now())
}

func changed(t *testing.T, rec *httptest.ResponseRecorder) bool {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	if r, ok := got["released"]; ok {
		assert.Equal(t, map[string]any{"released": r}, got, "a release answers released only: no name, no claim")
		return r.(bool)
	}
	assert.Equal(t, true, got["reserved"], "a reserve that answers 200 reserved the name")
	assert.Equal(t, map[string]any{"reserved": true, "changed": got["changed"]}, got)
	c, ok := got["changed"].(bool)
	require.True(t, ok, rec.Body.String())
	return c
}

// shell is the reservation Secret of username for sub, as authn writes it.
func shell(naming storage.Naming, username, sub string) corev1.Secret {
	return corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: naming.SessionName(username), Annotations: map[string]string{
		storage.UsernameAnnotation:   username,
		storage.ClaimAnnotation:      storage.EncodeClaim(storage.StrategyOIDC, issuer, sub),
		storage.ReservedAtAnnotation: "2026-12-22T09:00:00Z"}}, Type: corev1.SecretTypeOpaque}
}

// Reserving writes exactly the shell: the Secret's name per the naming, Opaque,
// no data, no labels, the username, the claim in authn's own encoding, and the
// time it was reserved at, in UTC.
//
// okf-feature: username-checks
func TestReserveWritesTheShell(t *testing.T) {
	for _, tc := range []struct {
		name   string
		naming storage.Naming
		secret string
	}{
		{"legacy naming", storage.Naming{}, "alice-clientconfig"},
		{"exact naming", exactNaming, "alice-clientconfig"},
		{"exact naming, a dotted name", exactNaming, "john.doe-clientconfig"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			username := strings.TrimSuffix(tc.secret, "-clientconfig")
			c, rc := newCluster(t, optedInReserve)
			rec := reserve(t, rc, tc.naming, oidcBody(username, "9f1"))
			require.True(t, changed(t, rec))
			sec, ok := c.secret(tc.naming.SessionName(username))
			require.True(t, ok)
			assert.Equal(t, tc.secret, sec.Name)
			assert.Equal(t, corev1.SecretTypeOpaque, sec.Type)
			assert.Empty(t, sec.Data, "no credential")
			assert.Empty(t, sec.Labels, "no labels: a sign-in writes them")
			assert.Equal(t, map[string]string{
				storage.UsernameAnnotation:   username,
				storage.ClaimAnnotation:      `["oidc","https://idp.example/realms/r","9f1"]`,
				storage.ReservedAtAnnotation: "2026-12-22T09:30:00Z",
			}, sec.Annotations, "the time is UTC, RFC 3339")
			assert.True(t, storage.IsReservation(&sec))
		})
	}
}

// The same identity again is nothing to write, answered 200 with changed false,
// whatever spacing its claim was written with, and the rights bound since
// don't matter: the name is theirs.
//
// okf-feature: username-checks
func TestReserveIsIdempotent(t *testing.T) {
	for _, naming := range []storage.Naming{{}, exactNaming} {
		c, rc := newCluster(t, optedInReserve)
		require.True(t, changed(t, reserve(t, rc, naming, oidcBody("alice", "9f1"))))
		before, _ := c.secret("alice-clientconfig")

		c.mu.Lock()
		c.bound = append(c.bound, "alice") // the operator's next step
		c.mu.Unlock()
		for i := 0; i < 2; i++ {
			require.False(t, changed(t, reserve(t, rc, naming, oidcBody("alice", "9f1"))))
		}
		after, _ := c.secret("alice-clientconfig")
		assert.Equal(t, before, after, "nothing was written")
		assert.Equal(t, 1, c.count("POST"))
		assert.Equal(t, 0, c.count("PUT"))

		// An administrator's spacing of the claim is the same identity.
		spaced := shell(naming, "carol", "7")
		spaced.Annotations[storage.ClaimAnnotation] = `[ "oidc", "https://idp.example/realms/r", "7" ]`
		c2, rc2 := newCluster(t, optedInReserve, spaced)
		require.False(t, changed(t, reserve(t, rc2, naming, oidcBody("carol", "7"))))
		assert.Equal(t, 0, c2.count("POST")+c2.count("PUT"))
	}
}

// Every refusal is a 409 with its own cause, writes nothing, and never answers
// that the name was reserved.
func TestReserveRefusals(t *testing.T) {
	other := func(naming storage.Naming) corev1.Secret { return shell(naming, "alice", "someone-else") }
	for _, tc := range []struct {
		name   string
		naming storage.Naming
		user   string
		setup  func(c *cluster, naming storage.Naming)
		secs   func(naming storage.Naming) []corev1.Secret
		cause  string
	}{
		{name: "a reserved name", user: "admin", cause: "NameReserved"},
		{name: "a system: name", user: "system:admin", cause: "NameReserved"},
		{name: "legacy naming: not a name authn issues", user: "Alice@Example", cause: "NameInvalid"},
		{name: "exact naming: not issuable", naming: exactNaming, user: "Alice@Example", cause: "NameInvalid"},
		{name: "exact naming: too long", naming: exactNaming, user: strings.Repeat("a", 300), cause: "NameInvalid"},
		{name: "provisioned as a basic User", user: "alice", setup: func(c *cluster, _ storage.Naming) { c.users["alice"] = true }, cause: "NameProvisioned"},
		{name: "a RoleBinding names it", user: "alice", setup: func(c *cluster, _ storage.Naming) { c.bound = []string{"alice"} }, cause: "NameBound"},
		{name: "a ClusterRoleBinding names it", user: "alice", setup: func(c *cluster, _ storage.Naming) { c.clusterB = []string{"alice"} }, cause: "NameBound"},
		{name: "another identity's claim", user: "alice", secs: func(n storage.Naming) []corev1.Secret { return []corev1.Secret{other(n)} }, cause: "NameClaimed"},
		{name: "another identity's claim, exact naming", naming: exactNaming, user: "alice", secs: func(n storage.Naming) []corev1.Secret { return []corev1.Secret{other(n)} }, cause: "NameClaimed"},
		{name: "another identity's claim that doesn't parse", user: "alice", secs: func(n storage.Naming) []corev1.Secret {
			s := other(n)
			s.Annotations[storage.ClaimAnnotation] = "not json"
			return []corev1.Secret{s}
		}, cause: "NameClaimed"},
		{name: "a Secret from before claims", user: "alice", secs: func(n storage.Naming) []corev1.Secret {
			return []corev1.Secret{{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig", Annotations: map[string]string{storage.StrategyAnnotation: "oidc"}}}}
		}, cause: "NameHeldLegacy"},
		{name: "a Secret from before claims, exact naming", naming: exactNaming, user: "alice", secs: func(n storage.Naming) []corev1.Secret {
			return []corev1.Secret{{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig", Annotations: map[string]string{storage.UsernameAnnotation: "alice"}}}}
		}, cause: "NameHeldLegacy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var secs []corev1.Secret
			if tc.secs != nil {
				secs = tc.secs(tc.naming)
			}
			c, rc := newCluster(t, optedInReserve, secs...)
			if tc.setup != nil {
				tc.setup(c, tc.naming)
			}
			before := len(c.secrets)
			rec := reserve(t, rc, tc.naming, oidcBody(tc.user, "9f1"))
			wantCode := http.StatusConflict
			if tc.cause == "NameInvalid" {
				wantCode = http.StatusUnprocessableEntity
			}
			require.Equal(t, wantCode, rec.Code, rec.Body.String())
			assert.Equal(t, tc.cause, cause(t, rec))
			assert.NotContains(t, rec.Body.String(), `"changed"`)
			assert.NotContains(t, rec.Body.String(), `"reserved"`)
			assert.Equal(t, 0, c.count("POST")+c.count("PUT")+c.count("DELETE"), "nothing written")
			assert.Len(t, c.secrets, before)
		})
	}
}

// A caller that didn't opt in, or opted in to the check only, can neither
// reserve nor release: 403, and the cluster is never read or written.
//
// okf-feature: username-checks
func TestReservationNeedsTheOptIn(t *testing.T) {
	for _, spec := range []string{`,"principal":"service"`, optedIn, `,"usernameReserve":{"allowed":false}`, `,"delegation":{"allowed":true}`} {
		for _, path := range []string{ReservePath, ReleasePath} {
			c, rc := newCluster(t, spec, shell(storage.Naming{}, "alice", "9f1"))
			rec := post(t, rc, storage.Naming{}, path, oidcBody("alice", "9f1"), time.Now())
			require.Equal(t, http.StatusForbidden, rec.Code, path+" "+spec)
			assert.Equal(t, "UsernameReserveNotAllowed", cause(t, rec))
			assert.Equal(t, 0, len(c.requests), "the Secrets are never touched")
			_, still := c.secret("alice-clientconfig")
			assert.True(t, still)
		}
	}
	t.Run("the check's opt-in alone doesn't reserve, and the reserve's doesn't check", func(t *testing.T) {
		_, rc := newCluster(t, optedInReserve)
		rec := check(t, rc, &lookup{}, "t", `{"username":"alice"}`)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "UsernameCheckNotAllowed", cause(t, rec))
	})
}

// The caller is authenticated as at /usernames/check.
func TestReservationCallerRefusals(t *testing.T) {
	for _, path := range []string{ReservePath, ReleasePath} {
		_, rc := newCluster(t, optedInReserve)
		opts := Options{Audience: "authn"}
		h := ReserveRoute(rc, opts).Handler()
		if path == ReleasePath {
			h = ReleaseRoute(rc, opts).Handler()
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(oidcBody("alice", "1"))))
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "MissingBearer", cause(t, rec))
	}
	rc := apiserver(t, review("alice"), mappings(optedInReserve))
	rec := reserve(t, rc, storage.Naming{}, oidcBody("alice", "1"))
	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "NotAServiceAccount", cause(t, rec))
}

// The request must carry a username and a claimant of an identity source.
func TestReservationRequests(t *testing.T) {
	for _, tc := range []struct{ name, body, cause string }{
		{"no username", `{"claimant":{"strategy":"oidc","issuer":"i","subject":"s"}}`, "MissingUsername"},
		{"no claimant", `{"username":"alice"}`, "InvalidRequestBody"},
		{"a claimant without a subject", `{"username":"alice","claimant":{"strategy":"oidc","issuer":"i"}}`, "InvalidRequestBody"},
		{"a claimant without an issuer", `{"username":"alice","claimant":{"strategy":"oidc","subject":"s"}}`, "InvalidRequestBody"},
		{"a claimant without a strategy", `{"username":"alice","claimant":{"issuer":"i","subject":"s"}}`, "InvalidRequestBody"},
		{"basic is not an identity source", claimantBody("alice", "basic", "i", "s"), "InvalidRequestBody"},
		{"serviceaccount is not one either", claimantBody("alice", "serviceaccount", "i", "s"), "InvalidRequestBody"},
		{"an unknown strategy", claimantBody("alice", "saml", "i", "s"), "InvalidRequestBody"},
		{"not JSON", `alice`, "InvalidRequestBody"},
		{"too big", `{"username":"` + strings.Repeat("a", 5000) + `"}`, "InvalidRequestBody"},
	} {
		for _, path := range []string{ReservePath, ReleasePath} {
			t.Run(tc.name+" "+path, func(t *testing.T) {
				c, rc := newCluster(t, optedInReserve)
				rec := post(t, rc, storage.Naming{}, path, tc.body, time.Now())
				require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
				assert.Equal(t, tc.cause, cause(t, rec))
				assert.Equal(t, 0, len(c.requests))
			})
		}
	}
	for _, s := range []string{"oidc", "ldap", "oauth"} {
		_, rc := newCluster(t, optedInReserve)
		require.True(t, changed(t, reserve(t, rc, storage.Naming{}, claimantBody("alice", s, "i", "s"))), s)
	}
}

// A failing apiserver is a 503 that says nothing was reserved, and names
// nobody.
func TestReserveFailsClosed(t *testing.T) {
	c, rc := newCluster(t, optedInReserve)
	c.createStatus = http.StatusInternalServerError
	rec := reserve(t, rc, storage.Naming{}, oidcBody("alice", "9f1"))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "UsernameReserveFailed", cause(t, rec))
	assert.NotContains(t, rec.Body.String(), "alice")
	assert.NotContains(t, rec.Body.String(), `"changed"`)
}

// A Secret that appears between the guard's read and the create is read again
// and decided: the same identity is a no-op, another's is name_claimed, a
// pre-claims Secret is name_held_legacy.
func TestReserveRaceWithACreate(t *testing.T) {
	for _, naming := range []storage.Naming{{}, exactNaming} {
		for _, tc := range []struct {
			name    string
			rival   func() corev1.Secret
			code    int
			changed bool
			cause   string
		}{
			{"the same identity", func() corev1.Secret { return shell(naming, "alice", "9f1") }, 200, false, ""},
			{"another identity", func() corev1.Secret { return shell(naming, "alice", "other") }, 409, false, "NameClaimed"},
			{"a Secret from before claims", func() corev1.Secret {
				return corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig", Annotations: map[string]string{storage.UsernameAnnotation: "alice"}}}
			}, 409, false, "NameHeldLegacy"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c, rc := newCluster(t, optedInReserve)
				c.beforeCreate = func(c *cluster, name string) {
					c.beforeCreate = nil
					c.put(tc.rival())
				}
				rec := reserve(t, rc, naming, oidcBody("alice", "9f1"))
				require.Equal(t, tc.code, rec.Code, rec.Body.String())
				if tc.code == 200 {
					assert.False(t, changed(t, rec), "the other writer's create is the one that counts")
				} else {
					assert.Equal(t, tc.cause, cause(t, rec))
				}
				assert.Equal(t, 0, c.count("PUT"), "the loser never replaces what the winner wrote")
			})
		}
	}
}

// Two callers racing for one name over a real cluster: one Secret, one winner.
// The same identity: both answered 200, exactly one wrote. Two identities:
// the loser is name_claimed, and the Secret is the winner's.
func TestReserveRacing(t *testing.T) {
	run := func(t *testing.T, subs ...string) (codes []int, changes int, c *cluster) {
		c, rc := newCluster(t, optedInReserve)
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, sub := range subs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rec := reserve(t, rc, exactNaming, oidcBody("alice", sub))
				mu.Lock()
				defer mu.Unlock()
				codes = append(codes, rec.Code)
				if rec.Code == 200 && strings.Contains(rec.Body.String(), `"changed":true`) {
					changes++
				}
			}()
		}
		wg.Wait()
		return codes, changes, c
	}
	t.Run("the same identity", func(t *testing.T) {
		codes, changes, c := run(t, "9f1", "9f1", "9f1", "9f1")
		assert.Equal(t, []int{200, 200, 200, 200}, codes)
		assert.Equal(t, 1, changes)
		assert.Len(t, c.secrets, 1)
	})
	t.Run("different identities", func(t *testing.T) {
		codes, changes, c := run(t, "a", "b", "c")
		assert.Equal(t, 1, changes, "exactly one wins")
		ok := 0
		for _, code := range codes {
			if code == 200 {
				ok++
			} else {
				assert.Equal(t, 409, code)
			}
		}
		assert.Equal(t, 1, ok)
		assert.Len(t, c.secrets, 1)
		assert.Equal(t, 0, c.count("PUT"))
	})
}

// Release deletes the shell of this claimant that nobody signed in under, with
// the Secret's uid and resourceVersion as preconditions.
//
// okf-feature: username-checks
func TestRelease(t *testing.T) {
	for _, naming := range []storage.Naming{{}, exactNaming} {
		c, rc := newCluster(t, optedInReserve)
		require.True(t, changed(t, reserve(t, rc, naming, oidcBody("alice", "9f1"))))
		_, there := c.secret("alice-clientconfig")
		require.True(t, there)

		require.True(t, changed(t, release(t, rc, naming, oidcBody("alice", "9f1"))))
		_, there = c.secret("alice-clientconfig")
		assert.False(t, there)
		// Nothing there: 200, nothing changed.
		require.False(t, changed(t, release(t, rc, naming, oidcBody("alice", "9f1"))))
		assert.Equal(t, 1, c.count("DELETE"))

		// And the name is free for a different identity.
		require.True(t, changed(t, reserve(t, rc, naming, oidcBody("alice", "someone-else"))))
	}
}

func TestReleaseRefusals(t *testing.T) {
	mine := storage.EncodeClaim(storage.StrategyOIDC, issuer, "9f1")
	session := func(mut func(*corev1.Secret)) corev1.Secret {
		s := shell(storage.Naming{}, "alice", "9f1")
		delete(s.Annotations, storage.ReservedAtAnnotation)
		s.Annotations[storage.StrategyAnnotation] = "oidc"
		s.Data = map[string][]byte{storage.ClientCertLabel: []byte("cert")}
		if mut != nil {
			mut(&s)
		}
		return s
	}
	for _, tc := range []struct {
		name  string
		sec   corev1.Secret
		body  string
		cause string
	}{
		{"another claimant", shell(storage.Naming{}, "alice", "9f1"), oidcBody("alice", "another"), "NOTYOURS"},
		{"another issuer", shell(storage.Naming{}, "alice", "9f1"), claimantBody("alice", "oidc", "https://other", "9f1"), "NOTYOURS"},
		{"another strategy", shell(storage.Naming{}, "alice", "9f1"), claimantBody("alice", "ldap", issuer, "9f1"), "NOTYOURS"},
		{"the person's session", session(nil), oidcBody("alice", "9f1"), "NameInUse"},
		{"a session, in authn's own claim form", session(func(s *corev1.Secret) { s.Annotations[storage.ClaimAnnotation] = mine }), oidcBody("alice", "9f1"), "NameInUse"},
		{"a session whose credential was stripped", session(func(s *corev1.Secret) {
			s.Data = nil
			s.Annotations[storage.CredentialStrippedAtAnnotation] = "2026-12-22T09:00:00Z"
		}), oidcBody("alice", "9f1"), "NameInUse"},
		{"a reservation that has a credential", session(func(s *corev1.Secret) {
			s.Annotations[storage.ReservedAtAnnotation] = "2026-12-22T09:00:00Z"
		}), oidcBody("alice", "9f1"), "NameInUse"},
		{"a Secret from before claims", corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig",
			Annotations: map[string]string{storage.UsernameAnnotation: "alice"}}}, oidcBody("alice", "9f1"), "NOTYOURS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rc := newCluster(t, optedInReserve, tc.sec)
			rec := release(t, rc, storage.Naming{}, tc.body)
			if tc.cause == "NOTYOURS" {
				// Nothing of this account's: 200, released false, and nothing
				// touched or revealed.
				require.False(t, changed(t, rec), rec.Body.String())
			} else {
				require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
				assert.Equal(t, tc.cause, cause(t, rec))
			}
			assert.Equal(t, 0, c.count("DELETE"), "a Secret that isn't this claimant's reservation is never deleted")
			got, there := c.secret("alice-clientconfig")
			require.True(t, there)
			assert.Equal(t, tc.sec.Annotations, got.Annotations)
		})
	}

	t.Run("a Secret that changed after it was read is never deleted", func(t *testing.T) {
		c, rc := newCluster(t, optedInReserve, shell(storage.Naming{}, "alice", "9f1"))
		c.beforeDelete = func(c *cluster, name string) {
			c.beforeDelete = nil
			s := c.secrets[name]
			s.Annotations = map[string]string{storage.StrategyAnnotation: "oidc", storage.ClaimAnnotation: mine}
			s.Data = map[string][]byte{storage.ClientCertLabel: []byte("cert")}
			c.put(s) // a sign-in wrote it: a new resourceVersion
		}
		rec := release(t, rc, storage.Naming{}, oidcBody("alice", "9f1"))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, "UsernameReserveFailed", cause(t, rec))
		got, there := c.secret("alice-clientconfig")
		require.True(t, there, "the person's session survives")
		assert.NotEmpty(t, got.Data)
	})
	t.Run("one deleted and re-created by another identity is never deleted", func(t *testing.T) {
		c, rc := newCluster(t, optedInReserve, shell(storage.Naming{}, "alice", "9f1"))
		c.beforeDelete = func(c *cluster, name string) {
			c.beforeDelete = nil
			delete(c.secrets, name)
			s := shell(storage.Naming{}, "alice", "intruder")
			s.UID = "another-uid"
			c.put(s)
		}
		rec := release(t, rc, storage.Naming{}, oidcBody("alice", "9f1"))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		got, there := c.secret("alice-clientconfig")
		require.True(t, there)
		assert.Contains(t, got.Annotations[storage.ClaimAnnotation], "intruder")
	})
	t.Run("one deleted by someone else meanwhile is released", func(t *testing.T) {
		c, rc := newCluster(t, optedInReserve, shell(storage.Naming{}, "alice", "9f1"))
		c.beforeDelete = func(c *cluster, name string) { delete(c.secrets, name) }
		assert.False(t, changed(t, release(t, rc, storage.Naming{}, oidcBody("alice", "9f1"))))
	})
}

// A hand-made reservation (only the username and the claim, as the manual path
// documents) is released like one the endpoint wrote, whatever the spacing.
func TestReleaseOfAHandMadeReservation(t *testing.T) {
	for _, claim := range []string{
		storage.EncodeClaim(storage.StrategyOIDC, issuer, "9f1"),
		`["oidc", "` + issuer + `", "9f1"]`,
	} {
		hand := shell(storage.Naming{}, "alice", "9f1")
		hand.Annotations = map[string]string{storage.UsernameAnnotation: "alice", storage.ClaimAnnotation: claim}
		c, rc := newCluster(t, optedInReserve, hand)
		require.True(t, changed(t, release(t, rc, storage.Naming{}, oidcBody("alice", "9f1"))), claim)
		_, there := c.secret("alice-clientconfig")
		assert.False(t, there)
	}
}

// A release that can't read or delete decides nothing: 503, and the Secret stays.
func TestReleaseFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(c *cluster)
	}{
		{"the read fails", func(c *cluster) { c.getStatus = 500 }},
		{"the delete fails", func(c *cluster) { c.deleteStatus = 500 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rc := newCluster(t, optedInReserve, shell(storage.Naming{}, "alice", "9f1"))
			tc.set(c)
			rec := release(t, rc, storage.Naming{}, oidcBody("alice", "9f1"))
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			assert.Equal(t, "UsernameReserveFailed", cause(t, rec))
			assert.NotContains(t, rec.Body.String(), `"released"`)
			_, there := c.secret("alice-clientconfig")
			assert.True(t, there)
		})
	}
}
