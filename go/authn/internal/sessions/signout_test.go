package sessions

import (
	"errors"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func issuedAt(s *corev1.Secret, at time.Time) *corev1.Secret {
	s.Annotations[storage.IssuedAtAnnotation] = at.UTC().Format(time.RFC3339)
	return s
}

func withLimit(s *corev1.Secret, at time.Time) *corev1.Secret {
	s.Annotations[endpoints.ValidAfterAnnotation] = endpoints.FormatValidAfter(at)
	return s
}

// okf-feature: sign-out
func TestSignOutEndsEverythingOfThePersonAndNothingElse(t *testing.T) {
	d := delegated("alice")
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"), session(t, "alice-clientconfig-stepup", "alice"), d,
		session(t, "bob-clientconfig", "bob"), delegated("bob"))
	st := newMem()
	st.objs["alice"] = &people.Person{Username: "alice", State: people.Active}
	res, err := SignOut(t.Context(), opts(c, st), SignOutRequest{Username: "alice", IssuedAt: t0.Add(-time.Minute)})
	require.NoError(t, err)
	assert.True(t, res.Ended)
	assert.Equal(t, 3, res.CredentialsRemoved)
	assert.Equal(t, ended, res.IssuedBefore.Format(time.RFC3339))
	for _, n := range []string{"alice-clientconfig", "alice-clientconfig-stepup"} {
		s := get(t, c, n)
		assert.False(t, storage.HasCredential(s), n)
		assert.Equal(t, ended, s.Annotations[endpoints.ValidAfterAnnotation], n)
		assert.Empty(t, s.Annotations[storage.BlockedAnnotation], "signing out never blocks")
	}
	assert.Nil(t, get(t, c, d.Name))
	assert.Equal(t, people.Active, st.objs["alice"].State)
	assert.True(t, storage.HasCredential(get(t, c, "bob-clientconfig")), "nobody else's")
	assert.NotNil(t, get(t, c, delegated("bob").Name))
}

// A sign-out that failed after the session Secret and before a delegated one is
// repeated with the same token, after the person has signed in anew: it takes
// out what is left of before, and never the new sign-in.
//
// okf-feature: sign-out
func TestARepeatedSignOutFinishesItsOwnAndLeavesANewerSignInAlone(t *testing.T) {
	old := issuedAt(delegated("alice"), t0.Add(-time.Minute))
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"), old)
	fail := true
	c.PrependReactor("delete", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if fail {
			return true, nil, errors.New("the API server is away")
		}
		return false, nil, nil
	})
	req := SignOutRequest{Username: "alice", IssuedAt: t0.Add(-time.Minute)}
	_, err := SignOut(t.Context(), opts(c, nil), req)
	require.ErrorIs(t, err, ErrPartial)
	require.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
	require.NotNil(t, get(t, c, old.Name))

	// The person signs in again, once the limit has passed.
	limit := t0.Add(settle)
	anew := withLimit(issuedAt(session(t, "alice-clientconfig", "alice"), limit), limit)
	_, err = c.CoreV1().Secrets(ns).Update(t.Context(), anew, metav1.UpdateOptions{})
	require.NoError(t, err)
	fail = false

	later := opts(c, nil)
	later.Now = func() time.Time { return t0.Add(5 * time.Second) }
	res, err := SignOut(t.Context(), later, req)
	require.NoError(t, err)
	assert.True(t, res.Ended)
	assert.Equal(t, 1, res.CredentialsRemoved)
	assert.Nil(t, get(t, c, old.Name), "the rest of the first call is finished")
	s := get(t, c, "alice-clientconfig")
	assert.True(t, storage.HasCredential(s), "the newer sign-in stays")
	assert.Equal(t, ended, s.Annotations[endpoints.ValidAfterAnnotation], "and its limit doesn't move")

	res, err = SignOut(t.Context(), later, req)
	require.NoError(t, err)
	assert.False(t, res.Ended, "nothing left")
	assert.True(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
}

func TestSignOutComparesTheTokenWithTheLimit(t *testing.T) {
	limit := t0.Add(-10 * time.Minute)
	for name, tc := range map[string]struct {
		iat  time.Time
		ends bool
	}{
		"issued at the limit": {limit, true},
		"issued after it":     {limit.Add(time.Second), true},
		"issued before it":    {limit.Add(-time.Second), false},
		"no iat":              {time.Time{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			// The limit is on the step-up Secret only: the later one of all counts.
			c := fake.NewSimpleClientset(issuedAt(session(t, "alice-clientconfig", "alice"), limit),
				withLimit(issuedAt(session(t, "alice-clientconfig-stepup", "alice"), limit), limit))
			res, err := SignOut(t.Context(), opts(c, nil), SignOutRequest{Username: "alice", IssuedAt: tc.iat})
			require.NoError(t, err)
			assert.Equal(t, tc.ends, res.Ended)
			assert.Equal(t, !tc.ends, storage.HasCredential(get(t, c, "alice-clientconfig")))
		})
	}
}

func TestSignOutOfNobody(t *testing.T) {
	res, err := SignOut(t.Context(), opts(fake.NewSimpleClientset(), nil), SignOutRequest{Username: "alice", IssuedAt: t0})
	require.NoError(t, err)
	assert.False(t, res.Ended)
	service := session(t, "worker-clientconfig", "worker")
	service.Annotations[storage.StrategyAnnotation] = "serviceaccount"
	c := fake.NewSimpleClientset(service)
	_, err = SignOut(t.Context(), opts(c, nil), SignOutRequest{Username: "worker", IssuedAt: t0})
	require.ErrorIs(t, err, ErrNotAPerson)
	assert.True(t, storage.HasCredential(get(t, c, "worker-clientconfig")))
}
