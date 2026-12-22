package usernames

import (
	"net/http"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// signIn is a first (or later) sign-in of sub as username through the REAL
// generator, with its real name guard, lookup and store, against c: what a
// login route does after it has verified the identity.
func signIn(t *testing.T, rc *rest.Config, naming storage.Naming, username, sub string) error {
	t.Helper()
	signer, _ := configtest.FakeSigner(t)
	lookup, err := kubeconfig.NewNameLookup(rc)
	require.NoError(t, err)
	gen := kubeconfig.NewGenerator(nil,
		kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"), kubeconfig.Log(zerolog.Nop()),
		kubeconfig.Lookup(lookup), kubeconfig.Storage(storage.NewStore(rc, naming)), kubeconfig.Naming(naming),
		kubeconfig.CSRClient(signer), kubeconfig.CertDuration(time.Hour))
	u := userinfo.NewDefaultUser(username, "random", []string{"devs"}, nil)
	u.Subject = userinfo.Subject{Issuer: issuer, ID: sub}
	_, err = gen.Generate(storage.StrategyOIDC, userinfo.NewHumanUser(u))
	return err
}

// The operator's order: the account, the reservation, the rights, the first
// sign-in. The sign-in is admitted although a binding now names the name, the
// reservation's marker is gone, the claim is authn's own form, and the
// credential is there.
func TestReserveThenFirstSignIn(t *testing.T) {
	for _, naming := range []storage.Naming{{}, exactNaming} {
		c, rc := newCluster(t, optedInReserve)
		require.True(t, changed(t, reserve(t, rc, naming, oidcBody("alice", "9f1"))))

		// Without the reservation this name, now bound, would be refused to
		// everybody (name_bound).
		c.mu.Lock()
		c.bound = []string{"alice"}
		c.mu.Unlock()

		require.NoError(t, signIn(t, rc, naming, "alice", "9f1"))
		sec, ok := c.secret("alice-clientconfig")
		require.True(t, ok)
		assert.NotContains(t, sec.Annotations, storage.ReservedAtAnnotation, "the marker is gone")
		assert.Equal(t, `["oidc","`+issuer+`","9f1"]`, sec.Annotations[storage.ClaimAnnotation], "the claim is kept, in authn's form")
		assert.Equal(t, "oidc", sec.Annotations[storage.StrategyAnnotation])
		assert.NotEmpty(t, sec.Data[storage.ClientCertLabel], "the credential is there")
		assert.False(t, storage.IsReservation(&sec))

		// Reserved again: nothing to do, the name is theirs.
		assert.False(t, changed(t, reserve(t, rc, naming, oidcBody("alice", "9f1"))))
	}
}

// A reserved name goes to the identity it is reserved for and to nobody else,
// even when no binding names it yet (the guard has nothing else to refuse by);
// and an administrator's own spacing of the claim admits the right person.
func TestAnotherIdentityCannotSignInOverAReservation(t *testing.T) {
	for _, naming := range []storage.Naming{{}, exactNaming} {
		c, rc := newCluster(t, optedInReserve)
		require.True(t, changed(t, reserve(t, rc, naming, oidcBody("alice", "9f1"))))
		before, _ := c.secret("alice-clientconfig")

		err := signIn(t, rc, naming, "alice", "mallory")
		require.Error(t, err)
		assert.Equal(t, kubeconfig.RefusalClaimed, kubeconfig.RefusalOf(err))
		after, _ := c.secret("alice-clientconfig")
		assert.Equal(t, before, after, "the reservation is untouched")
		assert.Equal(t, 0, c.count("PUT"))
	}

	t.Run("a manual shell with spaces in its claim admits the right person", func(t *testing.T) {
		manual := shell(storage.Naming{}, "alice", "9f1")
		manual.Annotations[storage.ClaimAnnotation] = `["oidc", "` + issuer + `", "9f1"]`
		delete(manual.Annotations, storage.ReservedAtAnnotation) // as the documented manifest has it
		c, rc := newCluster(t, optedInReserve, manual)
		require.NoError(t, signIn(t, rc, storage.Naming{}, "alice", "9f1"))
		sec, _ := c.secret("alice-clientconfig")
		assert.Equal(t, `["oidc","`+issuer+`","9f1"]`, sec.Annotations[storage.ClaimAnnotation])
		assert.NotEmpty(t, sec.Data[storage.ClientCertLabel])
	})
}

// Release before the first sign-in deletes the shell; after it, the Secret is
// the person's session and is never deleted.
func TestReleaseBeforeAndAfterUse(t *testing.T) {
	c, rc := newCluster(t, optedInReserve)
	require.True(t, changed(t, reserve(t, rc, exactNaming, oidcBody("alice", "9f1"))))
	require.True(t, changed(t, release(t, rc, exactNaming, oidcBody("alice", "9f1"))), "before use")

	require.True(t, changed(t, reserve(t, rc, exactNaming, oidcBody("alice", "9f1"))))
	require.NoError(t, signIn(t, rc, exactNaming, "alice", "9f1"))
	rec := release(t, rc, exactNaming, oidcBody("alice", "9f1"))
	require.Equal(t, http.StatusConflict, rec.Code, "after use: "+rec.Body.String())
	assert.Equal(t, "ReservationInUse", cause(t, rec))
	got, ok := c.secret("alice-clientconfig")
	require.True(t, ok, "the person's session survives")
	assert.NotEmpty(t, got.Data[storage.ClientCertLabel])
}
