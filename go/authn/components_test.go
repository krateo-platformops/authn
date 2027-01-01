package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// newComponents gives every component that names or reads session Secrets
// main's naming: the renewer, the backfill and the login generator (whose
// refusal names john.doe's exact Secret with exact names on, its legacy one
// off). The other options keep what main passes.
func TestNewComponentsGiveEveryComponentTheNaming(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		naming storage.Naming
		secret string
	}{
		{storage.Naming{Exact: true}, "john.doe-clientconfig"},
		// Legacy naming rewrites john.doe to johndoe-clientconfig, which may be
		// another user's, so the refusal names none (authn#138).
		{storage.Naming{}, ""},
	} {
		c := newComponents(componentConfig{
			RestConfig: &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{CAData: []byte("ca")}},
			Naming:     tc.naming, Log: zerolog.Nop(),
			KubernetesURL: "https://k8s.example", ClusterName: "krateo", CertDuration: time.Hour,
			SelfUsername: "authn", StorageNamespace: "krateo-system",
			ServiceCertDuration: 2 * time.Hour, RenewalThreshold: 0.5,
		})
		assert.Equal(t, tc.naming, c.Renewer.Naming, "renewer, exact=%v", tc.naming.Exact)
		assert.Equal(t, tc.naming, c.Backfill.Naming, "backfill, exact=%v", tc.naming.Exact)

		// A system: group is refused before anything is read or minted; the
		// refusal names the Secret the generator would have written.
		u := userinfo.NewDefaultUser("john.doe", "1", []string{"system:masters"}, nil)
		u.Subject = userinfo.Subject{Issuer: "kc", ID: "x"}
		issued, err := c.Generator.Generate(storage.StrategyBasic, u)
		require.Error(t, err)
		assert.Equal(t, tc.secret, issued.Secret.Name, "generator, exact=%v", tc.naming.Exact)

		assert.Equal(t, "authn", c.Renewer.Username)
		assert.Equal(t, "krateo-system", c.Renewer.Namespace)
		assert.Equal(t, "ca", c.Renewer.CAData)
		assert.Equal(t, "https://k8s.example", c.Renewer.ServerURL)
		assert.Equal(t, []string{"authn"}, c.Renewer.Groups)
		assert.Equal(t, 2*time.Hour, c.Renewer.Duration)
		assert.Equal(t, 0.5, c.Renewer.Threshold)
		assert.Equal(t, "authn", c.Backfill.SelfUsername)
	}
}

// main passes the delegation policies' group prefixes in
// componentConfig.ReservedPrefixes, and newComponents hands them to the login
// generator: every login, mapping and client asserting a group under one is
// refused with ReservedGroupNotAllowed. Every other reserved-prefix test builds
// its own generator, so without this one, losing the wiring line leaves only
// the built-in krateo:pam: reserved and nothing fails. The prefix here doesn't
// start with krateo:, so no other guard can refuse it in the wiring's stead.
func TestNewComponentsReserveTheConfiguredPrefixes(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	build := func(prefixes ...string) components {
		return newComponents(componentConfig{
			RestConfig: &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{CAData: []byte("ca")}},
			Naming:     storage.Naming{Exact: true}, Log: zerolog.Nop(),
			KubernetesURL: "https://k8s.example", ClusterName: "krateo", CertDuration: time.Hour,
			SelfUsername: "authn", StorageNamespace: "krateo-system",
			ServiceCertDuration: 2 * time.Hour, RenewalThreshold: 0.5,
			ReservedPrefixes: prefixes,
		})
	}
	const prefix = "acme:tenant:"
	asserts := func(c components, group string, strategy storage.Strategy) error {
		u := userinfo.NewDefaultUser("john.doe", "1", []string{"devs", group}, nil)
		u.Subject = userinfo.Subject{Issuer: "kc", ID: "x"}
		_, err := c.Generator.Generate(strategy, u)
		return err
	}
	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyOIDC} {
		err := asserts(build(prefix), prefix+"tenant-a", strategy)
		require.Error(t, err, strategy)
		assert.Equal(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err), "%s: refused as a reserved group: %v", strategy, err)
		st := status.FromError(err)
		require.NotEmpty(t, st.Details.Causes)
		assert.Equal(t, status.CauseReservedGroupNotAllowed, st.Details.Causes[0].Type, strategy)

		// Controls: with no prefix passed, the same group isn't refused as
		// reserved (the generator goes on, and fails against the empty
		// apiserver), and a group outside the prefix never was.
		err = asserts(build(), prefix+"tenant-a", strategy)
		assert.NotEqual(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err), "%s: no prefix configured: %v", strategy, err)
		err = asserts(build(prefix), "acme:other:tenant-a", strategy)
		assert.NotEqual(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err), "%s: outside the prefix: %v", strategy, err)
	}
}

// The clients that serve requests have no request limit of their own: every
// sign-in shares them, and with client-go's 5 a second the reads of the block
// run out of time once a few people sign in at the same moment. The leader's
// reconcile keeps the limit, and so does the configuration main hands on.
func TestSignInsDontWaitForEachOther(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,` +
			`"details":{"name":"somebody","group":"person.authn.krateo.io","kind":"people"}}`))
	}))
	t.Cleanup(srv.Close)
	rc := &rest.Config{Host: srv.URL}
	c := newComponents(componentConfig{RestConfig: rc, Log: zerolog.Nop(), CertDuration: time.Hour, PeopleNamespace: "people"})

	// client-go lets 10 requests through at once and then 5 a second.
	const signIns = 60
	errs := make(chan error, signIns)
	for range signIns {
		go func() {
			_, err := c.Blocks.Blocked(t.Context(), "somebody")
			errs <- err
		}()
	}
	for range signIns {
		require.NoError(t, <-errs)
	}

	assert.Negative(t, c.RequestConfig.QPS)
	assert.Zero(t, rc.QPS, "the background work keeps client-go's limit")
	assert.Zero(t, c.Renewer.RestConfig.QPS)
	assert.Zero(t, c.Backfill.RestConfig.QPS)

	// The control: the reconcile's client, with the limit, can't do the same in the time a read has.
	ctx, cancel := context.WithTimeout(t.Context(), people.ReadDeadline)
	defer cancel()
	var limited error
	for range signIns {
		if _, err := c.PeopleReconcileStore.Get(ctx, "somebody"); err != nil {
			limited = err
		}
	}
	assert.Error(t, limited)
}

// Off, nothing asks the Person objects whose a username is. On, everything does,
// and the recorder notes it; without the objects' namespace authn doesn't start.
func TestNewComponentsKeepTheOwner(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cfg := componentConfig{RestConfig: &rest.Config{Host: srv.URL}, Log: zerolog.Nop(), CertDuration: time.Hour, PeopleNamespace: "people"}
	c := newComponents(cfg)
	assert.Nil(t, c.Owners)
	assert.False(t, c.People.KeepOwner)

	cfg.PeopleKeepOwner = true
	c = newComponents(cfg)
	require.NotNil(t, c.Owners)
	assert.True(t, c.People.KeepOwner)

	require.NoError(t, checkKeepOwner(false, ""))
	require.NoError(t, checkKeepOwner(true, "people"))
	require.ErrorContains(t, checkKeepOwner(true, ""), "people.namespace")
}
