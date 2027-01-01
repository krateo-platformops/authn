package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// authn refuses to start on a list that isn't a JSON array of strings or has an
// invalid entry, naming the entry's position and never its text; an empty or
// absent list is valid (the default).
//
// okf-feature: reserved-group-names
func TestLoadGroupNames(t *testing.T) {
	for _, ok := range []string{"", "  ", "[]", `["viewers"]`, `["viewers","ops:","/x","Domain Admins"]`} {
		_, err := loadGroupNames(ok, false)
		require.NoError(t, err, ok)
	}
	for name, bad := range map[string]string{
		"not json": `viewers`, "an object": `{"a":1}`, "numbers": `[1]`, "null entry": `[null]`,
		"empty": `["viewers",""]`, "blank": `["viewers","  "]`, "padded": `["viewers"," ops:"]`,
		"control": `["viewers","a\u0007b"]`, "lone colon": `["viewers",":"]`, "lone slash": `["viewers","/"]`,
	} {
		_, err := loadGroupNames(bad, false)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), "ops:", name)
	}
	_, err := loadGroupNames(`["viewers",""]`, false)
	assert.Contains(t, err.Error(), "entry 2")
}

// The generator main builds carries the rule: a reserved name is refused, a
// look-alike is not.
func TestNewComponentsCarryTheGroupNames(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	names, err := loadGroupNames(`["viewers","ops:"]`, true)
	require.NoError(t, err)
	c := newComponents(componentConfig{
		RestConfig: &rest.Config{Host: srv.URL}, Log: zerolog.Nop(),
		KubernetesURL: "https://k8s.example", ClusterName: "krateo", CertDuration: time.Hour,
		SelfUsername: "authn", StorageNamespace: "krateo-system", GroupNames: names,
	})
	for _, g := range []string{"viewers", "ops:team", "bare"} {
		u := userinfo.NewDefaultUser("alice", "1", []string{g}, nil)
		u.Subject = userinfo.Subject{Issuer: "kc", ID: "x"}
		_, err := c.Generator.Generate(storage.StrategyOIDC, u)
		require.Error(t, err, g)
		assert.Equal(t, kubeconfig.RefusalReservedGroup, kubeconfig.RefusalOf(err), g)
	}
}
