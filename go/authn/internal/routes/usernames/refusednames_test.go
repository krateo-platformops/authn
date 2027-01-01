package usernames

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// The routes and the sign-in with usernames.refusedPrefixes set, against one
// cluster, through the real lookup, store and generator: a new name is reserved
// for nobody and given to nobody; a reservation made before the list was set
// still signs in, and is told that the name is its own.
//
// okf-feature: refused-usernames
func TestRefusedNamesOnTheRoutesAndAtSignIn(t *testing.T) {
	names, err := kubeconfig.NewRefusedNames([]string{"team-"}, nil)
	require.NoError(t, err)
	for _, naming := range []storage.Naming{{}, exactNaming} {
		c, rc := newCluster(t, optedInBoth)
		require.True(t, changed(t, reserve(t, rc, naming, oidcBody("team-open", "1"))), "before the list is set")

		send := func(h http.Handler, path, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer projected-sa-token")
			rec := httptest.NewRecorder()
			auditlog.Middleware(h).ServeHTTP(rec, req)
			return rec
		}
		ask := func(username, sub, answer, result string) {
			t.Helper()
			ar, rec := auditlogtest.New(t)
			h := Route(rc, Options{Audience: "authn", Naming: naming, RefusedNames: names, Audit: ar.WithNaming(naming)}).Handler()
			got := send(h, Path, oidcBody(username, sub))
			require.Equal(t, http.StatusOK, got.Code, got.Body.String())
			assert.JSONEq(t, answer, got.Body.String())
			assert.Equal(t, result, auditlogtest.String(only(t, rec), "krateo.audit.check_result"))
		}

		ask("team-new", "2", `{"available":false,"reason":"reserved"}`, audit.CheckResultReserved)
		ask("alice", "2", `{"available":true}`, audit.CheckResultAvailable)
		ask("team-open", "1", `{"available":false,"reason":"name_claimed","claimedBy":"you","signedIn":false}`, audit.CheckResultNameClaimedByClaimant)

		ar, rec := auditlogtest.New(t)
		h := ReserveRoute(rc, Options{Audience: "authn", Naming: naming, RefusedNames: names, Audit: ar.WithNaming(naming)}).Handler()
		got := send(h, ReservePath, oidcBody("team-new", "2"))
		require.Equal(t, http.StatusConflict, got.Code, got.Body.String())
		assert.Equal(t, string(CauseNameReserved), cause(t, got))
		assert.Equal(t, audit.DenialReasonNameReserved, auditlogtest.String(only(t, rec), audit.KeyDenialReason))
		_, stored := c.secret("team-new-clientconfig")
		assert.False(t, stored, "nothing was written")

		quiet := ReserveRoute(rc, Options{Audience: "authn", Naming: naming, RefusedNames: names}).Handler()
		assert.False(t, changed(t, send(quiet, ReservePath, oidcBody("team-open", "1"))), "the same account again")
		assert.True(t, changed(t, send(quiet, ReservePath, oidcBody("alice", "3"))), "another name")

		assert.Equal(t, kubeconfig.RefusalReserved, kubeconfig.RefusalOf(signInRefusing(t, rc, naming, names, "team-new", "2")))
		require.NoError(t, signInRefusing(t, rc, naming, names, "team-open", "1"), "the first sign-in of an open reservation")
		require.NoError(t, signInRefusing(t, rc, naming, names, "team-open", "1"), "and the next one")
		assert.Equal(t, kubeconfig.RefusalClaimed, kubeconfig.RefusalOf(signInRefusing(t, rc, naming, names, "team-open", "9")))
		ask("team-open", "1", `{"available":false,"reason":"name_claimed","claimedBy":"you","signedIn":true}`, audit.CheckResultNameClaimedByClaimant)

		// Withdrawn instead of used, the reservation is gone, and the name with it.
		require.True(t, changed(t, reserve(t, rc, naming, oidcBody("team-back", "4"))))
		release := ReleaseRoute(rc, Options{Audience: "authn", Naming: naming, RefusedNames: names}).Handler()
		assert.True(t, changed(t, send(release, ReleasePath, oidcBody("team-back", "4"))))
		assert.Equal(t, kubeconfig.RefusalReserved, kubeconfig.RefusalOf(signInRefusing(t, rc, naming, names, "team-back", "4")))
	}
}

// signInRefusing is signIn with the installation's refused names.
func signInRefusing(t *testing.T, rc *rest.Config, naming storage.Naming, names kubeconfig.RefusedNames, username, sub string) error {
	t.Helper()
	signer, _ := configtest.FakeSigner(t)
	lookup, err := kubeconfig.NewNameLookup(rc, nil)
	require.NoError(t, err)
	gen := kubeconfig.NewGenerator(nil,
		kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"), kubeconfig.Log(zerolog.Nop()),
		kubeconfig.Lookup(lookup), kubeconfig.Storage(storage.NewStore(rc, naming)), kubeconfig.Naming(naming),
		kubeconfig.WithRefusedNames(names), kubeconfig.CSRClient(signer), kubeconfig.CertDuration(time.Hour))
	u := userinfo.NewDefaultUser(username, "random", []string{"devs"}, nil)
	u.Subject = userinfo.Subject{Issuer: issuer, ID: sub}
	_, err = gen.Generate(storage.StrategyOIDC, userinfo.NewHumanUser(u))
	return err
}
