package usernames

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/rest"
)

type peopleLog struct{ events []string }

func (l *peopleLog) Reserved(_ context.Context, u, _ string) {
	l.events = append(l.events, "reserved "+u)
}
func (l *peopleLog) Released(_ context.Context, u, _ string) error {
	l.events = append(l.events, "released "+u)
	return nil
}

func postWith(t *testing.T, rc *rest.Config, p PersonRecorder, path, reqBody string) *httptest.ResponseRecorder {
	t.Helper()
	opts := Options{Audience: "authn", Naming: exactNaming, Now: time.Now, People: p}
	h := ReserveRoute(rc, opts).Handler()
	if path == ReleasePath {
		h = ReleaseRoute(rc, opts).Handler()
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer projected-sa-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// A reserve records the name as Reserved whenever the Secret under it is this
// identity's reservation: the one just made, and a repeat (which heals a write
// that failed). A person who has signed in is not a reservation again.
func TestReserveRecordsAReservationOnThePerson(t *testing.T) {
	_, rc := newCluster(t, optedInReserve)
	l := &peopleLog{}
	require.Equal(t, http.StatusOK, postWith(t, rc, l, ReservePath, oidcBody("alice", "9f1")).Code)
	require.Equal(t, http.StatusOK, postWith(t, rc, l, ReservePath, oidcBody("alice", "9f1")).Code)
	assert.Equal(t, []string{"reserved alice", "reserved alice"}, l.events)

	require.NoError(t, signIn(t, rc, exactNaming, "alice", "9f1"))
	l.events = nil
	require.Equal(t, http.StatusOK, postWith(t, rc, l, ReservePath, oidcBody("alice", "9f1")).Code)
	assert.Empty(t, l.events, "alice has signed in: no longer a reservation")

	// Another identity's name is refused, and nothing is recorded.
	rec := postWith(t, rc, l, ReservePath, oidcBody("alice", "other"))
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Empty(t, l.events)
}

// A release records only when it deleted a reservation.
func TestReleaseRecordsOnlyADeletedReservation(t *testing.T) {
	_, rc := newCluster(t, optedInReserve)
	l := &peopleLog{}

	assert.Equal(t, http.StatusOK, postWith(t, rc, l, ReleasePath, oidcBody("alice", "9f1")).Code, "nothing to release")
	assert.Empty(t, l.events)

	require.Equal(t, http.StatusOK, postWith(t, rc, l, ReservePath, oidcBody("alice", "9f1")).Code)
	l.events = nil
	assert.Equal(t, http.StatusOK, postWith(t, rc, l, ReleasePath, oidcBody("alice", "other")).Code, "another account's: nothing")
	assert.Empty(t, l.events)
	assert.Equal(t, http.StatusOK, postWith(t, rc, l, ReleasePath, oidcBody("alice", "9f1")).Code)
	assert.Equal(t, []string{"released alice"}, l.events)

	require.Equal(t, http.StatusOK, postWith(t, rc, l, ReservePath, oidcBody("bob", "b1")).Code)
	require.NoError(t, signIn(t, rc, exactNaming, "bob", "b1"))
	l.events = nil
	assert.Equal(t, http.StatusConflict, postWith(t, rc, l, ReleasePath, oidcBody("bob", "b1")).Code, "signed in: in use")
	assert.Empty(t, l.events)
}

// The routes without a recorder answer as ever.
func TestReserveAndReleaseWithoutPeopleAreUnchanged(t *testing.T) {
	_, rc := newCluster(t, optedInReserve)
	assert.Equal(t, http.StatusOK, postWith(t, rc, nil, ReservePath, oidcBody("alice", "9f1")).Code)
	assert.Equal(t, http.StatusOK, postWith(t, rc, nil, ReleasePath, oidcBody("alice", "9f1")).Code)
}

// The object follows the name through the real recorder, the real generator
// and the real routes: Reserved, Active at the first sign-in, and a release
// of a name that has signed in deletes nothing.
func TestPersonFollowsTheNameFromReserveToSignIn(t *testing.T) {
	const ns = "people"
	client := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{people.GVR: "PersonList"})
	store := people.NewStore(client, ns)
	rec := &people.Recorder{Store: store, Log: zerolog.Nop()}
	_, rc := newCluster(t, optedInReserve)

	require.Equal(t, http.StatusOK, postWith(t, rc, rec, ReservePath, oidcBody("alice", "9f1")).Code)
	got, err := store.Get(context.Background(), "alice")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, people.Reserved, got.State)

	signer, _ := configtest.FakeSigner(t)
	lookup, err := kubeconfig.NewNameLookup(rc, nil)
	require.NoError(t, err)
	gen := kubeconfig.NewGenerator(nil,
		kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"), kubeconfig.Log(zerolog.Nop()),
		kubeconfig.Lookup(lookup), kubeconfig.Storage(storage.NewStore(rc, exactNaming)), kubeconfig.Naming(exactNaming),
		kubeconfig.CSRClient(signer), kubeconfig.CertDuration(time.Hour), kubeconfig.People(rec))
	u := userinfo.NewDefaultUser("alice", "random", []string{"devs"}, nil)
	u.Subject = userinfo.Subject{Issuer: issuer, ID: "9f1"}
	issued, err := gen.Generate(storage.StrategyOIDC, userinfo.NewHumanUser(u))
	require.NoError(t, err)
	issued.Record()

	got, err = store.Get(context.Background(), "alice")
	require.NoError(t, err)
	assert.Equal(t, people.Active, got.State)
	assert.Equal(t, "oidc", got.Strategy)
	assert.Equal(t, "human", got.Principal)
	assert.Equal(t, people.Stamp(issued.NotAfter), got.CredentialUntil)

	assert.Equal(t, http.StatusConflict, postWith(t, rc, rec, ReleasePath, oidcBody("alice", "9f1")).Code)
	got, _ = store.Get(context.Background(), "alice")
	require.NotNil(t, got, "a person who has signed in is never deleted by a release")
}
