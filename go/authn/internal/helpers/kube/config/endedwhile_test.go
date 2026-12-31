package config

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// liveLookup reads the Secrets the store writes. asked are the reads after the
// write, which err makes fail.
type liveLookup struct {
	fakeLookup
	api   *storeAPI
	wrote bool
	asked []string
	err   error
}

func (l *liveLookup) Secret(_ context.Context, name string) (*corev1.Secret, error) {
	if l.wrote {
		l.asked = append(l.asked, name)
		if l.err != nil {
			return nil, l.err
		}
	}
	l.api.mu.Lock()
	defer l.api.mu.Unlock()
	return l.api.stored[name].DeepCopy(), nil
}

func (l *liveLookup) SessionSecret(ctx context.Context, username string) (*corev1.Secret, error) {
	return l.Secret(ctx, storage.ClientConfigSecretName(username))
}

// thenStore is a store after whose write something happens.
type thenStore struct {
	storage.AuthInfoStorage
	then func()
}

func (s thenStore) Put(name string, nfo *storage.AuthInfo) (storage.Written, error) {
	w, err := s.AuthInfoStorage.Put(name, nfo)
	if err == nil {
		s.then()
	}
	return w, err
}

// afterWrite is a generator over a live store: then happens once the credential
// is written. people is what was recorded.
func afterWrite(t *testing.T, naming storage.Naming, stored map[string]*corev1.Secret, then func(*storeAPI)) (*kubeconfigGenerator, *storeAPI, *liveLookup, *personLog) {
	t.Helper()
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, stored)
	cli, _ := fakeSigner(t)
	lookup, people := &liveLookup{api: api}, &personLog{}
	store := thenStore{storage.NewStore(rc, naming), func() {
		lookup.wrote = true
		if then != nil {
			api.mu.Lock()
			defer api.mu.Unlock()
			then(api)
		}
	}}
	gen := NewGenerator(rc, Naming(naming), CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
		Log(zerolog.Nop()), Lookup(lookup), Storage(store), People(people), CSRClient(cli)).(*kubeconfigGenerator)
	return gen, api, lookup, people
}

// endSecret does to a stored Secret what an "end" does: valid-after a second
// ahead, and the strip, in one update.
func endSecret(api *storeAPI, name string) {
	sec := storage.StripCredential(api.stored[name], time.Now())
	sec.Annotations[endpoints.ValidAfterAnnotation] = endpoints.FormatValidAfter(time.Now().Add(time.Second))
	sec.ResourceVersion = "ended"
	api.stored[name] = sec
}

// sessionOf is a session Secret person(user, oidc) signed in to before.
func sessionOf(t *testing.T, name, user string) *corev1.Secret {
	t.Helper()
	sec := ownedBy(t, name, user, map[string]string{
		storage.ClaimAnnotation:    storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-"+user+"-oidc"),
		storage.StrategyAnnotation: string(storage.StrategyOIDC),
		storage.UsernameAnnotation: user,
	})
	sec.Namespace = "krateo-system"
	return sec
}

func signInOrStepUp(g *kubeconfigGenerator, user string, stepUp bool, opts ...IssueOption) (Issued, error) {
	p := person(user, storage.StrategyOIDC)
	if stepUp {
		return g.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(p, 2), 15*time.Minute, opts...)
	}
	return g.Generate(storage.StrategyOIDC, p, opts...)
}

const endedSession, aliceStepUp = "alice-clientconfig", "alice-clientconfig-stepup"

// A sign-in or step-up that was ended once its credential was stored is refused
// as one ended before that is: 401 SessionEnded, with when a new one is accepted.
// Nothing is recorded, and no credential stays, also when the "end" didn't find
// the Secret just written.
func TestASignInEndedWhileItRunsGetsNoToken(t *testing.T) {
	for name, tc := range map[string]struct {
		naming storage.Naming
		user   string
		stepUp bool
		stored string // the session Secret there before, if any
		ended  string // the Secret the "end" wrote
		writes string // the Secret this one writes
	}{
		"sign-in":                              {naming: exact, user: "alice", stored: endedSession, ended: endedSession, writes: endedSession},
		"sign-in, legacy naming":               {user: "alice", stored: endedSession, ended: endedSession, writes: endedSession},
		"first sign-in":                        {naming: exact, user: "alice", ended: endedSession, writes: endedSession},
		"first sign-in under the exact name":   {naming: exact, user: userX, stored: sharedY, ended: sharedY, writes: exactX},
		"step-up":                              {naming: exact, user: "alice", stepUp: true, stored: endedSession, ended: aliceStepUp, writes: aliceStepUp},
		"step-up, only the session was ended":  {naming: exact, user: "alice", stepUp: true, stored: endedSession, ended: endedSession, writes: aliceStepUp},
		"step-up without a session, legacy":    {user: "alice", stepUp: true, ended: aliceStepUp, writes: aliceStepUp},
		"step-up, legacy naming, session only": {user: "alice", stepUp: true, stored: endedSession, ended: endedSession, writes: aliceStepUp},
	} {
		t.Run(name, func(t *testing.T) {
			stored := map[string]*corev1.Secret{}
			if tc.stored != "" {
				stored[tc.stored] = sessionOf(t, tc.stored, tc.user)
			}
			gen, api, _, people := afterWrite(t, tc.naming, stored, func(api *storeAPI) { endSecret(api, tc.ended) })
			issued, err := signInOrStepUp(gen, tc.user, tc.stepUp)
			require.Error(t, err)
			ce := causeErr(t, err)
			assert.Equal(t, http.StatusUnauthorized, ce.Code)
			assert.Equal(t, status.CauseSessionEnded, ce.Cause)
			assert.Equal(t, errSessionEnded, ce.Err)
			assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
			assert.Positive(t, ce.RetryAfter)
			assert.LessOrEqual(t, ce.RetryAfter, 2*time.Second)
			assert.Equal(t, tc.writes, issued.Secret.Name, "the record names the Secret")
			assert.Nil(t, issued.Record)
			assert.Empty(t, people.events, "it is not recorded as a sign-in")
			require.NotNil(t, api.stored[tc.writes])
			assert.False(t, storage.HasCredential(api.stored[tc.writes]), "no credential stays")
		})
	}
}

// A person blocked on the Secret once the credential was stored is refused 403
// AccountBlocked, without a reader of the Person object too.
func TestASignInBlockedWhileItRunsGetsNoToken(t *testing.T) {
	for _, stepUp := range []bool{false, true} {
		gen, api, _, people := afterWrite(t, exact, map[string]*corev1.Secret{endedSession: sessionOf(t, endedSession, "alice")}, func(api *storeAPI) {
			endSecret(api, endedSession)
			api.stored[endedSession].Annotations[storage.BlockedAnnotation] = "2026-12-31T10:00:00Z"
		})
		issued, err := signInOrStepUp(gen, "alice", stepUp)
		require.Error(t, err, "stepUp=%v", stepUp)
		ce := causeErr(t, err)
		assert.Equal(t, http.StatusForbidden, ce.Code)
		assert.Equal(t, status.CauseAccountBlocked, ce.Cause)
		assert.Equal(t, RefusalAccountBlocked, RefusalOf(err))
		assert.Nil(t, issued.Record)
		assert.Empty(t, people.events)
		for name, sec := range api.stored {
			assert.False(t, storage.HasCredential(sec), "stepUp=%v: %s", stepUp, name)
		}
	}
}

// An ordinary sign-in or step-up is issued and recorded as before. The check
// after the write reads the person's session Secret, and a step-up's own.
func TestAnOrdinarySignInIsIssuedAndRecorded(t *testing.T) {
	for _, tc := range []struct {
		stepUp bool
		kind   string
		reads  []string
	}{
		{false, "sign-in", []string{endedSession}},
		{true, "step-up", []string{endedSession, aliceStepUp}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			gen, api, lookup, people := afterWrite(t, exact, map[string]*corev1.Secret{endedSession: sessionOf(t, endedSession, "alice")}, nil)
			issued, err := signInOrStepUp(gen, "alice", tc.stepUp)
			require.NoError(t, err)
			assert.Equal(t, tc.reads, lookup.asked)
			assert.True(t, storage.HasCredential(api.stored[issued.Secret.Name]))
			assert.Empty(t, people.events, "recorded once the token is signed")
			issued.Record()
			require.Len(t, people.events, 1)
			assert.Equal(t, tc.kind, people.events[0].kind)
		})
	}
}

// A sign-in or step-up that arrives once valid-after is reached is let in, with
// the limit still on the Secret; one that arrived before it is refused at the
// write, as before.
func TestASignInRightAfterASignOut(t *testing.T) {
	for _, stepUp := range []bool{false, true} {
		limit := time.Now().UTC().Truncate(time.Second)
		out := storage.StripCredential(sessionOf(t, endedSession, "alice"), limit)
		out.Annotations[endpoints.ValidAfterAnnotation] = limit.Format(time.RFC3339)
		gen, _, lookup, _ := afterWrite(t, exact, map[string]*corev1.Secret{endedSession: out}, nil)

		_, err := signInOrStepUp(gen, "alice", stepUp, ArrivedAt(limit.Add(-time.Millisecond)))
		assert.Equal(t, RefusalSessionEnded, RefusalOf(err), "stepUp=%v", stepUp)
		assert.False(t, lookup.wrote, "nothing is stored")

		_, err = signInOrStepUp(gen, "alice", stepUp, ArrivedAt(limit))
		require.NoError(t, err, "stepUp=%v", stepUp)
	}
}

// A session that can't be read after the write fails the sign-in closed (503),
// as an unreadable block does, and the credential is taken back.
func TestAnUnreadableSessionAfterTheWriteFailsClosed(t *testing.T) {
	for _, stepUp := range []bool{false, true} {
		gen, api, lookup, people := afterWrite(t, exact, nil, nil)
		lookup.err = errors.New("apiserver down")
		issued, err := signInOrStepUp(gen, "alice", stepUp)
		require.Error(t, err, "stepUp=%v", stepUp)
		ce := causeErr(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, ce.Code)
		assert.Equal(t, status.CauseIssuanceFailed, ce.Cause)
		assert.Equal(t, 2*time.Second, ce.RetryAfter)
		assert.Empty(t, RefusalOf(err), "a failure, not a refusal")
		assert.Nil(t, issued.Record)
		assert.Empty(t, people.events)
		require.NotNil(t, api.stored[issued.Secret.Name])
		assert.False(t, storage.HasCredential(api.stored[issued.Secret.Name]), "written, then taken back")
	}
}

// A valid-after that can't be read is an end, and says no time to retry at.
func TestAnUnreadableValidAfterAfterTheWriteIsAnEnd(t *testing.T) {
	gen, _, _, _ := afterWrite(t, exact, nil, func(api *storeAPI) {
		api.stored[endedSession].Annotations[endpoints.ValidAfterAnnotation] = "soon"
	})
	_, err := signInOrStepUp(gen, "alice", false)
	assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
	assert.Zero(t, causeErr(t, err).RetryAfter)
}

// The credential of a newer sign-in, written after the "end", is left alone: only
// the one this sign-in wrote is taken back.
func TestANewerSignInsCredentialIsNotTakenBack(t *testing.T) {
	gen, api, _, _ := afterWrite(t, exact, nil, func(api *storeAPI) {
		endSecret(api, endedSession)
		newer := sessionOf(t, endedSession, "alice")
		newer.Annotations[endpoints.ValidAfterAnnotation] = api.stored[endedSession].Annotations[endpoints.ValidAfterAnnotation]
		newer.ResourceVersion = "newer"
		api.stored[endedSession] = newer
	})
	_, err := signInOrStepUp(gen, "alice", false)
	assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
	assert.True(t, storage.HasCredential(api.stored[endedSession]))
}

// A service's sign-in is not ended: its Secret is not read again.
func TestAServiceIdentityIsNotCheckedForAnEnd(t *testing.T) {
	gen, _, lookup, _ := afterWrite(t, exact, nil, func(api *storeAPI) { endSecret(api, "cdc-x-clientconfig") })
	svc := userinfo.NewDefaultUser("cdc-x", "", []string{"devs"}, nil)
	svc.Subject = userinfo.Subject{Issuer: "idp", ID: "sub-cdc-x"}
	_, err := gen.Generate(storage.StrategyServiceAccount, svc)
	require.NoError(t, err)
	assert.Empty(t, lookup.asked)
}
