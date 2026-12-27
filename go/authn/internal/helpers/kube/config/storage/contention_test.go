package storage

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// limitContention makes the repeats of a write end after limit in t.
func limitContention(t *testing.T, limit time.Duration) {
	t.Helper()
	was := contentionLimit
	contentionLimit = limit
	t.Cleanup(func() { contentionLimit = was })
}

// Every sign-in of one identity writes the same Secret. However many of them
// meet, each one is stored in its turn and none fails.
func TestPutStoresEverySignInOfOneIdentityAtOnce(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	const signIns = 30
	claim := EncodeClaim(StrategyOIDC, "https://idp.example", "1")
	api, rc := newSecretsAPI(t, sessionSecret(t, "alice-clientconfig", "alice", claim))
	st := Default(rc)
	nfos := make([]*AuthInfo, signIns)
	for i := range nfos {
		nfos[i] = nfoFor(t, StrategyOIDC, "alice", claim, fmt.Sprintf("group-%d", i))
	}

	errs := make([]error, signIns)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range nfos {
		wg.Go(func() {
			<-start
			_, errs[i] = st.Put("alice", nfos[i])
		})
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		assert.NoError(t, err, "sign-in %d", i)
	}
	assert.Greater(t, countRequests(api, "PUT alice-clientconfig"), signIns, "control: the writes did meet")
}

// Writes that lose more often than a handful of times are still repeated.
func TestPutOutlastsManyConflicts(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	claim := EncodeClaim(StrategyOIDC, "https://idp.example", "1")
	api, rc := newSecretsAPI(t, sessionSecret(t, "alice-clientconfig", "alice", claim))
	const conflicts = 9
	n := 0
	api.afterGet = func(a *secretsAPI) {
		if n++; n <= conflicts {
			bumpVersion(a, "alice-clientconfig")
		}
	}
	w, err := Default(rc).Put("alice", nfoFor(t, StrategyOIDC, "alice", claim, "devs"))
	require.NoError(t, err)
	assert.Equal(t, "update", w.Verb)
	assert.Equal(t, conflicts+1, countRequests(api, "PUT alice-clientconfig"))
}

// A Secret that never stops changing ends the write as the conflict it is, in
// time for the request to be answered.
func TestPutGivesUpOnASecretThatKeepsChanging(t *testing.T) {
	assert.Less(t, contentionLimit, answerby.Reserve)

	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	const limit = 200 * time.Millisecond
	limitContention(t, limit)
	claim := EncodeClaim(StrategyOIDC, "https://idp.example", "1")
	api, rc := newSecretsAPI(t, sessionSecret(t, "alice-clientconfig", "alice", claim))
	api.afterGet = func(a *secretsAPI) { bumpVersion(a, "alice-clientconfig") }

	began := time.Now()
	w, err := Default(rc).Put("alice", nfoFor(t, StrategyOIDC, "alice", claim, "devs"))
	require.Error(t, err)
	assert.True(t, apierrors.IsConflict(err), "%v", err)
	assert.Equal(t, 409, w.StatusCode)
	assert.NotContains(t, err.Error(), "alice")
	assert.Greater(t, countRequests(api, "GET alice-clientconfig"), 1)
	assert.Less(t, time.Since(began), limit+5*time.Second)
}

// bumpVersion is another writer: it changes the Secret's resourceVersion.
func bumpVersion(a *secretsAPI, name string) {
	s := a.stored[name]
	s.ResourceVersion += "x"
	a.stored[name] = s
}
