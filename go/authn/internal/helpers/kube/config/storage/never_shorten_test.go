package storage

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
)

// certValid is a client certificate for cn with groups, valid from notBefore
// to notAfter, encoded as a Secret stores it (base64 of PEM).
func certValid(t *testing.T, cn string, groups []string, notBefore, notAfter time.Time) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn, Organization: groups},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// delegatedFor is a delegated AuthInfo for alice through dispatcher whose
// certificate lasts d from now (negative: it has already expired).
func delegatedFor(t *testing.T, d time.Duration) *AuthInfo {
	nfo := delegatedNfo(t, "alice", "dispatcher", "devs")
	now := time.Now()
	nfo.CertData = certValid(t, "alice", []string{"devs"}, now.Add(-time.Minute).Add(min(d, 0)), now.Add(d))
	return nfo
}

func notAfterOf(t *testing.T, sec corev1.Secret) time.Time {
	t.Helper()
	crt, err := kube.ParseCertificateBase64(string(asRead(sec).Data[ClientCertLabel]))
	require.NoError(t, err)
	return crt.NotAfter
}

func countRequests(api *secretsAPI, request string) (n int) {
	api.mu.Lock()
	defer api.mu.Unlock()
	for _, r := range api.requests {
		if r == request {
			n++
		}
	}
	return n
}

var aliceDelegated = endpoints.DelegatedSecretName("alice", "dispatcher", []string{"devs"})

// seeded is a delegated Secret for alice through dispatcher holding cert.
func seeded(cert string) corev1.Secret {
	return corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: aliceDelegated, Namespace: "krateo-system", UID: k8stypes.UID("uid-seed"), ResourceVersion: "1",
			Annotations: map[string]string{UsernameAnnotation: "alice", endpoints.ActorAnnotation: "dispatcher"}},
		Data: map[string][]byte{ClientCertLabel: []byte(cert)},
	}
}

// authn#181: a short-lived exchange after a long one keeps the longer
// certificate and reports its NotAfter; a long one after a short one
// replaces it.
func TestPutDelegatedNeverShortens(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newSecretsAPI(t)
	st := Default(rc)

	long, err := st.Put("alice", delegatedFor(t, time.Hour))
	require.NoError(t, err)
	require.Equal(t, "create", long.Verb)
	stored := api.stored[aliceDelegated]
	longNotAfter := notAfterOf(t, stored)
	assert.Equal(t, longNotAfter, long.NotAfter)

	short, err := st.Put("alice", delegatedFor(t, 10*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, "kept", short.Verb)
	assert.Equal(t, aliceDelegated, short.Name)
	assert.Equal(t, longNotAfter, short.NotAfter, "the stored certificate's expiry, not the new one's")
	assert.Equal(t, stored, api.stored[aliceDelegated], "nothing written")
	assert.Zero(t, countRequests(api, "PUT "+aliceDelegated), "no update was sent")
	assert.Equal(t, long.UID, short.UID)

	longer, err := st.Put("alice", delegatedFor(t, 2*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, "update", longer.Verb)
	assert.True(t, longer.NotAfter.After(longNotAfter))
	assert.Equal(t, longer.NotAfter, notAfterOf(t, api.stored[aliceDelegated]))
}

// A certificate that isn't valid now is never kept, whatever its NotAfter.
func TestPutDelegatedReplacesAnInvalidCertificate(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	now := time.Now()
	for name, cert := range map[string]string{
		"expired":    certValid(t, "alice", []string{"devs"}, now.Add(-3*time.Hour), now.Add(-time.Hour)),
		"not yet":    certValid(t, "alice", []string{"devs"}, now.Add(time.Hour), now.Add(5*time.Hour)),
		"unreadable": "not a certificate",
	} {
		t.Run(name, func(t *testing.T) {
			api, rc := newSecretsAPI(t, seeded(cert))
			w, err := Default(rc).Put("alice", delegatedFor(t, 10*time.Minute))
			require.NoError(t, err)
			assert.Equal(t, "update", w.Verb)
			assert.Equal(t, w.NotAfter, notAfterOf(t, api.stored[aliceDelegated]))
		})
	}
	// An expired certificate is replaced even by one that ends earlier still.
	api, rc := newSecretsAPI(t, seeded(certValid(t, "alice", []string{"devs"}, now.Add(-3*time.Hour), now.Add(-time.Minute))))
	w, err := Default(rc).Put("alice", delegatedFor(t, -2*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, "update", w.Verb)
	assert.Equal(t, w.NotAfter, notAfterOf(t, api.stored[aliceDelegated]))
}

// Another person's or actor's Secret is refused, however long its certificate.
func TestPutDelegatedStillRefusesAnothersWhenLonger(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	long := certValid(t, "bob", []string{"devs"}, time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour))
	for _, ann := range []map[string]string{
		{UsernameAnnotation: "bob", endpoints.ActorAnnotation: "dispatcher"},
		{UsernameAnnotation: "alice", endpoints.ActorAnnotation: "ide-agent"},
	} {
		theirs := seeded(long)
		theirs.Annotations = ann
		api, rc := newSecretsAPI(t, theirs)
		w, err := Default(rc).Put("alice", delegatedFor(t, 10*time.Minute))
		require.ErrorIs(t, err, ErrHeldByAnother)
		assert.Equal(t, "update", w.Verb)
		assert.Equal(t, theirs, api.stored[aliceDelegated])
		assert.Zero(t, countRequests(api, "PUT "+aliceDelegated), "no update was sent")
	}
}

// N exchanges for one person, actor and groups at once all succeed, and the
// Secret's certificate covers every NotAfter returned.
func TestPutDelegatedConcurrentExchanges(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newSecretsAPI(t)
	st := Default(rc)

	// Each exchange loses at most once to every other, so five attempts
	// cover five exchanges.
	durations := []time.Duration{20 * time.Minute, 50 * time.Minute, 10 * time.Minute, 40 * time.Minute, 30 * time.Minute}
	nfos := make([]*AuthInfo, len(durations))
	for i, d := range durations {
		nfos[i] = delegatedFor(t, d)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	got := make([]Written, len(nfos))
	errs := make([]error, len(nfos))
	for i := range nfos {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got[i], errs[i] = st.Put("alice", nfos[i])
		}()
	}
	close(start)
	wg.Wait()

	stored := notAfterOf(t, api.stored[aliceDelegated])
	for i := range nfos {
		require.NoError(t, errs[i], "exchange %d", i)
		assert.False(t, got[i].NotAfter.IsZero())
		assert.False(t, stored.Before(got[i].NotAfter), "the stored certificate outlives exchange %d's answer", i)
	}
}

// A conflict is read and judged again, for a bounded time.
func TestPutDelegatedRetriesAConflict(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	gets := func(api *secretsAPI) int { return countRequests(api, "GET "+aliceDelegated) }
	bump := func(a *secretsAPI) {
		s := a.stored[aliceDelegated]
		s.ResourceVersion += "x"
		a.stored[aliceDelegated] = s
	}
	short := certValid(t, "alice", []string{"devs"}, time.Now().Add(-time.Minute), time.Now().Add(5*time.Minute))

	t.Run("another write in between, then it succeeds", func(t *testing.T) {
		api, rc := newSecretsAPI(t, seeded(short))
		n := 0
		api.afterGet = func(a *secretsAPI) {
			if n++; n <= 2 {
				bump(a)
			}
		}
		w, err := Default(rc).Put("alice", delegatedFor(t, time.Hour))
		require.NoError(t, err)
		assert.Equal(t, "update", w.Verb)
		assert.Equal(t, 3, gets(api))
	})
	t.Run("gives up after a bounded time", func(t *testing.T) {
		limitContention(t, 200*time.Millisecond)
		api, rc := newSecretsAPI(t, seeded(short))
		api.afterGet = bump
		w, err := Default(rc).Put("alice", delegatedFor(t, time.Hour))
		require.Error(t, err)
		assert.Equal(t, 409, w.StatusCode)
		assert.Greater(t, gets(api), 1)
	})
	t.Run("a longer certificate landing in between is kept", func(t *testing.T) {
		api, rc := newSecretsAPI(t, seeded(short))
		longer := certValid(t, "alice", []string{"devs"}, time.Now().Add(-time.Minute), time.Now().Add(3*time.Hour))
		n := 0
		api.afterGet = func(a *secretsAPI) {
			if n++; n == 1 {
				s := a.stored[aliceDelegated]
				s.Data = map[string][]byte{ClientCertLabel: []byte(longer)}
				s.ResourceVersion = "2"
				a.stored[aliceDelegated] = s
			}
		}
		w, err := Default(rc).Put("alice", delegatedFor(t, time.Hour))
		require.NoError(t, err)
		assert.Equal(t, "kept", w.Verb)
		assert.Equal(t, notAfterOf(t, api.stored[aliceDelegated]), w.NotAfter)
	})
	t.Run("another's Secret landing in between is refused", func(t *testing.T) {
		api, rc := newSecretsAPI(t, seeded(short))
		n := 0
		api.afterGet = func(a *secretsAPI) {
			if n++; n == 1 {
				s := a.stored[aliceDelegated]
				s.Annotations = map[string]string{UsernameAnnotation: "bob", endpoints.ActorAnnotation: "dispatcher"}
				s.ResourceVersion = "2"
				a.stored[aliceDelegated] = s
			}
		}
		_, err := Default(rc).Put("alice", delegatedFor(t, time.Hour))
		require.ErrorIs(t, err, ErrHeldByAnother)
	})
}

// authn#321: the version of the stored credential the caller found unusable is
// replaced however long it lasts. Any other version, written since by another
// exchange, is judged as always.
func TestPutDelegatedReplacesAnUnusableVersion(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	long := certValid(t, "alice", []string{"devs"}, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	at := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	for name, tc := range map[string]struct {
		unusable *SecretVersion
		verb     string
	}{
		"that version":    {&SecretVersion{UID: "uid-seed", ResourceVersion: "1"}, "update"},
		"an earlier one":  {&SecretVersion{UID: "uid-seed", ResourceVersion: "0"}, VerbKept},
		"another Secret":  {&SecretVersion{UID: "uid-other", ResourceVersion: "1"}, VerbKept},
		"none was judged": {nil, VerbKept},
	} {
		t.Run(name, func(t *testing.T) {
			sec := seeded(long)
			sec.Annotations[IssuedAtAnnotation] = at.Format(time.RFC3339)
			api, rc := newSecretsAPI(t, sec)
			nfo := delegatedFor(t, 10*time.Minute)
			nfo.Unusable = tc.unusable
			w, err := Default(rc).Put("alice", nfo)
			require.NoError(t, err)
			assert.Equal(t, tc.verb, w.Verb)
			assert.Equal(t, w.NotAfter, notAfterOf(t, api.stored[aliceDelegated]))
			if tc.verb == VerbKept {
				assert.True(t, at.Equal(w.IssuedAt), "the kept credential's own issue time")
			} else {
				assert.True(t, w.IssuedAt.IsZero())
			}
		})
	}
}
