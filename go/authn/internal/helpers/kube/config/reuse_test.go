package config

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// apiLookup reads the Secrets the store writes, as the cluster's lookup does.
type apiLookup struct {
	*namesLookup
	api *storeAPI
	// fail is the error of reading a Secret, by name.
	fail map[string]error
}

func (l *apiLookup) Secret(_ context.Context, name string) (*corev1.Secret, error) {
	if err := l.fail[name]; err != nil {
		return nil, err
	}
	l.api.mu.Lock()
	defer l.api.mu.Unlock()
	return l.api.stored[name].DeepCopy(), nil
}

func (*apiLookup) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (l *apiLookup) SessionSecret(ctx context.Context, username string) (*corev1.Secret, error) {
	return l.Secret(ctx, storage.ClientConfigSecretName(username))
}

const aliceSession = "alice-clientconfig"

var delegatedGroups = []string{"devs", userinfo.DelegatedGroup}

// reuseFixture is a generator with alice's session Secret in its cluster.
type reuseFixture struct {
	api    *storeAPI
	lookup *apiLookup
	gen    *kubeconfigGenerator
	csrs   *[]string
	name   string
	// opts go with every ask.
	opts []IssueOption
}

func newReuseFixture(t *testing.T) *reuseFixture {
	t.Helper()
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, map[string]*corev1.Secret{aliceSession: {ObjectMeta: metav1.ObjectMeta{
		Name: aliceSession, Namespace: "krateo-system", Annotations: map[string]string{storage.UsernameAnnotation: "alice"}}}})
	gen := legacyGenerator(t, rc)
	lookup := &apiLookup{namesLookup: &namesLookup{}, api: api, fail: map[string]error{}}
	gen.lookup = lookup
	cli, csrs := fakeSigner(t)
	gen.csrClient = cli
	return &reuseFixture{api: api, lookup: lookup, gen: gen, csrs: csrs,
		name: storage.DelegatedSecretName("alice", "dispatcher", delegatedGroups)}
}

// ask is the credential of alice's token through dispatcher that lives ttl.
func (f *reuseFixture) ask(t *testing.T, ttl time.Duration) Issued {
	t.Helper()
	issued, err := f.gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "a", "devs"), "dispatcher", "claim-a", ttl, f.opts...)
	require.NoError(t, err)
	return issued
}

func (f *reuseFixture) stored() *corev1.Secret { return f.api.stored[f.name] }

// endedAt puts at as valid-after on alice's session.
func (f *reuseFixture) endedAt(at string) {
	f.api.stored[aliceSession].Annotations[endpoints.ValidAfterAnnotation] = at
}

// hold puts another certificate, with its key, in the stored credential.
func (f *reuseFixture) hold(t *testing.T, cn string, groups []string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn, Organization: groups},
		NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	b64 := func(kind string, der []byte) []byte {
		return []byte(base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})))
	}
	f.stored().Data[storage.ClientCertLabel] = b64("CERTIFICATE", der)
	f.stored().Data[storage.ClientKeyLabel] = b64("PRIVATE KEY", keyDER)
}

// authn#321: a second token the stored credential covers makes no
// CertificateSigningRequest and no write. It is compared with the token's life:
// a new certificate would end later than the stored one.
func TestTheStoredDelegatedCredentialIsUsedAgain(t *testing.T) {
	f := newReuseFixture(t)
	first := f.ask(t, 5*time.Minute)
	assert.False(t, first.Reused)
	require.Len(t, *f.csrs, 1)
	written := len(f.api.written)

	second := f.ask(t, 5*time.Minute)
	assert.Len(t, *f.csrs, 1, "no certificate was requested")
	assert.Len(t, f.api.written, written, "nothing was written")
	assert.True(t, second.Reused)
	assert.Equal(t, storage.VerbKept, second.Secret.Verb)
	assert.Equal(t, f.name, second.Secret.Name)
	assert.Equal(t, "krateo-system", second.Secret.Namespace)
	assert.Equal(t, first.NotAfter, second.NotAfter, "the token is bounded by the stored certificate")
	assert.Equal(t, storage.IssuedAtOf(f.stored()), second.Secret.IssuedAt)
	assert.False(t, second.Secret.IssuedAt.IsZero())
}

// What doesn't make it another credential, or an ended one.
func TestTheStoredDelegatedCredentialIsUsedAgainWhen(t *testing.T) {
	t.Run("the groups come in another order", func(t *testing.T) {
		f := newReuseFixture(t)
		for _, groups := range [][]string{
			{"operators", "devs", userinfo.DelegatedGroup},
			{userinfo.DelegatedGroup, "devs", "operators"},
		} {
			u := userAs("alice", "kc", "a")
			u.Groups = groups
			_, err := f.gen.GenerateDelegated(storage.StrategyOIDC, u, "dispatcher", "claim-a", 5*time.Minute)
			require.NoError(t, err)
		}
		assert.Len(t, *f.csrs, 1)
	})
	t.Run("the sign-in was ended before it was issued", func(t *testing.T) {
		f := newReuseFixture(t)
		f.ask(t, 5*time.Minute)
		f.endedAt(f.stored().Annotations[storage.IssuedAtAnnotation]) // not before: still good
		assert.True(t, f.ask(t, 5*time.Minute).Reused)
		assert.Len(t, *f.csrs, 1)
	})
	t.Run("the person has no claim", func(t *testing.T) {
		f := newReuseFixture(t)
		for range 2 {
			_, err := f.gen.GenerateDelegated(storage.StrategyBasic, delegatedAs("alice", "", "", "devs"), "dispatcher", "", 5*time.Minute)
			require.NoError(t, err)
		}
		assert.Len(t, *f.csrs, 1)
	})
}

// Every case in which a new certificate is issued. The stored one lives longer
// than the new one, so the write tells the two kinds apart: one no token may be
// served by is replaced, one that only differs stays, as before.
func TestANewDelegatedCertificateIsIssuedWhen(t *testing.T) {
	const replaced, left = "update", storage.VerbKept
	now := time.Now()
	in := func(d time.Duration) string { return now.Add(d).UTC().Format(time.RFC3339) }
	down := errors.New("down")
	for name, tc := range map[string]struct {
		change func(*testing.T, *reuseFixture)
		verb   string
	}{
		"it has expired": {func(t *testing.T, f *reuseFixture) {
			f.hold(t, "alice", delegatedGroups, now.Add(-time.Hour), now.Add(-time.Minute))
		}, replaced},
		"it isn't valid yet": {func(t *testing.T, f *reuseFixture) {
			f.hold(t, "alice", delegatedGroups, now.Add(time.Minute), now.Add(time.Hour))
		}, replaced},
		"its certificate is another person's": {func(t *testing.T, f *reuseFixture) {
			f.hold(t, "bob", delegatedGroups, now.Add(-time.Minute), now.Add(time.Hour))
		}, replaced},
		"its certificate has a group more": {func(t *testing.T, f *reuseFixture) {
			f.hold(t, "alice", append([]string{"admins"}, delegatedGroups...), now.Add(-time.Minute), now.Add(time.Hour))
		}, replaced},
		"its certificate lacks authn's marker": {func(t *testing.T, f *reuseFixture) {
			f.hold(t, "alice", []string{"devs"}, now.Add(-time.Minute), now.Add(time.Hour))
		}, replaced},
		"its key is another certificate's": {func(t *testing.T, f *reuseFixture) {
			cert := f.stored().Data[storage.ClientCertLabel]
			f.hold(t, "alice", delegatedGroups, now.Add(-time.Minute), now.Add(time.Hour))
			f.stored().Data[storage.ClientCertLabel] = cert
		}, replaced},
		"its key can't be read": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Data[storage.ClientKeyLabel] = []byte("not a key")
		}, replaced},
		"it has no key": {func(_ *testing.T, f *reuseFixture) { delete(f.stored().Data, storage.ClientKeyLabel) }, replaced},
		"its certificate can't be read": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Data[storage.ClientCertLabel] = []byte("not a certificate")
		}, replaced},
		"it was taken out": {func(_ *testing.T, f *reuseFixture) {
			f.api.stored[f.name] = storage.StripCredential(f.stored(), now)
		}, replaced},
		"it is marked as taken out": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Annotations[storage.CredentialStrippedAtAnnotation] = in(0)
		}, replaced},
		"it doesn't say when it was issued": {func(_ *testing.T, f *reuseFixture) {
			delete(f.stored().Annotations, storage.IssuedAtAnnotation)
		}, replaced},
		"its issue time can't be read": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Annotations[storage.IssuedAtAnnotation] = "yesterday"
		}, replaced},
		"the sign-in was ended since": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Annotations[storage.IssuedAtAnnotation] = in(-2 * time.Minute)
			f.endedAt(in(-time.Minute))
		}, replaced},
		"the sign-in's end can't be read": {func(_ *testing.T, f *reuseFixture) { f.endedAt("yesterday") }, replaced},

		"it says it was issued later than now": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Annotations[storage.IssuedAtAnnotation] = in(time.Hour)
		}, left},
		"it is another strategy's": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Annotations[storage.StrategyAnnotation] = "ldap"
		}, left},
		"its recorded groups are others": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Annotations[storage.GroupsAnnotation] = "devs"
		}, left},
		"it is another claim's": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Annotations[storage.ClaimAnnotation] = "claim-b"
		}, left},
		"it has no claim": {func(_ *testing.T, f *reuseFixture) {
			delete(f.stored().Annotations, storage.ClaimAnnotation)
		}, left},
		"the CA is another": {func(_ *testing.T, f *reuseFixture) { f.gen.caData = "another" }, left},
		"the server is another": {func(_ *testing.T, f *reuseFixture) {
			f.gen.kubernetesURL = "https://another.example"
		}, left},
		"it has a proxy": {func(_ *testing.T, f *reuseFixture) {
			f.stored().Data[storage.ProxyUrlLabel] = []byte("https://proxy.example")
		}, left},
		"it is being deleted": {func(_ *testing.T, f *reuseFixture) {
			at := metav1.NewTime(now)
			f.stored().DeletionTimestamp = &at
		}, left},
		"it can't be read":          {func(_ *testing.T, f *reuseFixture) { f.lookup.fail[f.name] = down }, left},
		"the session can't be read": {func(_ *testing.T, f *reuseFixture) { f.lookup.fail[aliceSession] = down }, left},
		"there is no session":       {func(_ *testing.T, f *reuseFixture) { delete(f.api.stored, aliceSession) }, left},
		"the session is someone else": {func(_ *testing.T, f *reuseFixture) {
			f.api.stored[aliceSession].Annotations[storage.UsernameAnnotation] = "bob"
		}, left},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReuseFixture(t)
			f.ask(t, 30*time.Minute)
			require.True(t, f.ask(t, 5*time.Minute).Reused, "control: nothing changed yet")
			require.Len(t, *f.csrs, 1)

			tc.change(t, f)
			issued := f.ask(t, 5*time.Minute)
			assert.Len(t, *f.csrs, 2, "a certificate was requested")
			assert.False(t, issued.Reused)
			assert.Equal(t, tc.verb, issued.Secret.Verb)
			if tc.verb == replaced {
				assert.Equal(t, endpoints.DelegatedCredentialHeld,
					endpoints.CheckDelegatedCredential(f.stored(), "alice", "dispatcher", delegatedGroups, time.Now()))
				assert.WithinDuration(t, time.Now().Add(MinCertDuration), issued.NotAfter, 10*time.Second, "the new one's expiry")
			}
		})
		// A token that may end with the stored credential skips none of it.
		t.Run(name+", for a token that may end with it", func(t *testing.T) {
			f := newReuseFixture(t)
			f.opts = []IssueOption{EndWithStored(5 * time.Minute)}
			f.ask(t, 30*time.Minute)
			require.True(t, f.ask(t, 45*time.Minute).Reused, "control: nothing changed yet")
			require.Len(t, *f.csrs, 1)

			tc.change(t, f)
			assert.False(t, f.ask(t, 45*time.Minute).Reused)
			assert.Len(t, *f.csrs, 2, "a certificate was requested")
		})
	}
}

// The stored certificate must last as long as the token, to the second.
func TestAStoredCertificateThatEndsBeforeTheTokenIsNotUsed(t *testing.T) {
	f := newReuseFixture(t)
	f.ask(t, 5*time.Minute) // a certificate of MinCertDuration
	assert.True(t, f.ask(t, MinCertDuration-5*time.Second).Reused)
	issued := f.ask(t, MinCertDuration+time.Second)
	assert.False(t, issued.Reused)
	assert.Equal(t, "update", issued.Secret.Verb)
	assert.Len(t, *f.csrs, 2)
}

// With EndWithStored, a stored certificate that ends before the token would is
// used when the time given there is left on it, or the whole token's life when
// that is less. A new one lasts as long as without it.
func TestAStoredCertificateTheTokenMayEndWith(t *testing.T) {
	const ttl = 15 * time.Minute
	for name, tc := range map[string]struct {
		least, left, ttl time.Duration
		reused           bool
	}{
		"just above":                             {5 * time.Minute, 5*time.Minute + 20*time.Second, ttl, true},
		"just below":                             {5 * time.Minute, 5*time.Minute - 2*time.Second, ttl, false},
		"it lasts as long as the token":          {5 * time.Minute, 20 * time.Minute, ttl, true},
		"a token shorter than that, covered":     {5 * time.Minute, 3 * time.Minute, 2 * time.Minute, true},
		"a token shorter than that, not covered": {5 * time.Minute, 3 * time.Minute, 4 * time.Minute, false},
		"off":                                    {0, 14 * time.Minute, ttl, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReuseFixture(t)
			f.opts = []IssueOption{EndWithStored(tc.least)}
			f.ask(t, tc.ttl)
			now := time.Now()
			end := now.Add(tc.left).Truncate(time.Second)
			f.hold(t, "alice", delegatedGroups, now.Add(-time.Minute), end)
			written := len(f.api.written)

			issued := f.ask(t, tc.ttl)
			assert.Equal(t, tc.reused, issued.Reused)
			if tc.reused {
				assert.True(t, issued.NotAfter.Equal(end), "the token's bound is the stored certificate's end: %s, not %s", end, issued.NotAfter)
				assert.Len(t, *f.csrs, 1)
				assert.Len(t, f.api.written, written, "nothing was written")
				return
			}
			assert.Len(t, *f.csrs, 2)
			assert.Equal(t, "update", issued.Secret.Verb)
			assert.WithinDuration(t, now.Add(max(tc.ttl, MinCertDuration)), issued.NotAfter, 10*time.Second, "as long as without it")
		})
	}
}

// Exchanges at the same moment, with too little left on the stored credential:
// each that finds it so asks for a certificate, and none of them shortens what
// another one stored, so every token is held to its end.
func TestExchangesAtTheSameTimeNeverShortenTheCredential(t *testing.T) {
	const ttl = 15 * time.Minute
	f := newReuseFixture(t)
	f.api.versioned = true
	f.opts = []IssueOption{EndWithStored(5 * time.Minute)}
	f.ask(t, ttl)
	now := time.Now()
	f.hold(t, "alice", delegatedGroups, now.Add(-time.Minute), now.Add(4*time.Minute))

	// Different lives, so that the order of the writes matters.
	const n = 6
	var issued [n]Issued
	var errs [n]error
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			issued[i], errs[i] = f.gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "a", "devs"),
				"dispatcher", "claim-a", ttl-time.Duration(i)*30*time.Second, f.opts...)
		})
	}
	close(start)
	wg.Wait()

	last, minted := f.stored(), 0
	crt, err := kube.ParseCertificateBase64(string(last.Data[storage.ClientCertLabel]))
	require.NoError(t, err)
	for i := range n {
		require.NoError(t, errs[i])
		assert.False(t, issued[i].NotAfter.After(crt.NotAfter), "exchange %d: its token could end after the credential", i)
		assert.True(t, issued[i].NotAfter.After(now.Add(5*time.Minute)), "exchange %d: more than the least is left", i)
		if !issued[i].Reused {
			minted++
		}
	}
	assert.GreaterOrEqual(t, minted, 1)
	assert.Len(t, *f.csrs, 1+minted, "one certificate for each that didn't use the stored one")
	assert.Equal(t, endpoints.DelegatedCredentialHeld, endpoints.CheckDelegatedCredential(last, "alice", "dispatcher", delegatedGroups, time.Now()))
}

// Another person, actor or set of groups is another credential.
func TestAnotherDelegatedIdentityGetsItsOwnCertificate(t *testing.T) {
	for name, tc := range map[string]struct {
		user  userinfo.Info
		actor string
	}{
		"person": {delegatedAs("bob", "kc", "a", "devs"), "dispatcher"},
		"actor":  {delegatedAs("alice", "kc", "a", "devs"), "ide-agent"},
		"groups": {delegatedAs("alice", "kc", "a", "devs", "ops"), "dispatcher"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReuseFixture(t)
			f.ask(t, 30*time.Minute)
			issued, err := f.gen.GenerateDelegated(storage.StrategyOIDC, tc.user, tc.actor, "claim-a", 5*time.Minute)
			require.NoError(t, err)
			assert.Equal(t, "create", issued.Secret.Verb)
			assert.Len(t, *f.csrs, 2)
		})
	}
}

// A Secret under the name that is another person's or actor's is never used,
// and never replaced.
func TestAnothersDelegatedSecretIsNeverUsed(t *testing.T) {
	for _, key := range []string{storage.UsernameAnnotation, endpoints.ActorAnnotation} {
		t.Run(key, func(t *testing.T) {
			f := newReuseFixture(t)
			f.ask(t, 30*time.Minute)
			f.stored().Annotations[key] = "another"
			issued, err := f.gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "a", "devs"), "dispatcher", "claim-a", 5*time.Minute)
			require.Error(t, err)
			assert.Equal(t, RefusalHeldLegacy, RefusalOf(err))
			assert.False(t, issued.Reused)
			assert.Equal(t, "another", f.stored().Annotations[key])
		})
	}
}

// authn's own checks run before the stored credential is looked at: a group the
// installation has reserved since is refused, however good that credential is.
func TestTheChecksRunBeforeTheStoredCredentialIsUsed(t *testing.T) {
	f := newReuseFixture(t)
	f.ask(t, 30*time.Minute)
	names, err := NewGroupNames([]string{"devs"}, false)
	require.NoError(t, err)
	f.gen.groupNames = names
	issued, err := f.gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "a", "devs"), "dispatcher", "claim-a", 5*time.Minute)
	require.Error(t, err)
	assert.False(t, issued.Reused)
	assert.Len(t, *f.csrs, 1)
}

// A namespace-scoped identity gets a new certificate at each grant, and so does
// a person whose session records no provable strategy.
func TestTheStoredCredentialIsNeverUsedFor(t *testing.T) {
	scoped := userinfo.ScopedUsername("policy", "team")
	for name, tc := range map[string]struct {
		strategy storage.Strategy
		username string
		groups   []string
		opts     []IssueOption
	}{
		"a namespace-scoped identity": {storage.StrategyServiceAccount, scoped, []string{"ns:team", userinfo.DelegatedGroup}, []IssueOption{ScopedDelegation("ns:team")}},
		"a namespace-scoped identity whose token may end with it": {storage.StrategyServiceAccount, scoped, []string{"ns:team", userinfo.DelegatedGroup},
			[]IssueOption{ScopedDelegation("ns:team"), EndWithStored(time.Minute)}},
		"an unknown strategy": {storage.StrategyUnknown, "alice", delegatedGroups, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReuseFixture(t)
			f.gen.reservedPrefixes = []string{"ns:"}
			session := storage.ClientConfigSecretName(tc.username)
			f.api.stored[session] = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: session,
				Annotations: map[string]string{storage.UsernameAnnotation: tc.username}}}
			own, err := ownSessionSecrets(t.Context(), f.lookup, f.gen.naming, tc.username)
			require.NoError(t, err)
			require.NotEmpty(t, own, "control: the lack of a session is not what decides")
			for range 2 {
				issued, err := f.gen.GenerateDelegated(tc.strategy, &userinfo.DefaultUser{Name: tc.username, Groups: tc.groups},
					"dispatcher", "", 5*time.Minute, tc.opts...)
				require.NoError(t, err)
				assert.False(t, issued.Reused)
			}
			assert.Len(t, *f.csrs, 2)
		})
	}
}

// One read of the person's Secrets says both whether the token counts and
// whether the older credential does.
func TestCheckTokenAndCredentialEnded(t *testing.T) {
	f := newReuseFixture(t)
	now := time.Now()
	f.endedAt(now.Add(-time.Minute).UTC().Format(time.RFC3339))
	for name, tc := range map[string]struct {
		iat, issuedAt       time.Time
		credential, refused bool
	}{
		"both good":            {now, now, false, false},
		"an older credential":  {now, now.Add(-time.Hour), true, false},
		"an older token":       {now.Add(-time.Hour), now, false, true},
		"both older":           {now.Add(-time.Hour), now.Add(-time.Hour), true, true},
		"no issue time":        {now, time.Time{}, true, false},
		"neither has any time": {time.Time{}, time.Time{}, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			ended, err := CheckTokenAndCredentialEnded(t.Context(), f.lookup, f.gen.naming, "alice", tc.iat, tc.issuedAt)
			assert.Equal(t, tc.credential, ended)
			if tc.refused {
				assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
			} else {
				assert.NoError(t, err)
			}
		})
	}
	f.lookup.fail[aliceSession] = errors.New("down")
	ended, err := CheckTokenAndCredentialEnded(t.Context(), f.lookup, f.gen.naming, "alice", now, now)
	require.Error(t, err)
	assert.False(t, ended)
	assert.Empty(t, RefusalOf(err))
}

// Exchanges run at the same time, and the first ones fill in where the cluster
// is: the race detector watches this one.
func TestClusterInfoIsFilledInByRequestsAtTheSameTime(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	gen := &kubeconfigGenerator{caData: "ca"}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			got, err := gen.clusterInfo()
			assert.NoError(t, err)
			assert.Equal(t, ClusterInfo{CertificateAuthorityData: "ca", Server: "https://10.0.0.1:443"}, got)
		})
	}
	wg.Wait()
}
