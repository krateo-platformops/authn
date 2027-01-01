package storage

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// credentialFor is a certificate for cn with groups and its key, as a Secret
// stores them.
func credentialFor(t *testing.T, cn string, groups []string, notBefore, notAfter time.Time) (crt, key []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn, Organization: groups},
		NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	b64 := func(kind string, der []byte) []byte {
		return []byte(base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})))
	}
	return b64("CERTIFICATE", der), b64("PRIVATE KEY", keyDER)
}

// signedIn is the Secret name of a person who signed in an hour before t0 and
// whose credential lasts left from t0. nfoFor with the groups devs and ops, at
// t0, would be issued the same.
func signedIn(t *testing.T, name, username string, left time.Duration) corev1.Secret {
	t.Helper()
	sec := sessionSecret(t, name, username, claimC)
	sec.Annotations[UsernameAnnotation] = username
	sec.Annotations[IssuedAtAnnotation] = t0.Add(-time.Hour).Format(time.RFC3339)
	crt, key := credentialFor(t, username, []string{"ops", "devs"}, t0.Add(-65*time.Minute), t0.Add(left))
	sec.Data = map[string][]byte{ClientCertLabel: crt, ClientKeyLabel: key,
		CALabel: []byte("ca"), ServerUrlLabel: []byte("s"), ProxyUrlLabel: nil}
	return sec
}

const aliceSession = "alice-clientconfig"

// A sign-in says what had become of the credential it replaces.
func TestPutSaysWhatBecameOfThePreviousCredential(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	clockAt(t, t0)
	at := func(d time.Duration) string { return t0.Add(d).Format(time.RFC3339) }
	set := func(k, v string) func(*corev1.Secret) {
		return func(s *corev1.Secret) { s.Annotations[k] = v }
	}
	data := func(k, v string) func(*corev1.Secret) {
		return func(s *corev1.Secret) { s.Data[k] = []byte(v) }
	}
	for name, tc := range map[string]struct {
		left   time.Duration // 0: two hours
		change func(*corev1.Secret)
		want   PreviousState
		// refused: with exact naming the write refuses such a Secret.
		refused bool
	}{
		"the same":          {want: PreviousValid},
		"a second left":     {left: time.Second, want: PreviousValid},
		"expired":           {left: -time.Minute, want: PreviousEnded},
		"expired, no issue": {left: -time.Minute, change: func(s *corev1.Secret) { delete(s.Annotations, IssuedAtAnnotation) }, want: PreviousEnded},
		"ends now": {change: func(s *corev1.Secret) {
			s.Data[ClientCertLabel], s.Data[ClientKeyLabel] = credentialFor(t, "alice", []string{"devs", "ops"}, t0.Add(-time.Hour), t0)
		}, want: PreviousEnded},
		"stripped": {change: func(s *corev1.Secret) { *s = *StripCredential(s, t0) }, want: PreviousEnded},
		"marked as stripped, with its credential": {change: set(CredentialStrippedAtAnnotation, at(-time.Minute)), want: PreviousEnded},

		"ended after it was issued": {change: set(endpoints.ValidAfterAnnotation, at(-time.Hour+time.Second)), want: PreviousEnded},
		"ended when it was issued":  {change: set(endpoints.ValidAfterAnnotation, at(-time.Hour)), want: PreviousValid},
		// Between the certificate's NotBefore and its issue.
		"ended before it was issued": {change: set(endpoints.ValidAfterAnnotation, at(-62*time.Minute)), want: PreviousValid},

		"other groups": {change: func(s *corev1.Secret) {
			s.Data[ClientCertLabel], s.Data[ClientKeyLabel] = credentialFor(t, "alice", []string{"devs"}, t0.Add(-time.Hour), t0.Add(time.Hour))
		}, want: PreviousChanged},
		"another username": {change: func(s *corev1.Secret) {
			s.Data[ClientCertLabel], s.Data[ClientKeyLabel] = credentialFor(t, "al.ice", []string{"devs", "ops"}, t0.Add(-time.Hour), t0.Add(time.Hour))
		}, want: PreviousChanged, refused: true},
		"another strategy":       {change: set(StrategyAnnotation, "ldap"), want: PreviousChanged},
		"no claim":               {change: func(s *corev1.Secret) { delete(s.Annotations, ClaimAnnotation) }, want: PreviousChanged},
		"the claim spaced":       {change: set(ClaimAnnotation, `["oidc", "t", "c"]`), want: PreviousValid},
		"another CA":             {change: data(CALabel, "ca2"), want: PreviousChanged},
		"another server":         {change: data(ServerUrlLabel, "s2"), want: PreviousChanged},
		"another proxy":          {change: data(ProxyUrlLabel, "p"), want: PreviousChanged},
		"expired, other server":  {left: -time.Minute, change: data(ServerUrlLabel, "s2"), want: PreviousEnded},
		"no time of issue":       {change: func(s *corev1.Secret) { delete(s.Annotations, IssuedAtAnnotation) }, want: PreviousUnknown},
		"time of issue unclear":  {change: set(IssuedAtAnnotation, "soon"), want: PreviousUnknown},
		"certificate unreadable": {change: data(ClientCertLabel, "x"), want: PreviousUnknown, refused: true},
		"no credential, no mark": {change: func(s *corev1.Secret) { s.Data = nil }, want: PreviousUnknown},
		"another key": {change: func(s *corev1.Secret) {
			_, s.Data[ClientKeyLabel] = credentialFor(t, "alice", nil, t0, t0.Add(time.Hour))
		}, want: PreviousUnknown},
		"not valid yet": {change: func(s *corev1.Secret) {
			s.Data[ClientCertLabel], s.Data[ClientKeyLabel] = credentialFor(t, "alice", []string{"devs", "ops"}, t0.Add(time.Minute), t0.Add(time.Hour))
		}, want: PreviousUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			left := tc.left
			if left == 0 {
				left = 2 * time.Hour
			}
			sec := signedIn(t, aliceSession, "alice", left)
			if tc.change != nil {
				tc.change(&sec)
			}
			for _, naming := range []Naming{{}, exactNaming} {
				api, rc := newSecretsAPI(t, sec)
				w, err := NewStore(rc, naming).Put("alice", nfoFor(t, StrategyOIDC, "alice", claimC, "devs", "ops"))
				if tc.refused && naming.Exact {
					require.ErrorIs(t, err, ErrClaimedByAnother)
					assert.Zero(t, w.Previous)
					continue
				}
				require.NoError(t, err)
				want := Previous{State: tc.want}
				if tc.want == PreviousValid {
					want.Left = left
				}
				assert.Equal(t, want, w.Previous)
				assert.Equal(t, []string{"POST " + aliceSession, "GET " + aliceSession, "PUT " + aliceSession}, api.requests, "no other call")
			}
		})
	}
}

// The order of the groups and a repeated one say nothing.
func TestThePreviousCredentialsGroupsAreASet(t *testing.T) {
	clockAt(t, t0)
	sec := signedIn(t, aliceSession, "alice", time.Hour)
	nfo := nfoFor(t, StrategyOIDC, "alice", claimC)
	for _, groups := range [][]string{{"devs", "ops"}, {"ops", "devs"}, {"ops", "devs", "ops"}} {
		assert.Equal(t, PreviousValid, previousCredential(&sec, nil, "alice", "", groups, nfo).State, "%v", groups)
	}
	for _, groups := range [][]string{nil, {"devs"}, {"devs", "ops", "sre"}} {
		assert.Equal(t, PreviousChanged, previousCredential(&sec, nil, "alice", "", groups, nfo).State, "%v", groups)
	}
}

// A person who has never signed in had none, also when their name was reserved.
func TestPutSaysThereWasNoPreviousCredential(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	clockAt(t, t0)
	blocked := reservation(aliceSession, "alice", claimC)
	blocked.Annotations[BlockedAnnotation] = t0.Format(time.RFC3339)
	for name, existing := range map[string][]corev1.Secret{
		"no Secret":             nil,
		"a reservation":         {reservation(aliceSession, "alice", claimC)},
		"a blocked reservation": {blocked},
	} {
		_, rc := newSecretsAPI(t, existing...)
		w, err := NewStore(rc, exactNaming).Put("alice", nfoFor(t, StrategyOIDC, "alice", claimC, "devs", "ops"))
		require.NoError(t, err, name)
		assert.Equal(t, Previous{State: PreviousNone}, w.Previous, name)
	}
}

// With exact naming the previous credential can be under the person's legacy
// name, until the first sign-in under the exact one. It is the Secret the write
// reads for the limits anyway.
func TestPutFindsThePreviousCredentialUnderTheLegacyName(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	clockAt(t, t0)
	const legacy, exact = "johndoe-clientconfig", "john.doe-clientconfig"
	create := []string{"GET " + legacy, "POST " + exact}
	update := append(create[:2:2], "GET "+exact, "GET "+legacy, "PUT "+exact)
	expired := signedIn(t, exact, userX, -time.Minute)
	endedOnce := signedIn(t, legacy, userX, time.Hour)
	endedOnce.Annotations[endpoints.ValidAfterAnnotation] = t0.Add(-time.Minute).Format(time.RFC3339)
	for name, tc := range map[string]struct {
		existing []corev1.Secret
		want     Previous
		requests []string
	}{
		"only there":              {[]corev1.Secret{signedIn(t, legacy, userX, time.Hour)}, Previous{PreviousValid, time.Hour}, create},
		"another person's":        {[]corev1.Secret{signedIn(t, legacy, userY, time.Hour)}, Previous{State: PreviousNone}, create},
		"the exact is reserved":   {[]corev1.Secret{signedIn(t, legacy, userX, time.Hour), reservation(exact, userX, claimC)}, Previous{PreviousValid, time.Hour}, update},
		"the exact one is newer":  {[]corev1.Secret{signedIn(t, legacy, userX, time.Hour), expired}, Previous{State: PreviousEnded}, update},
		"the limit is only there": {[]corev1.Secret{endedOnce, signedIn(t, exact, userX, time.Hour)}, Previous{State: PreviousEnded}, update},
		"its limit, only there":   {[]corev1.Secret{endedOnce}, Previous{State: PreviousEnded}, create},
	} {
		t.Run(name, func(t *testing.T) {
			api, rc := newSecretsAPI(t, tc.existing...)
			w, err := NewStore(rc, exactNaming).Put(userX, nfoFor(t, StrategyOIDC, userX, claimC, "devs", "ops"))
			require.NoError(t, err)
			assert.Equal(t, tc.want, w.Previous)
			assert.Equal(t, tc.requests, api.requests, "no other call")
		})
	}
}

// After a conflict the Secret is read again, and what counts is the version the
// write replaced.
func TestThePreviousCredentialIsTheOneReplaced(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	clockAt(t, t0)
	api, rc := newSecretsAPI(t, signedIn(t, aliceSession, "alice", time.Hour))
	once := false
	api.afterGet = func(a *secretsAPI) {
		if once {
			return
		}
		once = true
		sec := a.stored[aliceSession]
		a.stored[aliceSession] = *StripCredential(&sec, t0)
		bumpVersion(a, aliceSession)
	}
	w, err := Default(rc).Put("alice", nfoFor(t, StrategyOIDC, "alice", claimC, "devs", "ops"))
	require.NoError(t, err)
	assert.Equal(t, 2, countRequests(api, "PUT "+aliceSession), "control: there was a conflict")
	assert.Equal(t, Previous{State: PreviousEnded}, w.Previous)
}

// Nothing is said of a write that stored nothing, of a step-up, a delegated
// credential or a service identity.
func TestOnlyAPersonsSignInHasAPreviousCredential(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	clockAt(t, t0)
	put := func(name string, existing []corev1.Secret, change func(*AuthInfo)) (Written, error) {
		_, rc := newSecretsAPI(t, existing...)
		nfo := nfoFor(t, StrategyOIDC, "alice", claimC, "devs", "ops")
		change(nfo)
		w, err := Default(rc).Put("alice", nfo)
		assert.Zero(t, w.Previous, name)
		return w, err
	}
	session := signedIn(t, aliceSession, "alice", time.Hour)
	stepUp := signedIn(t, StepUpSecretName("alice"), "alice", time.Hour)

	for _, existing := range [][]corev1.Secret{{session}, {session, stepUp}} {
		_, err := put("step-up", existing, func(n *AuthInfo) { n.StepUp = true })
		require.NoError(t, err)
	}
	_, err := put("delegated", []corev1.Secret{session}, func(n *AuthInfo) { n.Actor = "dispatcher" })
	require.NoError(t, err)
	for _, strategy := range []Strategy{StrategyServiceAccount, StrategySelf} {
		for _, existing := range [][]corev1.Secret{nil, {session}} {
			_, err = put("service", existing, func(n *AuthInfo) { n.Strategy = strategy })
			require.NoError(t, err)
		}
	}

	_, err = put("another identity's", []corev1.Secret{session}, func(n *AuthInfo) { n.Claim = `["oidc","t","d"]` })
	require.ErrorIs(t, err, ErrClaimedByAnother)
	limitContention(t, 50*time.Millisecond)
	api, rc := newSecretsAPI(t, session)
	api.afterGet = func(a *secretsAPI) { bumpVersion(a, aliceSession) }
	w, err := Default(rc).Put("alice", nfoFor(t, StrategyOIDC, "alice", claimC, "devs", "ops"))
	require.Error(t, err)
	assert.Zero(t, w.Previous, "not stored")
}
