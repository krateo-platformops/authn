package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

// delegatedAs is userAs with the delegated marker, as the route builds it.
func delegatedAs(name, issuer, id string, groups ...string) userinfo.Info {
	return userinfo.NewDelegatedUser(userAs(name, issuer, id, groups...))
}

// readBack is sec as a reader gets it: what was sent as StringData is Data.
func readBack(sec *corev1.Secret) *corev1.Secret {
	out := sec.DeepCopy()
	if out.Data == nil {
		out.Data = map[string][]byte{}
	}
	for k, v := range sec.StringData {
		out.Data[k] = []byte(v)
	}
	out.StringData = nil
	return out
}

func legacyGenerator(t *testing.T, rc *rest.Config) *kubeconfigGenerator {
	t.Helper()
	cli, _ := fakeSigner(t)
	gen := NewGenerator(rc, CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
		Log(zerolog.Nop()), Lookup(&namesLookup{})).(*kubeconfigGenerator)
	gen.csrClient = cli
	return gen
}

// authn#167, end to end through the signer and the store: the delegated
// credential is a certificate for exactly the token's username and groups,
// in the Secret named for the person and the actor, which the reader's check
// (endpoints.CheckDelegatedCredential) finds held. Its lifetime is the
// token's, at least the CSR API's minimum, and the session Secret is never
// written.
func TestGenerateDelegated(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, tc := range []struct {
		name string
		gen  func(*testing.T, *rest.Config) *kubeconfigGenerator
	}{
		{"legacy naming", legacyGenerator},
		{"exact naming", func(t *testing.T, rc *rest.Config) *kubeconfigGenerator { return exactGenerator(t, rc, nil) }},
	} {
		for _, ttl := range []struct {
			asked, granted time.Duration
		}{
			{15 * time.Minute, 15 * time.Minute},
			{2 * time.Minute, MinCertDuration},
		} {
			t.Run(tc.name+"/"+ttl.asked.String(), func(t *testing.T) {
				api, rc := newStoreAPI(t, nil)
				before := time.Now()
				issued, err := tc.gen(t, rc).GenerateDelegated(storage.StrategyOIDC,
					delegatedAs("alice", "kc", "a", "devs", "ops"), "dispatcher", "claim-a", ttl.asked)
				require.NoError(t, err)

				name := endpoints.DelegatedSecretName("alice", "dispatcher", []string{"devs", "ops", userinfo.DelegatedGroup})
				assert.Equal(t, name, issued.Secret.Name)
				assert.Nil(t, issued.Kubeconfig)
				assert.Equal(t, []string{"POST " + name}, api.written, "only the delegated Secret")
				assert.WithinDuration(t, before.Add(ttl.granted), issued.NotAfter, 5*time.Second)

				sec := readBack(api.stored[name])
				assert.Equal(t, endpoints.DelegatedCredentialHeld,
					endpoints.CheckDelegatedCredential(sec, "alice", "dispatcher", []string{"devs", "ops", userinfo.DelegatedGroup}, time.Now()))
				assert.Equal(t, "claim-a", sec.Annotations[storage.ClaimAnnotation])
				assert.Equal(t, "oidc", sec.Annotations[storage.StrategyAnnotation])
				assert.Empty(t, sec.Labels)
			})
		}
	}
}

// authn#181: an exchange never shortens the credential. A short-lived one
// after a long one writes nothing and returns the stored certificate's
// NotAfter, which bounds the token; a longer one replaces it.
func TestGenerateDelegatedNeverShortens(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	gen := legacyGenerator(t, rc)
	issue := func(ttl time.Duration) Issued {
		t.Helper()
		issued, err := gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "a", "devs"), "dispatcher", "claim-a", ttl)
		require.NoError(t, err)
		return issued
	}
	name := storage.DelegatedSecretName("alice", "dispatcher", []string{"devs", userinfo.DelegatedGroup})

	long := issue(30 * time.Minute)
	assert.Equal(t, "create", long.Secret.Verb)
	short := issue(MinCertDuration)
	assert.Equal(t, "kept", short.Secret.Verb)
	assert.Equal(t, name, short.Secret.Name)
	assert.Equal(t, long.NotAfter, short.NotAfter, "the token is bounded by the certificate a reader will load")
	assert.NotContains(t, api.written, "PUT "+name, "the short exchange wrote nothing")

	longer := issue(time.Hour)
	assert.Equal(t, "update", longer.Secret.Verb)
	assert.True(t, longer.NotAfter.After(long.NotAfter))
	assert.Contains(t, api.written, "PUT "+name)
}

// Nothing is minted for a delegated credential that couldn't be the token's:
// a reserved group is refused, never dropped, and an actor is required.
func TestGenerateDelegatedRefusesBeforeMinting(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	gen := legacyGenerator(t, rc)

	issued, err := gen.GenerateDelegated(storage.StrategyOIDC, userAs("alice", "kc", "a", "devs", "krateo:loa:2"), "dispatcher", "c", time.Minute)
	require.Error(t, err)
	require.ErrorContains(t, err, userinfo.ReservedGroupPrefix, "refused for the level, not for another reason")
	assert.Equal(t, storage.DelegatedSecretName("alice", "dispatcher", []string{"devs"}), issued.Secret.Name, "the Secret it would have written")

	// The same with everything else right (the delegated marker, once), for every
	// level: an admission policy that demands a level admits whoever carries its
	// group, so no delegated credential may ever be issued with one. The delegation
	// strips it first (withoutReserved). Here both ways an identity can be built:
	// by userinfo's constructor, which drops the level (a dropped group is
	// refused), and as the delegation builds it, from the groups as they are
	// (checkGroups refuses it).
	for _, level := range []string{"krateo:loa:1", "krateo:loa:2", "krateo:loa:3"} {
		for name, user := range map[string]userinfo.Info{
			"constructed": userAs("alice", "kc", "a", "devs", level, userinfo.DelegatedGroup),
			"as they are": &userinfo.DefaultUser{Name: "alice", Groups: []string{"devs", level, userinfo.DelegatedGroup}},
		} {
			_, err := gen.GenerateDelegated(storage.StrategyOIDC, user, "dispatcher", "c", time.Minute)
			require.ErrorContains(t, err, userinfo.ReservedGroupPrefix, "%s, %s", level, name)
		}
	}
	_, err = gen.GenerateDelegated(storage.StrategyOIDC, userAs("alice", "kc", "a", "devs"), "", "c", time.Minute)
	require.Error(t, err)
	assert.Equal(t, status.CauseIssuanceFailed, causeOf(err))
	assert.Empty(t, api.written)
}

// CheckDelegated refuses what GenerateDelegated refuses, with the same cause,
// and neither asks the signer nor touches the store.
func TestCheckDelegatedMintsNothing(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	names, err := NewGroupNames([]string{"viewers"}, false)
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		user  userinfo.Info
		actor string
		cause status.CauseType // "": it goes through
	}{
		"a person":                          {delegatedAs("alice", "kc", "a", "devs"), "dispatcher", ""},
		"no actor":                          {delegatedAs("alice", "kc", "a", "devs"), "", status.CauseIssuanceFailed},
		"no delegated marker":               {userAs("alice", "kc", "a", "devs"), "dispatcher", status.CauseIssuanceFailed},
		"a level":                           {&userinfo.DefaultUser{Name: "alice", Groups: []string{"krateo:loa:2", userinfo.DelegatedGroup}}, "dispatcher", status.CauseIssuanceFailed},
		"a person's marker":                 {&userinfo.DefaultUser{Name: "alice", Groups: []string{userinfo.HumanGroup, userinfo.DelegatedGroup}}, "dispatcher", status.CauseIssuanceFailed},
		"a platform group":                  {delegatedAs("alice", "kc", "a", "krateo:pam:ops"), "dispatcher", status.CauseReservedGroupNotAllowed},
		"a group the installation reserved": {delegatedAs("alice", "kc", "a", "viewers"), "dispatcher", status.CauseGroupNameNotAllowed},
		"a reserved username":               {delegatedAs("krateo:delegated:p:ns", "kc", "a", "devs"), "dispatcher", status.CauseReservedGroupNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			api, rc := newStoreAPI(t, nil)
			gen := legacyGenerator(t, rc)
			gen.groupNames = names
			signer := gen.csrClient
			gen.csrClient = nil // asking the signer would fail
			err := gen.CheckDelegated(storage.StrategyOIDC, tc.user, tc.actor)
			assert.Empty(t, api.written)
			gen.csrClient = signer
			_, minting := gen.GenerateDelegated(storage.StrategyOIDC, tc.user, tc.actor, "c", time.Minute)
			if tc.cause == "" {
				require.NoError(t, err)
				require.NoError(t, minting)
				return
			}
			require.Error(t, err)
			require.Error(t, minting)
			assert.Equal(t, minting.Error(), err.Error())
			assert.Equal(t, tc.cause, causeOf(err))
			assert.Equal(t, tc.cause, causeOf(minting))
			assert.Equal(t, RefusalOf(minting), RefusalOf(err))
		})
	}
}

func causeOf(err error) status.CauseType {
	var c status.CauseError
	if errors.As(err, &c) {
		return c.Cause
	}
	return ""
}

// SessionIdentity reads the identity an authn token's session credential
// records, by the guard's own reading of the username's Secrets.
func TestSessionIdentity(t *testing.T) {
	signedIn := ownedBy(t, "alice-clientconfig", "alice", map[string]string{
		storage.StrategyAnnotation: "ldap", storage.ClaimAnnotation: "claim-a"})
	unclaimed := ownedBy(t, "alice-clientconfig", "alice", map[string]string{storage.StrategyAnnotation: "basic"})
	noStrategy := ownedBy(t, "alice-clientconfig", "alice", map[string]string{storage.ClaimAnnotation: "claim-a"})
	bobs := ownedBy(t, "alice-clientconfig", "bob", map[string]string{
		storage.StrategyAnnotation: "ldap", storage.ClaimAnnotation: "claim-b"})

	for _, tc := range []struct {
		name     string
		username string
		lookup   *namesLookup
		strategy storage.Strategy
		claim    string
		refusal  Refusal
		cause    status.CauseType
	}{
		{"signed in", "alice", &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": signedIn}}, "ldap", "claim-a", "", ""},
		{"no claim", "alice", &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": unclaimed}}, "basic", "", "", ""},
		{"never signed in", "alice", &namesLookup{}, "", "", RefusalNotSignedIn, status.CauseSubjectNotSignedIn},
		{"no strategy", "alice", &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": noStrategy}}, "", "", RefusalHeldLegacy, status.CauseUsernameUnavailable},
		{"another's Secret", "alice", &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": bobs}}, "", "", RefusalClaimed, status.CauseUsernameUnavailable},
		{"no username", "", &namesLookup{}, "", "", RefusalNameMissing, status.CauseUsernameUnavailable},
		{"unreadable", "alice", &namesLookup{err: errors.New("down")}, "", "", "", status.CauseIssuanceFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			strategy, claim, err := SessionIdentity(t.Context(), tc.lookup, exact, zerolog.Nop(), tc.username)
			if tc.cause == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.strategy, strategy)
				assert.Equal(t, tc.claim, claim)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tc.refusal, RefusalOf(err))
			assert.Equal(t, tc.cause, causeOf(err))
		})
	}

	_, _, err := SessionIdentity(t.Context(), nil, exact, zerolog.Nop(), "alice")
	assert.Equal(t, status.CauseIssuanceFailed, causeOf(err))
}

// An agent's exchange needs the person's session Secret to exist, not its
// certificate to be valid (authn#167): authn never deletes a session Secret,
// and an expired session certificate is exactly what the delegated
// credential replaces for the agent. Both the authn-token and the identity
// provider paths admit one whose certificate expired a day ago.
func TestAnExchangeAdmitsAnExpiredSessionCertificate(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "alice"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	expired := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig", Annotations: map[string]string{
		storage.StrategyAnnotation: "oidc", storage.ClaimAnnotation: claims(storage.StrategyOIDC, "a")}},
		Data: map[string][]byte{storage.ClientCertLabel: []byte(base64.StdEncoding.EncodeToString(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))}}
	lookup := &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": expired}}

	strategy, claim, err := SessionIdentity(t.Context(), lookup, exact, zerolog.Nop(), "alice")
	require.NoError(t, err)
	assert.Equal(t, storage.StrategyOIDC, strategy)
	assert.Equal(t, claims(storage.StrategyOIDC, "a"), claim)

	got, err := VouchForExchange(t.Context(), lookup, exact, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, userAs("alice", "kc", "a"))
	require.NoError(t, err)
	assert.Equal(t, claims(storage.StrategyOIDC, "a"), got)
}

// A delegated credential carries the delegated marker once, in its
// certificate: the reader's check finds it held against the token's groups
// with the marker, and no other credential may carry it.
func TestDelegatedMarkerIsInTheCertificateOnce(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	gen := legacyGenerator(t, rc)

	issued, err := gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "a", "devs"), "dispatcher", "claim-a", 15*time.Minute)
	require.NoError(t, err)
	sec := readBack(api.stored[issued.Secret.Name])
	assert.Equal(t, endpoints.DelegatedCredentialHeld,
		endpoints.CheckDelegatedCredential(sec, "alice", "dispatcher", []string{"devs", userinfo.DelegatedGroup}, time.Now()))
	assert.Equal(t, endpoints.DelegatedCredentialMismatch,
		endpoints.CheckDelegatedCredential(sec, "alice", "dispatcher", []string{"devs"}, time.Now()), "a token without the marker is no match")
	assert.Equal(t, "devs\n"+userinfo.DelegatedGroup, sec.Annotations[storage.GroupsAnnotation])
}

// checkGroups: the marker is a delegated credential's alone, and every
// delegated credential carries it once.
func TestCheckGroupsDelegatedMarker(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	_, rc := newStoreAPI(t, nil)
	gen := legacyGenerator(t, rc)
	log := zerolog.Nop()
	marked := func(groups ...string) userinfo.Info {
		u := userAs("alice", "kc", "a")
		u.Groups = groups
		return u
	}
	for _, tc := range []struct {
		name     string
		strategy storage.Strategy
		kind     groupsKind
		user     userinfo.Info
		ok       bool
	}{
		{"delegated, once", storage.StrategyOIDC, groupsDelegated, marked("devs", userinfo.DelegatedGroup), true},
		{"a service's delegated, once", storage.StrategyServiceAccount, groupsDelegated, marked(userinfo.DelegatedGroup), true},
		{"an oidc sign-in", storage.StrategyOIDC, groupsSession, marked("devs", userinfo.DelegatedGroup), false},
		{"a basic sign-in", storage.StrategyBasic, groupsSession, marked("devs", userinfo.DelegatedGroup), false},
		{"a ServiceAccount sign-in", storage.StrategyServiceAccount, groupsSession, marked(userinfo.DelegatedGroup), false},
		{"a step-up", storage.StrategyOIDC, groupsStepUp, marked("krateo:loa:2", userinfo.DelegatedGroup), false},
		{"a person's sign-in is clean", storage.StrategyOIDC, groupsSession, marked("devs", userinfo.HumanGroup), true},
		{"a delegated credential with the person's marker", storage.StrategyOIDC, groupsDelegated, marked(userinfo.DelegatedGroup, userinfo.HumanGroup), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := gen.checkGroups(tc.strategy, tc.user, tc.kind, log)
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

// The marker is authn's: groups.reserved, requireFullPath and the other
// group rules never count it, on a delegated credential.
func TestDelegatedMarkerIsExemptFromGroupNames(t *testing.T) {
	names, err := NewGroupNames([]string{userinfo.DelegatedGroup, "krateo:principal:"}, true)
	require.NoError(t, err)
	user := delegatedAs("alice", "kc", "a", "/devs")
	assert.NoError(t, names.check(storage.StrategyOIDC, user))
	// And a source's own copy never reaches the check: it is dropped.
	assert.Equal(t, []string{"/devs"}, userAs("alice", "kc", "a", "/devs", userinfo.DelegatedGroup).GetGroups())
}

// The credential issued before the marker existed stays what it was, and the
// marked one is another Secret: a token with the marker never meets a
// certificate without it (the name hashes the groups, so the sets differ), and
// an old token still meets its own.
func TestDelegatedMarkerUpgradeNeverMeetsAnOldCertificate(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	gen := legacyGenerator(t, rc)
	log := zerolog.Nop()

	// Before the upgrade: a credential for alice with groups [devs], through
	// the actor, valid for a long time (it would be "kept" under its name).
	_, _, _, written, err := gen.issue(storage.StrategyOIDC, userAs("alice", "kc", "a", "devs"), time.Hour, false, "dispatcher", IssueOptions{}, "claim-a", log)
	require.NoError(t, err)
	oldName := written.Name
	require.Equal(t, storage.DelegatedSecretName("alice", "dispatcher", []string{"devs"}), oldName)
	oldSecret := readBack(api.stored[oldName])
	api.written = nil

	// After: the exchange of the same person through the same actor, shorter.
	issued, err := gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "a", "devs"), "dispatcher", "claim-a", 5*time.Minute)
	require.NoError(t, err)
	assert.NotEqual(t, oldName, issued.Secret.Name, "the marker is a group: the name hashes it")
	assert.Equal(t, "create", issued.Secret.Verb, "neither kept nor updated: the old Secret is not met")
	assert.Equal(t, []string{"POST " + issued.Secret.Name}, api.written, "the old Secret is not written")
	assert.Equal(t, oldSecret.Data, readBack(api.stored[oldName]).Data)
	assert.WithinDuration(t, time.Now().Add(MinCertDuration), issued.NotAfter, 10*time.Second, "its own certificate, not the old one's")

	newGroups := []string{"devs", userinfo.DelegatedGroup}
	assert.Equal(t, issued.Secret.Name, endpoints.DelegatedSecretName("alice", "dispatcher", newGroups), "the reader computes the same name")
	assert.Equal(t, endpoints.DelegatedCredentialHeld,
		endpoints.CheckDelegatedCredential(readBack(api.stored[issued.Secret.Name]), "alice", "dispatcher", newGroups, time.Now()))
	assert.Equal(t, endpoints.DelegatedCredentialHeld,
		endpoints.CheckDelegatedCredential(oldSecret, "alice", "dispatcher", []string{"devs"}, time.Now()), "a token from before the upgrade meets its own credential")
	// The one pairing that would be refused is never made: the reader looks
	// the Secret up by the token's own groups.
	assert.Equal(t, endpoints.DelegatedCredentialMismatch,
		endpoints.CheckDelegatedCredential(oldSecret, "alice", "dispatcher", newGroups, time.Now()))
}

// Every delegated credential carries the marker once: one without it, or with
// it twice, is refused before anything is minted, so the token's groups and
// the certificate's never differ.
func TestGenerateDelegatedRequiresTheMarkerOnce(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	gen := legacyGenerator(t, rc)
	twice := userAs("alice", "kc", "a", "devs")
	twice.Groups = []string{"devs", userinfo.DelegatedGroup, userinfo.DelegatedGroup}
	for name, u := range map[string]userinfo.Info{"none": userAs("alice", "kc", "a", "devs"), "twice": twice} {
		_, err := gen.GenerateDelegated(storage.StrategyOIDC, u, "dispatcher", "claim-a", time.Minute)
		require.Error(t, err, name)
		assert.Equal(t, status.CauseIssuanceFailed, causeOf(err), name)
	}
	assert.Empty(t, api.written)
}
