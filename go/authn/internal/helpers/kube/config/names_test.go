package config

import (
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// Which usernames an identity has, from every shape of Secret authn leaves
// behind.
func TestNamesOf(t *testing.T) {
	const ns = "krateo-system"
	mine, other := claims(storage.StrategyOIDC, "me"), claims(storage.StrategyOIDC, "you")
	// sec is a Secret as annotated; username "" records none.
	sec := func(name, username, strategy, claim string) *corev1.Secret {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Annotations: map[string]string{}}}
		for k, v := range map[string]string{storage.UsernameAnnotation: username, storage.StrategyAnnotation: strategy, storage.ClaimAnnotation: claim} {
			if v != "" {
				s.Annotations[k] = v
			}
		}
		return s
	}
	withCert := func(s *corev1.Secret, cn string) *corev1.Secret {
		s.Data = map[string][]byte{storage.ClientCertLabel: []byte(certFor(t, cn))}
		return s
	}
	reservation := sec("carol-clientconfig", "carol", "", mine)
	blockedReservation := sec("dave-clientconfig", "dave", "", mine)
	blockedReservation.Annotations[storage.BlockedAnnotation] = "2026-12-23T10:00:00Z"

	for _, tc := range []struct {
		name string
		secs []*corev1.Secret
		want IdentityNames
	}{
		{"none", []*corev1.Secret{sec("bob-clientconfig", "bob", "oidc", other)}, IdentityNames{Names: []IdentityName{}}},
		{"a session, a stripped one, a reservation and a blocked one", []*corev1.Secret{
			withCert(sec("zoe-clientconfig", "zoe", "oidc", mine), "zoe"), sec("alice-clientconfig", "alice", "oidc", mine), reservation, blockedReservation,
			sec("bob-clientconfig", "bob", "oidc", other),
		}, IdentityNames{Names: []IdentityName{{"alice", true}, {"carol", false}, {"dave", false}, {"zoe", true}}}},
		{"the username is the certificate's when no annotation says it", []*corev1.Secret{withCert(sec("johndoe-clientconfig", "", "oidc", mine), "john.doe")},
			IdentityNames{Names: []IdentityName{{"john.doe", true}}}},
		{"one username under two Secrets is one name, signed in if either says so", []*corev1.Secret{
			withCert(sec("johndoe-clientconfig", "john.doe", "oidc", mine), "john.doe"), sec("john.doe-clientconfig", "john.doe", "", mine),
		}, IdentityNames{Names: []IdentityName{{"john.doe", true}}}},
		{"the same claim written with other spacing", []*corev1.Secret{sec("alice-clientconfig", "alice", "oidc", `[ "oidc", "kc", "me" ]`)},
			IdentityNames{Names: []IdentityName{{"alice", true}}}},
		{"step-up and delegated credentials are not names", []*corev1.Secret{
			sec("alice-clientconfig-stepup", "alice", "oidc", mine), sec(storage.DelegatedSecretName("alice", "svc", []string{"devs"}), "alice", "oidc", mine),
		}, IdentityNames{Names: []IdentityName{}}},
		{"no claim, written by the same strategy or by none recorded: unassigned", []*corev1.Secret{
			withCert(sec("old-clientconfig", "", "oidc", ""), "old"), withCert(sec("older-clientconfig", "", "", ""), "older"), withCert(sec("oldest-clientconfig", "", "unknown", ""), "oldest"),
		}, IdentityNames{Names: []IdentityName{}, Incomplete: true, Unassigned: []string{"old", "older", "oldest"}}},
		{"no claim, written by another strategy: not this identity's", []*corev1.Secret{
			withCert(sec("ldapuser-clientconfig", "", "ldap", ""), "ldapuser"), withCert(sec("authn-clientconfig", "", "self", ""), "authn"),
		}, IdentityNames{Names: []IdentityName{}}},
		{"a claim that can't be read is none", []*corev1.Secret{sec("odd-clientconfig", "odd", "oidc", "not a claim")},
			IdentityNames{Names: []IdentityName{}, Incomplete: true, Unassigned: []string{"odd"}}},
		{"the identity's, but no username recorded", []*corev1.Secret{sec("lost-clientconfig", "", "oidc", mine)},
			IdentityNames{Names: []IdentityName{}, Incomplete: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := fake.NewClientset()
			for _, s := range tc.secs {
				require.NoError(t, cli.Tracker().Add(s))
			}
			got, err := NamesOf(t.Context(), cli, ns, nil, Claimant{Strategy: storage.StrategyOIDC, Issuer: "kc", Subject: "me"})
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// Every page is read, and a page that fails is an error: never the names of
// the pages before it.
func TestNamesOfReadsEveryPage(t *testing.T) {
	page := func(cont string, usernames ...string) *corev1.SecretList {
		l := &corev1.SecretList{ListMeta: metav1.ListMeta{Continue: cont}}
		for _, u := range usernames {
			l.Items = append(l.Items, corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: u + "-clientconfig", Annotations: map[string]string{
				storage.UsernameAnnotation: u, storage.StrategyAnnotation: "oidc", storage.ClaimAnnotation: claims(storage.StrategyOIDC, "me")}}})
		}
		return l
	}
	for _, broken := range []bool{false, true} {
		cli := fake.NewClientset()
		cli.PrependReactor("list", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
			switch opts := a.(k8stesting.ListActionImpl).GetListOptions(); {
			case opts.Continue == "":
				assert.EqualValues(t, namesPage, opts.Limit)
				return true, page("next", "alice"), nil
			case broken:
				return true, nil, assert.AnError
			default:
				return true, page("", "bob"), nil
			}
		})
		got, err := NamesOf(t.Context(), cli, "krateo-system", nil, Claimant{Strategy: storage.StrategyOIDC, Issuer: "kc", Subject: "me"})
		if broken {
			require.Error(t, err)
			assert.Empty(t, got.Names)
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, []IdentityName{{"alice", true}, {"bob", true}}, got.Names)
	}
}
