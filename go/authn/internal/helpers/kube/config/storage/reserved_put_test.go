package storage

import (
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
)

// reservation is the shell POST /usernames/reserve writes: the claim as its
// writer spelled it, no strategy, no labels, no data.
func reservation(name, username, claim string) corev1.Secret {
	return corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "krateo-system", UID: k8stypes.UID("uid-" + name), ResourceVersion: "1",
			Annotations: map[string]string{UsernameAnnotation: username, ClaimAnnotation: claim, ReservedAtAnnotation: "2026-12-22T10:00:00Z"}},
		Type: corev1.SecretTypeOpaque,
	}
}

// The first sign-in of a reserved name replaces the shell, whatever spacing
// its claim has, writes authn's own claim form back, and the marker is gone.
func TestPutOverAReservation(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	person := EncodeClaim(StrategyOIDC, "https://idp.example/r", "9f1")
	spaced := `["oidc", "https://idp.example/r", "9f1"]`
	for _, naming := range []Naming{{}, exactNaming} {
		for _, tc := range []struct {
			name    string
			claim   string
			allowed bool
		}{
			{"the same claim, as authn writes it", person, true},
			{"the same claim, spaced", spaced, true},
			{"another subject", `["oidc","https://idp.example/r","9f2"]`, false},
			{"another subject, spaced", `["oidc", "https://idp.example/r", "9f2"]`, false},
			{"not JSON", `oidc|https://idp.example/r|9f1`, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				name := naming.SessionName(userY)
				api, rc := newSecretsAPI(t, reservation(name, userY, tc.claim))
				nfo := nfoFor(t, StrategyOIDC, userY, person)
				_, err := NewStore(rc, naming).Put(userY, nfo)
				if !tc.allowed {
					require.ErrorIs(t, err, ErrClaimedByAnother)
					assert.NotContains(t, api.requests, "PUT "+name, "another identity's reservation is never replaced")
					assert.Contains(t, api.stored[name].Annotations, ReservedAtAnnotation)
					return
				}
				require.NoError(t, err)
				got := api.stored[name]
				assert.Equal(t, person, got.Annotations[ClaimAnnotation], "authn's own form is written back")
				assert.NotContains(t, got.Annotations, ReservedAtAnnotation, "a used name is no reservation")
				assert.Equal(t, "oidc", got.Annotations[StrategyAnnotation])
				assert.NotEmpty(t, got.Data[ClientCertLabel], "the credential is stored")
				assert.False(t, IsReservation(&got))
			})
		}
	}
}

// Fixed claims the Put tests share: a claim is JSON, as authn writes it.
const (
	claimC     = `["oidc","t","c"]`
	claimOther = `["oidc","t","other"]`
)
