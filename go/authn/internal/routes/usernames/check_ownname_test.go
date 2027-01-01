package usernames

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// heldName is a session Secret under name, issued to username, with subject's claim.
func heldName(name, username, subject string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: map[string]string{
		storage.UsernameAnnotation: username,
		storage.StrategyAnnotation: string(storage.StrategyOIDC),
		storage.ClaimAnnotation:    storage.EncodeClaim(storage.StrategyOIDC, kcIssuer, subject),
	}}}
}

// anyName is byName for legacy names too, which are read by username.
type anyName struct{ *byName }

func (anyName) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (a anyName) SessionSecret(ctx context.Context, username string) (*corev1.Secret, error) {
	return a.Secret(ctx, storage.ClientConfigSecretName(username))
}

// A name authn wouldn't issue today, but that the identity asked about already
// holds, is answered as its own: /usernames/lookup lists it, and the two must not
// contradict each other. Every other answer stays as it was.
func TestCheckANameTheClaimantHoldsThatIsNoLongerIssued(t *testing.T) {
	rc := apiserver(t, review(caller), mappings(optedIn))
	me := map[string]string{"strategy": "oidc", "issuer": kcIssuer, "subject": "me"}
	const (
		own      = `{"available":false,"reason":"name_claimed","claimedBy":"you","signedIn":true}`
		invalid  = `{"available":false,"reason":"invalid"}`
		reserved = `{"available":false,"reason":"reserved"}`
	)
	reservation := heldName("johndoe-clientconfig", "John.Doe", "me")
	delete(reservation.Annotations, storage.StrategyAnnotation)
	noClaim := heldName("johndoe-clientconfig", "John.Doe", "me")
	delete(noClaim.Annotations, storage.ClaimAnnotation)

	for _, tc := range []struct {
		name     string
		exact    bool
		username string
		sec      *corev1.Secret
		claimant any
		want     string
	}{
		{"legacy names: a name written as the source has it", false, "John.Doe", heldName("johndoe-clientconfig", "John.Doe", "me"), me, own},
		{"exact names: a name from before they were switched on", true, "John.Doe", heldName("johndoe-clientconfig", "John.Doe", "me"), me, own},
		{"exact names: one that ends in a hyphen", true, "jane-", heldName("jane--clientconfig", "jane-", "me"), me, own},
		{"a name reserved since", false, "admin", heldName("admin-clientconfig", "admin", "me"), me, own},
		{"a name reserved since, exact names", true, "admin", heldName("admin-clientconfig", "admin", "me"), me, own},
		{"only reserved for the identity", false, "John.Doe", reservation, me,
			`{"available":false,"reason":"name_claimed","claimedBy":"you","signedIn":false}`},

		{"somebody else's claim", false, "John.Doe", heldName("johndoe-clientconfig", "John.Doe", "other"), me, invalid},
		{"somebody else's claim, exact names", true, "John.Doe", heldName("johndoe-clientconfig", "John.Doe", "other"), me, invalid},
		{"somebody else's claim on a reserved name", false, "admin", heldName("admin-clientconfig", "admin", "other"), me, reserved},
		{"the identity's Secret, issued to another username", false, "John.Doe", heldName("johndoe-clientconfig", "johndoe", "me"), me, invalid},
		{"a Secret with no claim", false, "John.Doe", noClaim, me, invalid},
		{"no claimant", false, "John.Doe", heldName("johndoe-clientconfig", "John.Doe", "me"), nil, invalid},
		{"no claimant, a reserved name", false, "admin", heldName("admin-clientconfig", "admin", "me"), nil, reserved},
		{"nobody holds it", false, "John.Doe", nil, me, invalid},
		{"an empty name", false, "", nil, me, invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			naming := storage.Naming{Exact: tc.exact}
			l := &byName{secrets: map[string]*corev1.Secret{}}
			if tc.sec != nil {
				l.secrets[tc.sec.Name] = tc.sec
			}
			ar, rec := auditlogtest.New(t)
			h := Route(rc, Options{Audience: "authn", Lookup: anyName{l}, Audit: ar.WithNaming(naming), Naming: naming}).Handler()
			req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body(t, tc.username, tc.claimant)))
			req.Header.Set("Authorization", "Bearer t")
			resp := httptest.NewRecorder()
			auditlog.Middleware(h).ServeHTTP(resp, req)
			require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
			assert.JSONEq(t, tc.want, resp.Body.String())

			result := auditlogtest.String(only(t, rec), audit.KeyCheckResult)
			assert.Equal(t, strings.Contains(tc.want, `"you"`), result == audit.CheckResultNameClaimedByClaimant, result)
			if tc.claimant == nil || tc.username == "" {
				assert.Empty(t, l.names, "nothing to compare, so nothing is read")
			}
		})
	}
}
