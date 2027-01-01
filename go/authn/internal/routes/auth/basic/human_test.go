package basic

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// A basic sign-in is a person's: its session credential carries the marker,
// in the certificate's groups (the identity handed to the generator) and in
// the token's alike, once, even when the User's spec.groups assert it.
//
// okf-feature: groups-in-credentials
func TestLoginMarksThePersonHuman(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for _, tc := range []struct {
		name   string
		groups string
	}{
		{"plain", `["admins"]`},
		{"the User's spec.groups assert the marker", `["admins","krateo:principal:human"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := strings.Replace(userAdmin, `["admins"]`, tc.groups, 1)
			srv := fakeAPIServer(t, reply{code: 200, body: user}, reply{code: 200, body: secretWith("password", "s3cret")})
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			gen := &fakeGenerator{}
			route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})

			req := httptest.NewRequest(http.MethodGet, Path, nil)
			req.SetBasicAuth("admin", "s3cret")
			rec := httptest.NewRecorder()
			route.Handler().ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			want := []string{"admins", userinfo.HumanGroup}
			assert.Equal(t, want, gen.info.GetGroups(), "the certificate's groups")

			var out struct {
				AccessToken string `json:"accessToken"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
			claims := jwt.MapClaims{}
			_, _, err = jwt.NewParser().ParseUnverified(out.AccessToken, claims)
			require.NoError(t, err)
			assert.Equal(t, []any{"admins", userinfo.HumanGroup}, claims["groups"], "the token's groups are the certificate's")
		})
	}
}
