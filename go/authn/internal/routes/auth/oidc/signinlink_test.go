package oidc

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// A sign-in and a step-up share two values with the identity provider's own
// record of them (authn#292): the client, and the hash of the provider's
// session. A refused one too, since the ID token was verified. A sid that can't
// be used costs the hash, never the sign-in, and is never in the record itself.
func TestTheRecordNamesTheProvidersSession(t *testing.T) {
	const (
		client  = "krateo.audit.identity_provider.client_id"
		session = "krateo.audit.identity_provider.session_sha256"
		sid     = "example-session-id"
		// printf %s example-session-id | shasum -a 256
		hash = "647036fec4233804e508628db8108f47e818508b2de6b459f56114dccc262c9a"
	)
	for name, tc := range map[string]struct {
		sid  any // nil: the ID token has none
		want string
	}{
		"a session":     {sid, hash},
		"none":          {nil, ""},
		"an empty one":  {"", ""},
		"not a string":  {7, ""},
		"never trimmed": {" " + sid, "1011ef19fa0cd538426addb1cae5506b08830bddc822329fdbc62db63d173954"},
	} {
		check := func(t *testing.T, r sdklog.Record) {
			t.Helper()
			assert.Equal(t, "portal", auditlogtest.String(r, client))
			assert.Equal(t, tc.want, auditlogtest.String(r, session))
			if tc.want == "" {
				assert.NotContains(t, auditlogtest.Keys(r), session)
			}
			assert.NotContains(t, recordText(r), sid)
		}
		claims := func(group string) map[string]any {
			c := map[string]any{"groups": []any{group}, "amr": []any{"pwd"}, "acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix())}
			if tc.sid != nil {
				c["sid"] = tc.sid
			}
			return c
		}
		for group, code := range map[string]int{"/devs": http.StatusOK, "/admins": http.StatusForbidden} {
			t.Run(name+", "+group, func(t *testing.T) {
				rec, records := loginRequestWith(t, oidcEnv(t, keycloakSecondFactor, claims(group)), realgen.NewWith(t, admins(t, "/admins")))
				require.Equal(t, code, rec.Code, rec.Body.String())
				check(t, auditlogtest.Only(t, records))
			})
		}
		for spec, code := range map[string]int{
			`"stepUp":` + stepUpGold:                              http.StatusOK,
			`"stepUp":` + stepUpGold + `,` + keycloakSecondFactor: http.StatusForbidden,
		} {
			t.Run(name+", step-up", func(t *testing.T) {
				gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour), real: realgen.NewWith(t, admins(t))}
				rec := stepUpRequest(t, oidcEnv(t, spec, claims("/devs")), gen)
				require.Equal(t, code, rec.Code, rec.Body.String())
				check(t, auditlogtest.Only(t, gen.records))
			})
		}
	}
}
