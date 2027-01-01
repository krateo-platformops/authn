package delegate

import (
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
)

// authn#260: once a person's sign-in was ended, an identity provider's token
// counts only if the person signed in there at or after that moment. A renewed
// token has a new iat and keeps its auth_time, so auth_time decides.
//
// okf-feature: end-and-block
func TestExchangeAfterTheSignInWasEnded(t *testing.T) {
	k, kc := newKeys(t), newRealm(t)
	rc := idpAPIServer(t, kc, idpDelegation, nil)
	limit := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	at := func(d time.Duration) int64 { return limit.Add(d).Unix() }
	const again, noTime = "connect the agent again", "must include auth_time"

	for _, tc := range []struct {
		name string
		// ended says whether the person has a valid-after; raw replaces it.
		ended  bool
		raw    string
		claims map[string]any
		says   string // the refusal's text; "" means the exchange succeeds
	}{
		{"renewed after the end, signed in before it", true, "", map[string]any{"auth_time": at(-time.Hour)}, again},
		{"signed in a second before the end", true, "", map[string]any{"auth_time": at(-time.Second)}, again},
		{"signed in at that very second", true, "", map[string]any{"auth_time": at(0)}, ""},
		{"signed in after the end", true, "", map[string]any{"auth_time": at(time.Minute)}, ""},
		{"issued before the end, whatever auth_time says", true, "", map[string]any{"auth_time": at(time.Minute), "iat": at(-time.Second)}, again},
		{"no auth_time", true, "", map[string]any{"auth_time": nil}, noTime},
		{"auth_time is a text", true, "", map[string]any{"auth_time": "1767200000"}, noTime},
		{"auth_time is 0", true, "", map[string]any{"auth_time": 0}, noTime},
		{"auth_time is negative", true, "", map[string]any{"auth_time": -5}, noTime},
		{"auth_time is in the future", true, "", map[string]any{"auth_time": time.Now().Add(idpLeeway + time.Minute).Unix()}, noTime},
		{"auth_time is ahead within the leeway", true, "", map[string]any{"auth_time": time.Now().Add(idpLeeway / 2).Unix()}, ""},
		{"a limit that can't be read", true, "soon", map[string]any{"auth_time": at(time.Minute)}, again},
		// Without a limit nothing is asked of auth_time.
		{"never ended, an old sign-in", false, "", map[string]any{"auth_time": at(-30 * 24 * time.Hour)}, ""},
		{"never ended, no auth_time", false, "", map[string]any{"auth_time": nil}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sec := claimed(kc.claimOf("uid-alice"))
			if tc.ended {
				sec.Annotations[endpoints.ValidAfterAnnotation] = endpoints.FormatValidAfter(limit)
			}
			if tc.raw != "" {
				sec.Annotations[endpoints.ValidAfterAnnotation] = tc.raw
			}
			h, records := k.idpRoute(t, rc, secrets{"alice": sec})
			rec := exchange(h, "sa", idpForm(kc.accessToken(t, kc.key, jwt.SigningMethodRS256, tc.claims)))
			r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
			if tc.says == "" {
				_, nfo := issued(t, k, rec)
				assert.Equal(t, "alice", nfo.Username)
				return
			}
			assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			assert.Equal(t, "SessionEnded", cause(t, rec))
			assert.Contains(t, rec.Body.String(), tc.says)
			assert.Equal(t, "denied", auditlogtest.String(r, "krateo.audit.outcome"))
			assert.Equal(t, "alice", auditlogtest.String(r, "krateo.audit.on_behalf_of.user.name"))
		})
	}
}
