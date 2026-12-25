package auditlog

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every value has a size limit, and one within it is written as it came.
func TestEveryValueHasASizeLimit(t *testing.T) {
	refused := func(t *testing.T, req *http.Request) (uri string, ips []string, marks string, size int) {
		t.Helper()
		r, rec := newRecorder(t)
		r.Refused(req, Attempt{Action: audit.ActionAuthnLoginOIDC, Cause: SignInCodeRefused})
		r.wg.Wait()
		got := audittest.Attributes(rec.Only(t))
		for _, kv := range got {
			size += len(kv.Key) + len(kv.Value.Emit())
		}
		v, ok := attr(t, got, audit.KeyRequestURI)
		require.True(t, ok)
		list, ok := attr(t, got, audit.KeySourceIPs)
		require.True(t, ok)
		m, _ := attr(t, got, audit.KeyIncomplete)
		return v.AsString(), list.AsStringSlice(), m.AsString(), size
	}

	t.Run("an ordinary request", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oidc/login?name=kc&code=c&state=s", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.1")
		req.RemoteAddr = "10.0.0.2:4711"
		uri, ips, marks, _ := refused(t, req)
		assert.Equal(t, "session", marks, "the caller sent no session, nothing was cut")
		assert.Equal(t, "/oidc/login?name=kc", uri)
		assert.Equal(t, []string{"203.0.113.7", "10.0.0.1", "10.0.0.2"}, ips)
	})

	t.Run("the first name, as the route reads it", func(t *testing.T) {
		uri, _, _, _ := refused(t, httptest.NewRequest(http.MethodGet, "/oidc/login?name=kc&name=other", nil))
		assert.Equal(t, "/oidc/login?name=kc", uri)
	})

	t.Run("everything long at once", func(t *testing.T) {
		var hops []string
		for i := range 500 {
			hops = append(hops, fmt.Sprintf("10.0.%d.%d", i/250, i%250))
		}
		req := httptest.NewRequest(http.MethodGet, "/oidc/login?name="+strings.Repeat("a", 400_000), nil)
		req.Header.Set("X-Forwarded-For", strings.Join(hops, ","))
		req.Header.Set("User-Agent", strings.Repeat("u", 100_000))
		req.RemoteAddr = "10.9.9.9:4711"
		uri, ips, marks, size := refused(t, req)
		assert.LessOrEqual(t, len(uri), audit.MaxValueBytes)
		assert.Greater(t, len(uri), audit.MaxValueBytes-64)
		assert.Equal(t, "session,value_length,source_ips_cut,user_agent_cut", marks)
		assert.Equal(t, append(hops[len(hops)-audit.MaxSourceIPs+1:], "10.9.9.9"), ips, "the last ones, the peer included")
		assert.Less(t, size, 16_384)
	})

	t.Run("one long entry", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oidc/login?name=kc", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.7, "+strings.Repeat("9", audit.MaxSourceIPsBytes)+", 10.0.0.1")
		req.RemoteAddr = "10.9.9.9:4711"
		_, ips, marks, _ := refused(t, req)
		assert.Equal(t, "session,source_ips_cut", marks)
		assert.Equal(t, []string{"203.0.113.7", strings.Repeat("9", audit.MaxAccessEntryBytes), "10.0.0.1", "10.9.9.9"}, ips,
			"the entry is cut and keeps its place")
	})
}
