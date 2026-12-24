package auditlog

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every value has a size limit, and one within it is written as it came.
func TestEveryValueHasASizeLimit(t *testing.T) {
	refused := func(t *testing.T, req *http.Request) (uri string, ips []string, size int) {
		t.Helper()
		r, rec := newRecorder(t)
		r.Refused(req, Attempt{Action: audit.ActionAuthnLoginOIDC, Cause: SignInCodeRejected})
		r.wg.Wait()
		got := audittest.Attributes(rec.Only(t))
		for _, kv := range got {
			size += len(kv.Key) + len(kv.Value.Emit())
		}
		v, ok := attr(t, got, audit.KeyRequestURI)
		require.True(t, ok)
		list, ok := attr(t, got, audit.KeySourceIPs)
		require.True(t, ok)
		return v.AsString(), list.AsStringSlice(), size
	}

	t.Run("an ordinary request", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oidc/login?name=kc&code=c&state=s", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.1")
		req.RemoteAddr = "10.0.0.2:4711"
		uri, ips, _ := refused(t, req)
		assert.Equal(t, "/oidc/login?name=kc", uri)
		assert.Equal(t, []string{"203.0.113.7", "10.0.0.1", "10.0.0.2"}, ips)
	})

	t.Run("the first name, as the route reads it", func(t *testing.T) {
		uri, _, _ := refused(t, httptest.NewRequest(http.MethodGet, "/oidc/login?name=kc&name=other", nil))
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
		uri, ips, size := refused(t, req)
		assert.Len(t, uri, maxRequestURI)
		assert.True(t, strings.HasSuffix(uri, "aaa...TRUNCATED"), "a reader sees that it was cut")
		assert.Equal(t, append(hops[len(hops)-maxSourceIPs+1:], "10.9.9.9"), ips, "the last ones, the peer included")
		assert.Less(t, size, 16_384)
	})

	t.Run("one long entry", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oidc/login?name=kc", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.7, "+strings.Repeat("9", maxSourceIPsBytes)+", 10.0.0.1")
		req.RemoteAddr = "10.9.9.9:4711"
		_, ips, _ := refused(t, req)
		assert.Equal(t, []string{"10.0.0.1", "10.9.9.9"}, ips, "nothing before an entry that doesn't fit: the order would lie")
	})
}

// Cut anywhere, the text is still a URI that decodes.
func TestCutURIKeepsPercentEncodingsWhole(t *testing.T) {
	for shift := range 6 {
		uri := cutURI("/" + strings.Repeat("a", shift) + url.QueryEscape(strings.Repeat("é", maxRequestURI)))
		assert.LessOrEqual(t, len(uri), maxRequestURI)
		assert.Greater(t, len(uri), maxRequestURI-3)
		_, err := url.PathUnescape(uri)
		assert.NoError(t, err)
	}
	exact := strings.Repeat("a", maxRequestURI)
	assert.Equal(t, exact, cutURI(exact))
}
