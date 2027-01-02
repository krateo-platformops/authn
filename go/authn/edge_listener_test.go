package main

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

const edgeTestHeader = "X-Krateo-Client-Address"

// edgeRig is the three real servers newListeners builds, each serving on a
// loopback port of its own, with the audit records of what they served.
type edgeRig struct {
	public, internal, edge string // base URLs
	rec                    *audittest.Recorder
	wait                   func()
}

// newEdgeRig serves newListeners' servers over TCP, as main does, with edgeHeader
// as the switch. internalAPI picks the apiserver the routes talk to: the
// internal listener's check needs one that vouches for its caller.
func newEdgeRig(t *testing.T, edgeHeader string, internalAPI bool) edgeRig {
	t.Helper()
	rig, _, _ := newEdgeRigServers(t, edgeHeader, internalAPI)
	return rig
}

// newEdgeRigServers is newEdgeRig, with the public and the edge server it serves.
func newEdgeRigServers(t *testing.T, edgeHeader string, internalAPI bool) (rig edgeRig, public, edge *http.Server) {
	t.Helper()
	ro := testRouteOptions(t)
	if internalAPI {
		ro.RestConfig = checkAPIServer(t)
	}
	ar, rec := auditlogtest.New(t)
	ro.Audit = ar
	pub, in, ed, err := newListeners(ro, testLogger(), true, nil, 8082, 8090, 8092, edgeHeader, nil)
	require.NoError(t, err)
	serve := func(s *http.Server) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		go func() { _ = serveOn(s, l) }()
		t.Cleanup(func() { _ = s.Close() })
		return "http://" + l.Addr().String()
	}
	return edgeRig{public: serve(pub), internal: serve(in), edge: serve(ed), rec: rec, wait: ar.Wait}, pub, ed
}

// login is a successful basic login, which records an issuance.
func login(t *testing.T, base string, header http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+"/basic/login", nil)
	require.NoError(t, err)
	req.SetBasicAuth("admin", canarySecret)
	for k, vs := range header {
		req.Header[k] = vs // verbatim: no canonicalization, as a client may send it
	}
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res
}

// check is the internal listener's username check, which records a check.
func check(t *testing.T, base string, header http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"/usernames/check", strings.NewReader(`{"username":"john"}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer t")
	for k, vs := range header {
		req.Header[k] = vs
	}
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)
}

// recordOf is the one record of action. The fake generator writes no Secret, so
// the record is not whole; its conformance is the generator tests' business.
func recordOf(t *testing.T, rec *audittest.Recorder, action string) sdklog.Record {
	t.Helper()
	var found []sdklog.Record
	for _, r := range rec.Records() {
		if auditlogtest.String(r, "krateo.action") == action {
			found = append(found, r)
		}
	}
	require.Len(t, found, 1, "records of %s", action)
	return found[0]
}

func clientAddress(r sdklog.Record) (string, bool) {
	for _, kv := range audittest.Attributes(r) {
		if string(kv.Key) == "krateo.request.client_address" {
			return kv.Value.AsString(), true
		}
	}
	return "", false
}

func h(v ...string) http.Header { return http.Header{edgeTestHeader: v} }

// The header is read only on the edge listener and only with the switch on.
//
// okf-feature: client-address
func TestClientAddressIsReadOnlyOnTheEdgeListener(t *testing.T) {
	t.Run("switch on: edge records it, public and internal ignore it", func(t *testing.T) {
		rig := newEdgeRig(t, edgeTestHeader, false)
		require.Equal(t, http.StatusOK, login(t, rig.edge, h("203.0.113.7")).StatusCode)
		got, ok := clientAddress(recordOf(t, rig.rec, "authn.login.basic"))
		assert.True(t, ok)
		assert.Equal(t, "203.0.113.7", got)

		rig = newEdgeRig(t, edgeTestHeader, false)
		require.Equal(t, http.StatusOK, login(t, rig.public, h("203.0.113.7")).StatusCode)
		_, ok = clientAddress(recordOf(t, rig.rec, "authn.login.basic"))
		assert.False(t, ok, "the public listener ignores the header, whatever the switch says")

		rig = newEdgeRig(t, edgeTestHeader, true)
		check(t, rig.internal, h("203.0.113.7"))
		_, ok = clientAddress(recordOf(t, rig.rec, "authn.username.check"))
		assert.False(t, ok, "the internal listener ignores the header, whatever the switch says")
	})

	t.Run("switch off: the edge listener ignores it too, and still serves", func(t *testing.T) {
		rig := newEdgeRig(t, "", false)
		require.Equal(t, http.StatusOK, login(t, rig.edge, h("203.0.113.7")).StatusCode)
		_, ok := clientAddress(recordOf(t, rig.rec, "authn.login.basic"))
		assert.False(t, ok)
	})

	t.Run("the edge does not serve the internal surface", func(t *testing.T) {
		rig := newEdgeRig(t, edgeTestHeader, true)
		res, err := http.Post(rig.edge+"/usernames/check", "application/json", strings.NewReader(`{"username":"x"}`))
		require.NoError(t, err)
		_ = res.Body.Close()
		assert.Equal(t, http.StatusNotFound, res.StatusCode)
	})
}

func TestEdgeListenerClientAddressForms(t *testing.T) {
	rig := newEdgeRig(t, edgeTestHeader, false)
	run := func(hdr http.Header) (string, bool) {
		rig.rec.Reset()
		require.Equal(t, http.StatusOK, login(t, rig.edge, hdr).StatusCode, "a malformed header never refuses the request")
		return clientAddress(recordOf(t, rig.rec, "authn.login.basic"))
	}
	for in, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"2001:db8::1":          "2001:db8::1",
		"2001:DB8:0:0:0:0:0:1": "2001:db8::1",
		"::ffff:203.0.113.7":   "203.0.113.7",
	} {
		got, ok := run(h(in))
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "203.0.113.7, 198.51.100.1", "203.0.113.7:443", "[2001:db8::1]", "fe80::1%eth0", "example.com", "203.0.113.007", "\xff\xfe"} {
		_, ok := run(h(in))
		assert.False(t, ok, "%q", in)
	}
	_, ok := run(h("203.0.113.7", "203.0.113.7"))
	assert.False(t, ok, "repeated header")
	_, ok = run(http.Header{edgeTestHeader: {"203.0.113.7"}, "x-krateo-client-address": {"198.51.100.1"}})
	assert.False(t, ok, "two lines in different case are repeated")
	got, ok := run(http.Header{"x-krateo-client-address": {"203.0.113.7"}})
	assert.True(t, ok, "the header name matches in any letter case")
	assert.Equal(t, "203.0.113.7", got)
	_, ok = run(http.Header{"X-Forwarded-For": {"203.0.113.7"}})
	assert.False(t, ok, "X-Forwarded-For alone never sets it")
	_, ok = run(nil)
	assert.False(t, ok, "no header: not established")
}

// badLogin is a basic login with a wrong password, which records a refusal.
func badLogin(t *testing.T, base string, header http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+"/basic/login", nil)
	require.NoError(t, err)
	req.SetBasicAuth("admin", "not-"+canarySecret)
	for k, vs := range header {
		req.Header[k] = vs
	}
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res
}

// A refused sign-in carries the client address the edge established, like
// every other record of a received request, and only from the edge (authn#254).
func TestRefusedSignInCarriesTheClientAddressFromTheEdge(t *testing.T) {
	rig := newEdgeRig(t, edgeTestHeader, false)
	require.Equal(t, http.StatusForbidden, badLogin(t, rig.edge, h("203.0.113.7")).StatusCode)
	rig.wait()
	got := recordOf(t, rig.rec, "authn.login.basic")
	assert.Equal(t, "bad_credentials", auditlogtest.String(got, "krateo.audit.denial_reason"))
	addr, ok := clientAddress(got)
	assert.True(t, ok)
	assert.Equal(t, "203.0.113.7", addr)

	rig = newEdgeRig(t, edgeTestHeader, false)
	require.Equal(t, http.StatusForbidden, badLogin(t, rig.public, h("203.0.113.7")).StatusCode)
	rig.wait()
	_, ok = clientAddress(recordOf(t, rig.rec, "authn.login.basic"))
	assert.False(t, ok, "the public listener ignores the header")
}
