package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// publicTLSRig serves the public surface's encrypted ports next to the plain
// ones, as main does, and returns their base URLs and the certificate's folder.
func publicTLSRig(t *testing.T, edgeHeader string) (rig edgeRig, public, edge, dir string, cert *x509.Certificate) {
	t.Helper()
	dir = t.TempDir()
	cert = writePair(t, dir, 1)
	cfg, err := publicTLSConfig(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), zerolog.Nop())
	require.NoError(t, err)
	rig, pub, ed := newEdgeRigServers(t, edgeHeader, false)
	servers, err := publicTLSServers(pub, ed, 8443, 8444, cfg, 8082, 8090, 8092)
	require.NoError(t, err)
	require.Len(t, servers, 2)
	assert.Equal(t, ":8443", servers[0].Addr)
	assert.Equal(t, ":8444", servers[1].Addr)
	var urls []string
	for _, s := range servers {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		go func() { _ = serveOn(s, l) }()
		t.Cleanup(func() { _ = s.Close() })
		urls = append(urls, "https://"+l.Addr().String())
	}
	return rig, urls[0], urls[1], dir, cert
}

func trusting(cert *x509.Certificate) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}}
}

func answerOf(t *testing.T, c *http.Client, method, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	require.NoError(t, err)
	res, err := c.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// Both encrypted ports serve the public surface, the plain ones go on as
// before, and none of them serves an internal path.
//
// okf-feature: tls
func TestPublicTLSPortsServeThePublicSurface(t *testing.T) {
	rig, public, edge, _, cert := publicTLSRig(t, "")
	c := trusting(cert)
	for name, base := range map[string]string{"public": public, "edge": edge} {
		code, jwks := answerOf(t, c, http.MethodGet, base+"/.well-known/jwks.json")
		assert.Equal(t, http.StatusOK, code, name)
		code, plain := answerOf(t, http.DefaultClient, http.MethodGet, rig.public+"/.well-known/jwks.json")
		require.Equal(t, http.StatusOK, code, "the plain port stays")
		assert.JSONEq(t, plain, jwks, "%s: the same public keys", name)

		for _, path := range []string{"/usernames/check", "/usernames/release", "/usernames/retire", "/sessions/end", "/sessions/unblock"} {
			code, _ = answerOf(t, c, http.MethodPost, base+path)
			assert.Equal(t, http.StatusNotFound, code, "%s serves %s", name, path)
		}
	}
}

// A caller that doesn't trust the certificate's CA sends nothing, and plain
// HTTP to an encrypted port never reaches a route.
func TestPublicTLSPortsRefuseTheRest(t *testing.T) {
	_, public, edge, _, _ := publicTLSRig(t, "")
	for _, base := range []string{public, edge} {
		_, err := (&http.Client{Timeout: 5 * time.Second}).Get(base + "/health")
		var unknown x509.UnknownAuthorityError
		assert.ErrorAs(t, err, &unknown)

		res, err := (&http.Client{Timeout: 5 * time.Second}).Get("http" + base[len("https"):] + "/health")
		require.NoError(t, err)
		_ = res.Body.Close()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
	}
}

// The client's address is read on the edge listener's encrypted port as on its
// plain one, and never on the public one.
func TestOnlyTheEdgeTLSPortReadsTheClientAddress(t *testing.T) {
	for _, tc := range []struct {
		name string
		edge bool
		want string
	}{{"edge", true, "203.0.113.7"}, {"public", false, ""}} {
		t.Run(tc.name, func(t *testing.T) {
			rig, public, edge, _, cert := publicTLSRig(t, edgeTestHeader)
			base := public
			if tc.edge {
				base = edge
			}
			req, err := http.NewRequest(http.MethodGet, base+"/basic/login", nil)
			require.NoError(t, err)
			req.SetBasicAuth("admin", canarySecret)
			req.Header.Set(edgeTestHeader, "203.0.113.7")
			res, err := trusting(cert).Do(req)
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			require.Equal(t, http.StatusOK, res.StatusCode)
			rig.wait()
			got, _ := clientAddress(recordOf(t, rig.rec, "authn.login.basic"))
			assert.Equal(t, tc.want, got)
		})
	}
}

// One certificate for both ports, and a rotated one is served without a restart.
//
// okf-feature: tls
func TestPublicTLSPortsPickUpRotation(t *testing.T) {
	_, public, edge, dir, old := publicTLSRig(t, "")
	next := writePair(t, dir, 2)
	bump(t, dir, time.Second)
	for _, base := range []string{public, edge} {
		code, _ := answerOf(t, trusting(next), http.MethodGet, base+"/.well-known/jwks.json")
		assert.Equal(t, http.StatusOK, code)
		_, err := trusting(old).Get(base + "/.well-known/jwks.json")
		assert.Error(t, err, "control: the previous certificate is no longer served")
	}
}

// Without a certificate there are no encrypted ports; a port that is taken, or
// used twice, is an error. The twins keep their server's handler and timeouts.
func TestPublicTLSServers(t *testing.T) {
	cfg, err := publicTLSConfig("", "", zerolog.Nop())
	require.NoError(t, err)
	require.Nil(t, cfg)
	var hit atomic.Int32
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Add(1) })
	pub, _, ed, err := newServers(h, h, h, 8082, 8090, 8092, nil)
	require.NoError(t, err)
	none, err := publicTLSServers(pub, ed, 8443, 8444, nil, 8082, 8090, 8092)
	require.NoError(t, err)
	assert.Empty(t, none)

	cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	for _, ports := range [][2]int{{8443, 8443}, {8082, 8444}, {8443, 8090}, {8092, 8444}} {
		_, err = publicTLSServers(pub, ed, ports[0], ports[1], cfg, 8082, 8090, 8092)
		assert.Error(t, err, "%v", ports)
	}
	got, err := publicTLSServers(pub, ed, 8443, 8444, cfg, 8082, 8090, 8092)
	require.NoError(t, err)
	for i, plain := range []*http.Server{pub, ed} {
		assert.Equal(t, plain.WriteTimeout, got[i].WriteTimeout)
		assert.Equal(t, plain.ReadTimeout, got[i].ReadTimeout)
		assert.Equal(t, plain.IdleTimeout, got[i].IdleTimeout)
		assert.EqualValues(t, tls.VersionTLS12, got[i].TLSConfig.MinVersion)
		serve(got[i].Handler, http.MethodGet, "/")
	}
	assert.EqualValues(t, 2, hit.Load())

	_, err = publicTLSConfig("only.crt", "", zerolog.Nop())
	assert.ErrorContains(t, err, "public surface")
}
