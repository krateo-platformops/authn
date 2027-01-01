package ldap

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startTLSAccepted is a server's "success" to StartTLS, the first request.
var startTLSAccepted = []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}

// listen serves every connection with serve and returns its address.
func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return ln.Addr().String()
}

func causeOf(t *testing.T, err error) (int, string) {
	t.Helper()
	require.Error(t, err)
	st := status.FromError(err)
	require.Len(t, st.Details.Causes, 1)
	return st.Code, string(st.Details.Causes[0].Type)
}

func testConfig(t *testing.T, address, scheme string, startTLS bool) ldapConfig {
	t.Helper()
	dialURL := scheme + "://" + address
	tlsConfig, err := verifyingTLSConfig(dialURL, nil)
	require.NoError(t, err)
	filter, err := parseGroupFilter(defaultGroupFilter)
	require.NoError(t, err)
	return ldapConfig{name: "corp", dialURL: dialURL, tls: startTLS, tlsConfig: tlsConfig,
		bindDN: adminDN, bindSecret: "bind-secret", baseDN: "dc=example", groupBaseDN: "dc=example",
		groupFilter: filter, groupNameAttr: defaultGroupNameAttribute}
}

// A server that takes the connection and then says nothing, or goes away, ends
// the sign-in as LDAPUnavailable at the limit, wherever the exchange stands.
func TestLoginEndsWhenTheServerStopsAnswering(t *testing.T) {
	silent := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	cases := []struct {
		name     string
		serve    func(net.Conn)
		scheme   string
		startTLS bool
	}{
		{name: "no answer to the bind", serve: silent, scheme: "ldap"},
		{name: "no answer to StartTLS", serve: silent, scheme: "ldap", startTLS: true},
		{name: "no TLS handshake after StartTLS", scheme: "ldap", startTLS: true, serve: func(c net.Conn) {
			_, _ = c.Read(make([]byte, 1024))
			_, _ = c.Write(startTLSAccepted)
			silent(c)
		}},
		{name: "no TLS handshake with ldaps", serve: silent, scheme: "ldaps"},
		{name: "the connection closes under the bind", scheme: "ldap", serve: func(c net.Conn) {
			_, _ = c.Read(make([]byte, 1024))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := dial
			dial = func(url string, c *tls.Config) (ldap.Client, error) {
				return connect(url, c, 300*time.Millisecond, 600*time.Millisecond)
			}
			t.Cleanup(func() { dial = orig })
			cfg := testConfig(t, listen(t, tc.serve), tc.scheme, tc.startTLS)

			done := make(chan error, 1)
			go func() { _, err := doLogin("alice", "pw", cfg); done <- err }()
			select {
			case err := <-done:
				code, cause := causeOf(t, err)
				assert.Equal(t, http.StatusInternalServerError, code)
				assert.Equal(t, string(CauseLDAPUnavailable), cause)
			case <-time.After(10 * time.Second):
				t.Fatal("the sign-in still waits for the server")
			}
		})
	}
}

// Nothing listening, an unknown scheme and no URL at all are the same failure.
func TestConnectRefusesWhatItCannotReach(t *testing.T) {
	for _, u := range []string{"ldap://127.0.0.1:1", "ldap://[::1]:1", "ldaps://127.0.0.1:1", "nope://127.0.0.1:1", "://"} {
		_, err := connect(u, &tls.Config{MinVersion: tls.VersionTLS12}, time.Second, time.Second)
		assert.True(t, ldap.IsErrorWithCode(err, ldap.ErrorNetwork), "%s: %v", u, err)
	}
}

// Without a bindDN and a password authn searches anonymously; the person's own
// bind never does. With only one of the two it binds with what it has.
//
// okf-feature: ldap-sign-in
func TestBindForSearch(t *testing.T) {
	run := func(bindDN, secret string) *fakeLDAP {
		f := &fakeLDAP{entries: 1}
		orig := dial
		dial = func(string, *tls.Config) (ldap.Client, error) { return f, nil }
		t.Cleanup(func() { dial = orig })
		cfg := testConfig(t, "ldap.example:389", "ldap", false)
		cfg.bindDN, cfg.bindSecret = bindDN, secret
		_, _ = doLogin("alice", "pw", cfg)
		return f
	}

	f := run("", "")
	assert.Equal(t, []string{"anonymous bind", "search", "bind", "search"}, f.ops)
	assert.Equal(t, []string{aliceDN}, f.binds, "the person binds with their own DN")
	assert.Equal(t, []string{"pw"}, f.passwords)

	f = run(adminDN, "")
	assert.Equal(t, "bind", f.ops[0], "a bindDN without a password isn't an anonymous bind")
	f = run("", "secret")
	assert.Equal(t, "bind", f.ops[0])
}

// A connection lost under the second bind is the server's failure for a known
// and an unknown user alike.
func TestConnectionLostUnderTheSecondBind(t *testing.T) {
	for _, lost := range []error{ldapErr(ldap.ErrorNetwork), errors.New("unable to read LDAP response packet: EOF")} {
		for name, f := range map[string]*fakeLDAP{
			"known":   {entries: 1, userBind: lost},
			"unknown": {absentBind: lost},
		} {
			orig := dial
			dial = func(string, *tls.Config) (ldap.Client, error) { return f, nil }
			_, err := doLogin("alice", "pw", testConfig(t, "ldap.example:389", "ldap", false))
			dial = orig
			code, cause := causeOf(t, err)
			assert.Equal(t, http.StatusInternalServerError, code, name)
			assert.Equal(t, string(CauseLDAPUnavailable), cause, name)
		}
	}
}
