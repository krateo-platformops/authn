package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/routes/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// F8: a declared OAuth client whose username or group falls under a reserved
// prefix (a delegation prefix, krateo:delegated:, krateo:pam:) refuses start.
func TestCheckClientsAgainstReservedPrefixes(t *testing.T) {
	for name, tc := range map[string]struct {
		c       token.Client
		prefix  []string
		refused bool
	}{
		"a krateo:pam: username":       {token.Client{ClientID: "c", Username: "krateo:pam:ci"}, nil, true},
		"a krateo:delegated: username": {token.Client{ClientID: "c", Username: "krateo:delegated:p:ns"}, nil, true},
		"a krateo:pam: group":          {token.Client{ClientID: "c", Username: "ci", Groups: []string{"krateo:pam:ops"}}, nil, true},
		"a delegation prefix group":    {token.Client{ClientID: "c", Username: "ci", Groups: []string{"krateo:ia:a"}}, []string{"krateo:ia:"}, true},
		"control: ordinary client":     {token.Client{ClientID: "c", Username: "ci", Groups: []string{"ci", "krateo:pamx"}}, []string{"krateo:ia:"}, false},
	} {
		err := checkClientsAgainstPolicies([]token.Client{tc.c}, tc.prefix)
		if tc.refused {
			assert.Error(t, err, name)
		} else {
			assert.NoError(t, err, name)
		}
	}
}

// free is a port nobody listens on now.
func free(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

// startAuthn runs the real binary, built from this package, until it exits or
// wait passes, and returns its output and whether it exited on its own.
func startAuthn(t *testing.T, bin string, wait time.Duration, args ...string) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Env = append(os.Environ(), "POD_NAMESPACE=krateo-system")
	err := cmd.Run()
	return out.String(), ctx.Err() == nil && err != nil
}

// A real process start: a bad policies file, or an OAuth client under a
// reserved prefix, makes authn exit at start, saying why; the same start with
// good files does not exit for that reason (it is stopped after a few seconds).
func TestStartRefusesBadDelegationConfiguration(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "authn")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Stderr = os.Stderr
	require.NoError(t, build.Run())

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		return p
	}
	keyFile := write("key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	kubeconfig := write("kubeconfig", `apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://127.0.0.1:1"}}]
users: [{name: u, user: {token: x}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
current-context: c
`)
	args := func(extra ...string) []string {
		return append([]string{"--kubeconfig", kubeconfig, "--jwt-kid", "k", "--jwt-sign-key-file", keyFile,
			"--port", free(t), "--internal-port", free(t), "--public-url", "https://authn.example"}, extra...)
	}
	const goodPolicies = `{"reservedPrefixes":["krateo:ia:"],"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:ia:","namespaces":["tenant-.*"]}]}`
	const breakout = `{"reservedPrefixes":["krateo:ia:"],"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:ia:","namespaces":["tenant-a)|(.*"]}]}`
	const notReserved = `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:ia:","namespaces":["t"]}]}`
	const systemClient = `{"clients":[{"clientId":"ci","username":"ci","groups":["system:masters"],"secretRef":{"name":"s","namespace":"krateo-system"}}]}`
	const pamClient = `{"clients":[{"clientId":"ci","username":"ci","groups":["krateo:pam:ops"],"secretRef":{"name":"s","namespace":"krateo-system"}}]}`

	for name, tc := range map[string]struct {
		extra []string
		want  string
	}{
		"a pattern that breaks out of its anchors": {args("--delegation-policies-file", write("p1.json", breakout)), "loading the delegation policies"},
		"a policy whose prefix is not reserved":    {args("--delegation-policies-file", write("p2.json", notReserved)), "loading the delegation policies"},
		"an unknown key":                           {args("--delegation-policies-file", write("p3.json", `{"policies":[],"typo":1}`)), "loading the delegation policies"},
		"an OAuth client under krateo:pam:":        {args("--oauth-clients-file", write("c1.json", pamClient)), "OAuth clients and delegation policies"},
		"an OAuth client in system:masters":        {args("--oauth-clients-file", write("c2.json", systemClient)), "loading the OAuth clients"},
		"an http public URL":                       {args("--public-url", "http://authn.example"), "the public URL"},
	} {
		out, exited := startAuthn(t, bin, 60*time.Second, tc.extra...)
		assert.True(t, exited, "%s: authn exits at start\n%s", name, out)
		assert.Contains(t, out, tc.want, name)
	}

	// Control: good files, same arguments. It must not exit for these reasons.
	out, exited := startAuthn(t, bin, 4*time.Second, args("--delegation-policies-file", write("good.json", goodPolicies))...)
	assert.NotContains(t, out, "loading the delegation policies", "control\n%s", out)
	assert.NotContains(t, out, "OAuth clients and delegation policies", "control")
	t.Logf("control: exited on its own=%v, output:\n%s", exited, out)
}
