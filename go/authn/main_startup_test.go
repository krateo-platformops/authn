package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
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

// A ServiceAccount mapping whose group, or name, falls under a reserved prefix
// (built-in or configured) refuses start, naming the prefix and the mapping.
func TestCheckMappingsAgainstReservedPrefixes(t *testing.T) {
	mapping := func(name string, groups ...string) sav1alpha1.ServiceAccount {
		m := sav1alpha1.ServiceAccount{Spec: sav1alpha1.ServiceAccountSpec{Groups: groups}}
		m.Name = name
		return m
	}
	for name, tc := range map[string]struct {
		m       sav1alpha1.ServiceAccount
		prefix  []string
		refused bool
		names   []string
	}{
		"a configured platform family":    {mapping("cdc-sa", "krateo:cdc:readers"), []string{"krateo:cdc:"}, true, []string{`"cdc-sa"`, `"krateo:cdc:"`}},
		"the built-in krateo:pam:":        {mapping("p", "krateo:pam:ops"), nil, true, []string{`"p"`, `"krateo:pam:"`}},
		"a reserved username prefix":      {mapping("krateo:pam:ci"), nil, true, []string{`"krateo:pam:ci"`, `"krateo:pam:"`}},
		"control: another family":         {mapping("s", "krateo:services:x", "devs"), []string{"krateo:cdc:"}, false, nil},
		"control: configured, unreserved": {mapping("cdc-sa", "krateo:cdc:readers"), nil, false, nil},
	} {
		err := checkMappingsAgainstPolicies([]sav1alpha1.ServiceAccount{tc.m}, tc.prefix)
		if !tc.refused {
			assert.NoError(t, err, name)
			continue
		}
		require.Error(t, err, name)
		for _, n := range tc.names {
			assert.Contains(t, err.Error(), n, name)
		}
	}
}

const kubeconfigYAML = `apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://127.0.0.1:1"}}]
users: [{name: u, user: {token: x}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
current-context: c
`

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
	kubeconfig := write("kubeconfig", kubeconfigYAML)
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

	// ServiceAccount mappings are listed from the apiserver at start. A fake
	// one answers the list; the real binary must refuse a mapping under a
	// reserved prefix, and only that one (the controls).
	mappings := func(groups string) string {
		return `{"apiVersion":"serviceaccount.authn.krateo.io/v1alpha1","kind":"ServiceAccountList","items":[` +
			`{"apiVersion":"serviceaccount.authn.krateo.io/v1alpha1","kind":"ServiceAccount","metadata":{"name":"cdc-sa","namespace":"krateo-system"},"spec":{"groups":` + groups + `}}]}`
	}
	fakeAPI := func(body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/serviceaccounts") {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)
		return write("kc-"+strconv.Itoa(len(body))+".yaml", strings.ReplaceAll(kubeconfigYAML, "https://127.0.0.1:1", srv.URL))
	}
	withAPI := func(kc string, extra ...string) []string {
		return append([]string{"--kubeconfig", kc, "--jwt-kid", "k", "--jwt-sign-key-file", keyFile,
			"--port", free(t), "--internal-port", free(t), "--public-url", "https://authn.example"}, extra...)
	}
	const cdcPolicies = `{"reservedPrefixes":["krateo:cdc:"],"policies":[]}`
	out, exited := startAuthn(t, bin, 60*time.Second, withAPI(fakeAPI(mappings(`["krateo:cdc:readers"]`)), "--delegation-policies-file", write("cdc.json", cdcPolicies))...)
	assert.True(t, exited, "a mapping under a reserved prefix: authn exits at start\n%s", out)
	assert.Contains(t, out, "ServiceAccount mappings and delegation policies")
	assert.Contains(t, out, `\"cdc-sa\"`)
	assert.Contains(t, out, `\"krateo:cdc:\"`)
	out, _ = startAuthn(t, bin, 4*time.Second, withAPI(fakeAPI(mappings(`["krateo:services:x"]`)), "--delegation-policies-file", write("cdc2.json", cdcPolicies))...)
	assert.NotContains(t, out, "ServiceAccount mappings and delegation policies", "control: a mapping outside the reserved prefixes\n%s", out)

	// Control: good files, same arguments. It must not exit for these reasons.
	out, exited = startAuthn(t, bin, 4*time.Second, args("--delegation-policies-file", write("good.json", goodPolicies))...)
	assert.NotContains(t, out, "loading the delegation policies", "control\n%s", out)
	assert.NotContains(t, out, "OAuth clients and delegation policies", "control")
	t.Logf("control: exited on its own=%v, output:\n%s", exited, out)
}
