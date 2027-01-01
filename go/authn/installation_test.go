package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/installations"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// The real binary: a second installation exits with refuse, having asked the
// cluster for nothing but the ClusterRoleBindings, and runs with report and
// when the bindings can't be read. The bindings are the chart's own.
//
// okf-feature: one-installation
func TestStartOfASecondInstallation(t *testing.T) {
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
	keyFile := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600))

	// startAuthn runs in krateo-system.
	list := func(change func(*rbacv1.ClusterRoleBinding)) []byte {
		var l rbacv1.ClusterRoleBindingList
		l.APIVersion, l.Kind = "rbac.authorization.k8s.io/v1", "ClusterRoleBindingList"
		for ns, age := range map[string]time.Duration{"krateo-system": time.Hour, "elsewhere": 2 * time.Hour} {
			b := chartBinding(t, "--namespace", ns)
			b.CreationTimestamp = metav1.NewTime(time.Now().Add(-age))
			if ns == "krateo-system" && change != nil {
				change(&b)
			}
			l.Items = append(l.Items, b)
		}
		body, err := json.Marshal(l)
		require.NoError(t, err)
		return body
	}
	takesOver := func(b *rbacv1.ClusterRoleBinding) {
		b.Annotations = chartBinding(t, "--set", "oneInstallation.takeOverFrom=elsewhere").Annotations
	}

	for name, tc := range map[string]struct {
		mode       string
		change     func(*rbacv1.ClusterRoleBinding)
		unreadable bool
		exits      bool
		want       string
	}{
		"refuse":                    {mode: "refuse", exits: true, want: `the one in namespace \"elsewhere\"`},
		"refuse, taking over":       {mode: "refuse", change: takesOver, want: `"installation":"first"`},
		"refuse, bindings withheld": {mode: "refuse", unreadable: true, want: `"installation":"unknown"`},
		"report":                    {mode: "report", want: `"installation":"second"`},
		"not a mode":                {mode: "on", exits: true, want: "off, report or refuse"},
	} {
		t.Run(name, func(t *testing.T) {
			body := list(tc.change)
			var mu sync.Mutex
			var asked []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				asked = append(asked, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if tc.unreadable || !strings.HasSuffix(r.URL.Path, "/clusterrolebindings") {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
			}))
			defer srv.Close()
			kc := filepath.Join(t.TempDir(), "kubeconfig")
			require.NoError(t, os.WriteFile(kc, []byte(strings.ReplaceAll(kubeconfigYAML, "https://127.0.0.1:1", srv.URL)), 0o600))

			out, exited := startAuthn(t, bin, 12*time.Second, "--kubeconfig", kc, "--jwt-kid", "k", "--jwt-sign-key-file", keyFile,
				"--port", free(t), "--internal-port", free(t), "--edge-port", free(t), "--one-installation-mode", tc.mode)
			assert.Equal(t, tc.exits, exited, out)
			assert.Contains(t, out, tc.want)
			assert.Equal(t, !tc.exits, strings.Contains(out, "server is ready"), out)
			if tc.exits {
				mu.Lock()
				defer mu.Unlock()
				for _, a := range asked {
					assert.Equal(t, "GET /apis/rbac.authorization.k8s.io/v1/clusterrolebindings", a)
				}
			}
		})
	}
}

// chartBinding is the ClusterRoleBinding of authn's ServiceAccount, as the chart renders it.
func chartBinding(t *testing.T, flags ...string) rbacv1.ClusterRoleBinding {
	t.Helper()
	out, err := renderChartWith(t, flags)
	require.NoError(t, err, out)
	var found []rbacv1.ClusterRoleBinding
	for _, d := range strings.Split(out, "\n---") {
		var b rbacv1.ClusterRoleBinding
		if yaml.Unmarshal([]byte(d), &b) == nil && b.Kind == "ClusterRoleBinding" && len(b.Labels) > 0 {
			found = append(found, b)
		}
	}
	require.Len(t, found, 1)
	return found[0]
}

// okf-feature: one-installation
func TestChartOneInstallation(t *testing.T) {
	// Off, the objects are what they were.
	for _, flags := range [][]string{nil, {"--set-json", "oneInstallation=null"}, {"--set", "oneInstallation.mode=off"}} {
		out, err := renderChartWith(t, flags)
		require.NoError(t, err, out)
		assert.NotContains(t, out, "AUTHN_ONE_INSTALLATION_MODE", "%v", flags)
		assert.NotContains(t, out, "terminationMessagePolicy", "%v", flags)
		assert.NotContains(t, out, installations.TakeOverAnnotation, "%v", flags)
	}
	for mode, status := range map[string]bool{"report": false, "refuse": true} {
		out, err := renderChartWith(t, []string{"--set", "oneInstallation.mode=" + mode})
		require.NoError(t, err, out)
		assert.Contains(t, out, `AUTHN_ONE_INSTALLATION_MODE: "`+mode+`"`)
		assert.Equal(t, status, strings.Contains(out, "terminationMessagePolicy: FallbackToLogsOnError"), mode)
	}
	b := chartBinding(t, "--namespace", "new", "--set", "oneInstallation.takeOverFrom=old")
	assert.Equal(t, "old", b.Annotations[installations.TakeOverAnnotation])
	assert.Equal(t, "new", b.Subjects[0].Namespace)

	for _, bad := range []string{`oneInstallation={"mode":"on"}`, `oneInstallation={"mode":false}`, `oneInstallation={"takeOverFrom":"Not a name"}`,
		`oneInstallation={"other":1}`, `env={"AUTHN_ONE_INSTALLATION_MODE":"off"}`} {
		_, err := renderChartWith(t, []string{"--set-json", bad})
		assert.Error(t, err, bad)
	}
}
