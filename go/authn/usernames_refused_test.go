package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// With no list the ConfigMap has neither key, so an upgrade changes nothing.
//
// okf-feature: refused-usernames
func TestChartRefusedNamesDefaults(t *testing.T) {
	for _, flags := range [][]string{nil, {"--set-json", "usernames=null"}, {"--set-json", "usernames.refusedPrefixes=[]"}} {
		out, err := renderChartWith(t, flags)
		require.NoError(t, err, out)
		data := configMapData(t, out)
		assert.NotContains(t, data, envRefusedPrefixes)
		assert.NotContains(t, data, envRefusedParts)
		assert.NotContains(t, out, "refused", "no trace in the rendered text: the pod's checksum is taken from it")
	}
	n, err := loadRefusedNames("", "")
	require.NoError(t, err)
	assert.False(t, n.Refuses("team-a"))
}

// What the chart renders is what authn loads, each list under its own key.
//
// okf-feature: refused-usernames
func TestChartRefusedNamesRenderWhatAuthnLoads(t *testing.T) {
	out, err := renderChartWith(t, []string{"--set-json", `usernames={"refusedPrefixes":["team-","x"],"refusedParts":["-ops-"]}`})
	require.NoError(t, err, out)
	data := configMapData(t, out)
	assert.Equal(t, `["team-","x"]`, data[envRefusedPrefixes])
	assert.Equal(t, `["-ops-"]`, data[envRefusedParts])
	n, err := loadRefusedNames(data[envRefusedPrefixes].(string), data[envRefusedParts].(string))
	require.NoError(t, err)
	for name, want := range map[string]bool{"team-a": true, "a-team-b": false, "xa": true, "ax": false, "a-ops-b": true, "alice": false} {
		assert.Equal(t, want, n.Refuses(name), name)
	}
}

// The schema refuses what authn refuses to start with, and no more.
func TestChartRefusedNamesSchemaAgreesWithAuthn(t *testing.T) {
	load := map[string]func(string) error{
		"refusedPrefixes": func(l string) error { _, err := loadRefusedNames(l, ""); return err },
		"refusedParts":    func(l string) error { _, err := loadRefusedNames("", l); return err },
	}
	for entries, bad := range map[string][2]bool{ // refused as prefixes, as parts
		`[""]`: {true, true}, `["Team-"]`: {true, true}, `["team."]`: {true, true}, `["team *"]`: {true, true}, `["a\n"]`: {true, true},
		`["team-",""]`: {true, true}, `[1]`: {true, true}, `"team-"`: {true, true}, `["` + strings.Repeat("a", 57) + `"]`: {true, true},
		`["-team"]`: {true, false}, `["-"]`: {true, false},
		`["team-"]`: {}, `["a--b"]`: {}, `["0"]`: {}, `["` + strings.Repeat("a", 56) + `"]`: {},
	} {
		for i, key := range []string{"refusedPrefixes", "refusedParts"} {
			out, err := renderChartWith(t, []string{"--set-json", "usernames." + key + "=" + entries})
			assert.Equal(t, bad[i], err != nil, "%s %s: %s", key, entries, out)
			assert.Equal(t, bad[i], load[key](entries) != nil, "%s %s at start", key, entries)
		}
	}
	out, err := renderChartWith(t, []string{"--set-json", `usernames.other=1`})
	require.Error(t, err, out)
	for _, k := range []string{envRefusedPrefixes, envRefusedParts} {
		out, err := renderChart(t, "env."+k+"=x")
		require.Error(t, err, k)
		assert.Contains(t, out, "a ConfigMap can't hold the key twice")
	}
}

// main hands the lists to the login generator, to the check and the reserve of a
// username, and to the pass over the basic Users.
func TestRefusedNamesReachEveryComponent(t *testing.T) {
	names, err := loadRefusedNames(`["team-"]`, "")
	require.NoError(t, err)

	t.Run("the generator", func(t *testing.T) {
		t.Setenv(util.NamespaceEnvVar, "krateo-system")
		rc := checkAPIServer(t)
		c := newComponents(componentConfig{RestConfig: rc, Log: zerolog.Nop(), CertDuration: time.Hour, RefusedNames: names})
		u := userinfo.NewDefaultUser("team-a", "1", []string{"devs"}, nil)
		u.Subject = userinfo.Subject{Issuer: "kc", ID: "x"}
		_, err := c.Generator.Generate(storage.StrategyOIDC, u)
		assert.Equal(t, kubeconfig.RefusalReserved, kubeconfig.RefusalOf(err), "%v", err)
	})

	t.Run("the internal routes", func(t *testing.T) {
		rc := checkAPIServer(t)
		for path, want := range map[string]string{"/usernames/check": `"reason":"reserved"`, "/usernames/reserve": "NameReserved"} {
			h := auditlog.Middleware(routes.Serve(buildInternalRoutes(routeOptions{RestConfig: rc, ServiceAccountAudience: "authn", RefusedNames: names}), testLogger()))
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"username":"team-a","claimant":{"strategy":"oidc","issuer":"https://idp.example","subject":"1"}}`))
			req.Header.Set("Authorization", "Bearer t")
			resp := httptest.NewRecorder()
			h.ServeHTTP(resp, req)
			assert.Contains(t, resp.Body.String(), want, path)
		}
	})

	t.Run("the pass over the basic Users", func(t *testing.T) {
		t.Setenv("POD_NAMESPACE", "krateo-system")
		const users = "/apis/basic.authn.krateo.io/v1alpha1/namespaces/krateo-system/users"
		const user = `{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"User","metadata":{"name":"team-a","namespace":"krateo-system"},"spec":{}}`
		written := make(chan string, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == users:
				_, _ = io.WriteString(w, `{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"UserList","metadata":{},"items":[`+user+`]}`)
			case r.Method == http.MethodPut && r.URL.Path == users+"/team-a/status":
				body, _ := io.ReadAll(r.Body)
				select {
				case written <- string(body):
				default:
				}
				_, _ = w.Write(body)
			default:
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
			}
		}))
		t.Cleanup(srv.Close)
		runUserStatus(t.Context(), &rest.Config{Host: srv.URL}, "krateo-system", storage.Naming{}, names, nil, zerolog.Nop())
		select {
		case body := <-written:
			assert.Contains(t, body, `"reason":"Reserved"`)
		case <-time.After(20 * time.Second):
			t.Fatal("no status was written")
		}
	})
}

// The real binary: an invalid entry makes it exit at start, saying which one;
// with valid lists it starts, and answers a check with them.
//
// okf-feature: refused-usernames
func TestStartWithRefusedNames(t *testing.T) {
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
	keyFile, kubeconfigFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "kubeconfig")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600))
	api := checkAPIServer(t)
	require.NoError(t, os.WriteFile(kubeconfigFile, []byte(strings.Replace(kubeconfigYAML, "https://127.0.0.1:1", api.Host, 1)), 0o600))
	internal := free(t)
	args := []string{"--kubeconfig", kubeconfigFile, "--jwt-kid", "k", "--jwt-sign-key-file", keyFile, "--namespace", "krateo-system",
		"--port", free(t), "--internal-port", internal, "--edge-port", free(t)}

	t.Run("an invalid entry", func(t *testing.T) {
		t.Setenv(envRefusedParts, `["-ops-","Ops"]`)
		out, exited := startAuthn(t, bin, 60*time.Second, args...)
		assert.True(t, exited, out)
		assert.Contains(t, out, "usernames.refusedParts entry 2")
		assert.NotContains(t, out, "Ops")
	})

	t.Run("valid lists", func(t *testing.T) {
		t.Setenv(envRefusedPrefixes, `["team-"]`)
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Env = append(os.Environ(), "POD_NAMESPACE=krateo-system")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		require.NoError(t, cmd.Start())
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			assert.Contains(t, out.String(), `"refusedPrefixes":1,"refusedParts":0`)
			assert.NotContains(t, out.String(), "team-", "numbers only")
		}()
		check := func(username string) (string, error) {
			req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+internal+"/usernames/check", strings.NewReader(`{"username":"`+username+`"}`))
			if err != nil {
				return "", err
			}
			req.Header.Set("Authorization", "Bearer t")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return "", err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			return string(body), err
		}
		require.Eventually(t, func() bool { _, err := check("alice"); return err == nil }, 30*time.Second, 200*time.Millisecond)
		got, err := check("team-a")
		require.NoError(t, err)
		assert.JSONEq(t, `{"available":false,"reason":"reserved"}`, got)
		got, err = check("alice")
		require.NoError(t, err)
		assert.JSONEq(t, `{"available":true}`, got)
	})
}
