package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/credentialreaders"
	"github.com/krateo-platformops/authn/internal/credentialreaders/readerstest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certv1 "k8s.io/api/certificates/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
)

// readersCluster serves over HTTP what a sign-in asks of the API server: the
// Roles and Secrets of api, a signer, and the User alice. Everything else isn't
// there.
//
// hangs says which requests get no answer; nil: none.
func readersCluster(t *testing.T, api *readerstest.API, hangs func(*http.Request) bool) *rest.Config {
	t.Helper()
	objects := api.Client()
	signer, _ := configtest.FakeSigner(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hangs != nil && hangs(r) {
			_, _ = io.Copy(io.Discard, r.Body) // else the server doesn't see the client leave
			<-r.Context().Done()
			return
		}
		if q := r.URL.Query(); strings.HasSuffix(r.URL.Path, "/certificatesigningrequests") && q.Get("watch") != "" && q.Get("sendInitialEvents") == "" {
			// A watch is answered at once, without an event: client-go's wait for a
			// certificate ends only when its watch has been answered.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		out, err := serveReadersCluster(objects, signer, r)
		code := http.StatusOK
		if r.Method == http.MethodPost {
			code = http.StatusCreated
		}
		if err != nil {
			var st apierrors.APIStatus
			if !errors.As(err, &st) {
				st = apierrors.NewInternalError(err)
			}
			s := st.Status()
			s.Kind, s.APIVersion = "Status", "v1"
			code, out = int(s.Code), s
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL}
}

func serveReadersCluster(objects, signer kubernetes.Interface, r *http.Request) (any, error) {
	ctx := r.Context()
	seg := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	last := seg[len(seg)-1]
	missing := apierrors.NewNotFound(schema.GroupResource{Resource: "things"}, last)
	// client-go's typed clients send protobuf, plumbing's REST client JSON.
	body := func(into runtime.Object) error {
		b, err := io.ReadAll(r.Body)
		if err == nil {
			_, _, err = scheme.Codecs.UniversalDeserializer().Decode(b, nil, into)
		}
		return err
	}
	csrs := signer.CertificatesV1().CertificateSigningRequests()
	has := func(s string) bool { return slices.Contains(seg, s) }
	switch {
	case has("certificatesigningrequests"):
		switch {
		case r.Method == http.MethodDelete:
			return metav1.Status{Status: metav1.StatusSuccess}, csrs.Delete(ctx, last, metav1.DeleteOptions{})
		case r.Method == http.MethodGet && last != "certificatesigningrequests":
			return csrs.Get(ctx, last, metav1.GetOptions{})
		case r.Method == http.MethodGet && r.URL.Query().Get("watch") != "":
			return nil, apierrors.NewInvalid(schema.GroupKind{Kind: "ListOptions"}, "", nil) // with sendInitialEvents: the client lists instead
		case r.Method == http.MethodGet:
			return csrs.List(ctx, metav1.ListOptions{FieldSelector: r.URL.Query().Get("fieldSelector")})
		}
		csr := &certv1.CertificateSigningRequest{}
		if err := body(csr); err != nil {
			return nil, err
		}
		if last == "approval" {
			return csrs.UpdateApproval(ctx, csr.Name, csr, metav1.UpdateOptions{})
		}
		return csrs.Create(ctx, csr, metav1.CreateOptions{})
	case has("secrets"):
		secrets := objects.CoreV1().Secrets(readerstest.Namespace)
		if last == "secrets" && r.Method == http.MethodGet {
			return secrets.List(ctx, metav1.ListOptions{})
		}
		if r.Method == http.MethodGet {
			return secrets.Get(ctx, last, metav1.GetOptions{})
		}
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			return nil, missing
		}
		sec := &corev1.Secret{}
		if err := body(sec); err != nil {
			return nil, err
		}
		if r.Method == http.MethodPut {
			return secrets.Update(ctx, sec, metav1.UpdateOptions{})
		}
		return secrets.Create(ctx, sec, metav1.CreateOptions{})
	case has("roles"):
		roles := objects.RbacV1().Roles(readerstest.Namespace)
		if r.Method == http.MethodGet {
			return roles.Get(ctx, last, metav1.GetOptions{})
		}
		role := &rbacv1.Role{}
		if err := body(role); err != nil {
			return nil, err
		}
		return roles.Update(ctx, role, metav1.UpdateOptions{})
	case has("leases"):
		leases := signer.CoordinationV1().Leases(readerstest.Namespace)
		if r.Method == http.MethodGet {
			return leases.Get(ctx, last, metav1.GetOptions{})
		}
		lease := &coordinationv1.Lease{}
		if err := body(lease); err != nil {
			return nil, err
		}
		if r.Method == http.MethodPut {
			return leases.Update(ctx, lease, metav1.UpdateOptions{})
		}
		return leases.Create(ctx, lease, metav1.CreateOptions{})
	case last == "clusterrolebindings":
		return rbacv1.ClusterRoleBindingList{}, nil
	case last == "rolebindings":
		return rbacv1.RoleBindingList{}, nil
	case has("configmaps"):
		return corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: last, Namespace: readerstest.Namespace}, Data: map[string]string{"ca.crt": "ca"}}, nil
	case has("users") && last == "alice":
		return json.RawMessage(`{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"User","metadata":{"name":"alice","namespace":"` + readerstest.Namespace + `"},` +
			`"spec":{"displayName":"Alice","groups":["devs"],"passwordRef":{"name":"alice-password","namespace":"` + readerstest.Namespace + `","key":"password"}}}`), nil
	}
	return nil, missing
}

// whenAnswered calls do before the first byte of the answer leaves.
type whenAnswered struct {
	http.ResponseWriter
	do func()
}

func (w *whenAnswered) WriteHeader(code int) {
	if w.do != nil {
		w.do()
		w.do = nil
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *whenAnswered) Write(b []byte) (int, error) {
	if w.do != nil {
		w.do()
		w.do = nil
	}
	return w.ResponseWriter.Write(b)
}

// Through what main builds and the routes it serves: when a sign-in is answered,
// the names of the person's credentials are in a Role. So are a step-up's and a
// delegated one's when they are issued, with the marks authn really writes, and a
// service identity's never is. Without Roles nothing is asked for them.
func TestTheNameIsInTheRoleBeforeTheSignInIsAnswered(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, readerstest.Namespace)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	var roles []string
	for i := range 16 {
		roles = append(roles, fmt.Sprintf("authn-credential-readers-%d", i))
	}

	for _, naming := range []storage.Naming{{}, {Exact: true}} {
		for _, on := range []bool{true, false} {
			t.Run(fmt.Sprintf("exact=%v, readers=%v", naming.Exact, on), func(t *testing.T) {
				api := readerstest.New(roles...)
				api.PutSecret(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-password"}, Data: map[string][]byte{"password": []byte("s3cret")}})
				listed := func() (out []string) {
					for _, r := range roles {
						out = append(out, api.Names(r)...)
					}
					slices.Sort(out)
					return out
				}
				cfg := componentConfig{
					RestConfig: readersCluster(t, api, nil), Naming: naming, Log: zerolog.Nop(),
					KubernetesURL: "https://k8s.example", ClusterName: "krateo", CertDuration: time.Hour,
					SelfUsername: "authn", StorageNamespace: readerstest.Namespace, ServiceCertDuration: time.Hour, RenewalThreshold: 0.5,
				}
				if on {
					cfg.ReaderRoles = roles
				}
				comps := newComponents(cfg)
				assert.Equal(t, on, comps.ReconcileReaders != nil, "the leader's")
				healthy := int32(1)
				all, err := buildRoutes(routeOptions{RestConfig: cfg.RestConfig, Generator: comps.Generator, PrivateKey: key, KeyID: "k",
					JwtDuration: time.Hour, ServiceAccountAudience: "authn", SelfUsername: "authn", SnowplowURL: "http://127.0.0.1:1", Healthy: &healthy, Version: "test", ServiceName: "authn", Naming: naming})
				require.NoError(t, err)

				req := httptest.NewRequest(http.MethodGet, "/basic/login", nil)
				req.SetBasicAuth("alice", "s3cret")
				rec := httptest.NewRecorder()
				var atTheAnswer []string
				routes.Serve(all, zerolog.Nop()).ServeHTTP(&whenAnswered{ResponseWriter: rec, do: func() { atTheAnswer = listed() }}, req)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				want := []string{"alice-clientconfig", "alice-clientconfig-stepup"}
				if !on {
					want = nil
				}
				assert.Equal(t, want, atTheAnswer)

				person := func(name string) userinfo.Info {
					u := userinfo.NewDefaultUser(name, "1", []string{"devs"}, nil)
					u.Subject = userinfo.Subject{Issuer: "idp", ID: "sub-" + name}
					return u
				}
				up, err := comps.Generator.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("bob"), 2), 15*time.Minute)
				require.NoError(t, err)
				delegated, err := comps.Generator.GenerateDelegated(storage.StrategyOIDC, userinfo.NewDelegatedUser(person("carol")), "dispatcher", "claim", 5*time.Minute)
				require.NoError(t, err)
				_, err = comps.Generator.Generate(storage.StrategyServiceAccount, person("svc"), kubeconfig.AsPrincipal("service"))
				require.NoError(t, err)
				if on {
					want = append(want, up.Secret.Name, delegated.Secret.Name)
				}
				assert.ElementsMatch(t, want, listed())
				if on {
					// The leader finds what the requests wrote, and nothing to write.
					api.Calls()
					res, _, err := comps.ReconcileReaders.Pass(t.Context(), nil)
					require.NoError(t, err)
					assert.Equal(t, 3, res.Credentials)
					assert.Zero(t, readerstest.Writes(api.Calls()))
				} else {
					for _, c := range api.Calls() {
						assert.NotContains(t, c, "roles")
					}
				}
			})
		}
	}
}

// readersComponents are what newComponents builds for a cluster with roles.
func readersComponents(rc *rest.Config, self string, roles []string) components {
	return newComponents(componentConfig{
		RestConfig: rc, Naming: storage.Naming{Exact: true}, Log: zerolog.Nop(),
		KubernetesURL: "https://k8s.example", ClusterName: "krateo", CertDuration: time.Hour,
		SelfUsername: self, StorageNamespace: readerstest.Namespace, ServiceCertDuration: time.Hour, RenewalThreshold: 0.5,
		ReaderRoles: roles,
	})
}

func readersPerson(name string) userinfo.Info {
	u := userinfo.NewDefaultUser(name, "1", []string{"devs"}, nil)
	u.Subject = userinfo.Subject{Issuer: "idp", ID: "sub-" + name}
	return userinfo.NewHumanUser(u)
}

// An API server that doesn't answer for the Roles delays a sign-in by the
// deadline, and the sign-in is answered as ever.
func TestASignInIsAnsweredWhenTheRolesHang(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, readerstest.Namespace)
	api := readerstest.New("r")
	rc := readersCluster(t, api, func(r *http.Request) bool { return strings.Contains(r.URL.Path, "/roles/") })
	began := time.Now()
	issued, err := readersComponents(rc, "authn", []string{"r"}).Generator.Generate(storage.StrategyOIDC, readersPerson("bob"))
	took := time.Since(began)
	require.NoError(t, err)
	assert.Equal(t, "bob-clientconfig", issued.Secret.Name)
	assert.NotEmpty(t, issued.Kubeconfig)
	assert.GreaterOrEqual(t, took, credentialreaders.Deadline, "it waited for the Role")
	assert.Less(t, took, credentialreaders.Deadline+3*time.Second)
}

// The requests' client has no limit of its own: with client-go's 5 requests a
// second, sign-ins at the same moment would not write their names in time. The
// leader's keeps it. Both know authn's own username.
func TestTheReadersClients(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, readerstest.Namespace)
	var roles, want []string
	for i := range 16 {
		roles = append(roles, fmt.Sprintf("r-%d", i))
	}
	api := readerstest.New(roles...)
	comps := readersComponents(readersCluster(t, api, nil), "idp", roles)
	var wg sync.WaitGroup
	for i := range 20 {
		u := fmt.Sprintf("user-%02d", i)
		want = append(want, u+"-clientconfig", u+"-clientconfig-stepup")
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := comps.Generator.Generate(storage.StrategyOIDC, readersPerson(u))
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	listed := func() (out []string) {
		for _, r := range roles {
			out = append(out, api.Names(r)...)
		}
		return out
	}
	assert.ElementsMatch(t, want, listed())

	// A pass reads 16 Roles and the Secrets: 10 requests at once and then 5 a second.
	api.PutSecret(readerstest.StepUp(t, storage.Naming{Exact: true}, "idp"))
	began := time.Now()
	_, _, err := comps.ReconcileReaders.Pass(t.Context(), nil)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, time.Since(began), time.Second, "the leader's client has client-go's limit")
	assert.ElementsMatch(t, want, listed(), "authn's own name isn't there")
}

// The real binary: main reads the Roles from the environment, hands them to what
// signs people in, and starts the leader's pass.
func TestMainKeepsTheReadersRoles(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	api := readerstest.New("r")
	rc := readersCluster(t, api, nil)
	api.PutSecret(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-password"}, Data: map[string][]byte{"password": []byte("s3cret")}})
	api.PutSecret(readerstest.Session(t, storage.Naming{}, "carol"))
	api.PutSecret(readerstest.StepUp(t, storage.Naming{}, "idp"))

	dir := t.TempDir()
	bin := filepath.Join(dir, "authn")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Stderr = os.Stderr
	require.NoError(t, build.Run())
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyFile, kubeconfigFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "kubeconfig")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600))
	require.NoError(t, os.WriteFile(kubeconfigFile, []byte(strings.Replace(kubeconfigYAML, "https://127.0.0.1:1", rc.Host, 1)), 0o600))

	port := free(t)
	cmd := exec.CommandContext(t.Context(), bin, "--kubeconfig", kubeconfigFile, "--jwt-kid", "k", "--jwt-sign-key-file", keyFile,
		"--namespace", readerstest.Namespace, "--port", port, "--internal-port", free(t), "--edge-port", free(t))
	cmd.Env = append(os.Environ(), credentialreaders.EnvRoles+`=["r"]`, util.NamespaceEnvVar+"="+readerstest.Namespace, "AUTHN_USERNAME=idp", "AUTHN_KUBECONFIG_SERVER_URL=https://k8s.example")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	require.NoError(t, cmd.Start())
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(out.String())
		}
	}()

	// The pass at the start, whose one write has every name it adds.
	require.Eventually(t, func() bool { return len(api.Names("r")) > 0 }, 60*time.Second, 100*time.Millisecond, "the leader's pass")
	assert.Equal(t, []string{"carol-clientconfig", "carol-clientconfig-stepup"}, api.Names("r"), "and not authn's own")

	// The next pass is minutes away: alice's name can only come from her sign-in.
	require.Eventually(t, func() bool {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/basic/login", nil)
		if err != nil {
			return false
		}
		req.SetBasicAuth("alice", "s3cret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 30*time.Second, 200*time.Millisecond, "the sign-in")
	assert.Equal(t, []string{"alice-clientconfig", "alice-clientconfig-stepup", "carol-clientconfig", "carol-clientconfig-stepup"}, api.Names("r"))
}
