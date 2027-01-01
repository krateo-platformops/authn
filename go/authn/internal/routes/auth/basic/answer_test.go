package basic

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/logtest/gentest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// okf-feature: client-certificate
func TestAnswerHasTheKubeconfigOnlyWhenSwitchedOn(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	gentest.CheckAnswer(t, key, &fakeGenerator{}, func(gen kubeconfig.Generator, rec *auditlog.Recorder, on bool) (http.Handler, *http.Request) {
		srv := fakeAPIServer(t, reply{code: 200, body: userAdmin}, reply{code: 200, body: secretWith("password", "s3cret")})
		req := httptest.NewRequest(http.MethodGet, Path, nil)
		req.SetBasicAuth("admin", "s3cret")
		return Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, Audit: rec, JwtDuration: time.Hour,
			JwtPrivateKey: key, JwtKeyID: "k", ReturnKubeconfig: on}).Handler(), req
	})
}

// The download signs no token, and is recorded as a sign-in all the same.
//
// okf-feature: client-certificate
func TestTheDownloadIsRecorded(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	srv := fakeAPIServer(t, reply{code: 200, body: userAdmin}, reply{code: 200, body: secretWith("password", "s3cret")})
	gen := &fakeGenerator{}
	req := httptest.NewRequest(http.MethodGet, Path+"?d", nil)
	req.SetBasicAuth("admin", "s3cret")
	w := httptest.NewRecorder()
	Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen}).Handler().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, `{}`, w.Body.String())
	assert.Equal(t, 1, gen.recorded)
}
