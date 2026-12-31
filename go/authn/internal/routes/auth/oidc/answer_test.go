package oidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/logtest/gentest"
)

func TestAnswerHasTheKubeconfigOnlyWhenSwitchedOn(t *testing.T) {
	key := failureKey(t)
	gentest.CheckAnswer(t, key, &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}, func(gen kubeconfig.Generator, rec *auditlog.Recorder, on bool) (http.Handler, *http.Request) {
		req := httptest.NewRequest(http.MethodGet, Path+"?name=kc", nil)
		req.Header.Set("X-Auth-Code", "code")
		req.Header.Set("X-Code-Verifier", testCodeVerifier)
		return Login(t.Context(), oidcEnv(t, "", sentinelClaims(nil)), LoginOptions{KubeconfigGenerator: gen, Audit: rec, JwtDuration: time.Hour,
			JwtPrivateKey: key, JwtKeyID: "k", ReturnKubeconfig: on}).Handler(), req
	})
}
