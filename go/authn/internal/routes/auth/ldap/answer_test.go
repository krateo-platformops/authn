package ldap

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/logtest/gentest"
	"k8s.io/client-go/rest"
)

func TestAnswerHasTheKubeconfigOnlyWhenSwitchedOn(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	orig := dial
	dial = func(string, *tls.Config) (ldap.Client, error) { return &fakeLDAP{entries: 1}, nil }
	t.Cleanup(func() { dial = orig })
	key := testKey(t)
	gentest.CheckAnswer(t, key, &fakeGenerator{}, func(gen kubeconfig.Generator, rec *auditlog.Recorder, on bool) (http.Handler, *http.Request) {
		srv := fakeAPIServer(t, 200, 200, fakeDialURL, "")
		req := httptest.NewRequest(http.MethodPost, Path+"?name=corp", strings.NewReader(`{"username":"alice","password":"pw"}`))
		req.Header.Set("Content-Type", "application/json")
		return Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, Audit: rec, JwtDuration: time.Hour,
			JwtPrivateKey: key, JwtKeyID: "k", ReturnKubeconfig: on}).Handler(), req
	})
}
