package config

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

// A signer that never issues: the caller reads authn's answer before the
// server's write timeout closes the connection, nothing is stored, and the CSR
// is gone (authn#287). It waited 5 minutes, past the server's 50 seconds.
func TestIssuanceAnswersBeforeTheServersLimit(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	store := &recordingStore{}
	csrs := fake.NewClientset()
	gen := NewGenerator(&rest.Config{Host: "https://unreachable.invalid"}, CAData("ca"), KubernetesURL("https://k8s.example"),
		CertDuration(time.Hour), Storage(store), Lookup(&fakeLookup{}), CSRClient(csrs))

	const wait = 300 * time.Millisecond
	limit := answerby.Reserve + wait
	srv := httptest.NewUnstartedServer(answerby.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := gen.Generate(storage.StrategyOIDC, userAs("alice", "kc", "1", "devs"), AnswerTo(r.Context()))
		if err == nil {
			t.Error("issued without a certificate")
			return
		}
		st := status.FromError(status.IssueFailure("clientconfig", err))
		w.WriteHeader(st.Code)
		_, _ = io.WriteString(w, st.Message)
	}), limit))
	srv.Config.WriteTimeout = limit
	srv.Start()
	defer srv.Close()

	start := time.Now()
	res, err := srv.Client().Get(srv.URL)
	require.NoError(t, err, "the caller is answered")
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusInternalServerError, res.StatusCode)
	assert.Contains(t, string(body), "timed out")
	assert.GreaterOrEqual(t, time.Since(start), wait, "it did wait for the signer")
	assert.Less(t, time.Since(start), limit)
	assert.Empty(t, store.puts, "nothing is stored")
	left, err := csrs.CertificatesV1().CertificateSigningRequests().List(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	assert.Empty(t, left.Items, "the CSR is deleted")
}

// A request that has no time left asks nothing of the cluster.
func TestIssuanceWithNoTimeLeft(t *testing.T) {
	csrs := fake.NewClientset()
	_, _, _, err := ClientCertificate(csrs, zerolog.Nop(), "1", "alice", []string{"devs"}, time.Hour, time.Now().Add(-time.Second))
	require.ErrorContains(t, err, "no time left")
	assert.Empty(t, csrs.Actions())
}
