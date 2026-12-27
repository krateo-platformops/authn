package config

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/issuance/issuancetest"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certv1 "k8s.io/api/certificates/v1"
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
	}), limit, answerby.Public))
	srv.Config.WriteTimeout = limit
	srv.Start()
	defer srv.Close()

	start := time.Now()
	res, err := srv.Client().Get(srv.URL)
	require.NoError(t, err, "the caller is answered")
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
	assert.Equal(t, "no certificate was issued in time, try again", string(body))
	assert.GreaterOrEqual(t, time.Since(start), wait, "it did wait for the signer")
	assert.Less(t, time.Since(start), limit)
	assert.Empty(t, store.puts, "nothing is stored")
	left, err := csrs.CertificatesV1().CertificateSigningRequests().List(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	assert.Empty(t, left.Items, "the CSR is deleted")
}

// A request that has no time left asks nothing of the cluster. That is no
// timeout of the signer's, which was never asked: not answered, nor counted, as one.
func TestIssuanceWithNoTimeLeft(t *testing.T) {
	counts := issuancetest.Install(t, zerolog.Nop())
	csrs := fake.NewClientset()
	_, _, _, err := ClientCertificate(csrs, zerolog.Nop(), "1", "alice", []string{"devs"}, time.Hour, time.Now().Add(-time.Second), answerby.Public)
	require.ErrorContains(t, err, "no time left")
	assert.Empty(t, csrs.Actions())
	st := status.FromError(status.IssueFailure("clientconfig", err))
	assert.Equal(t, http.StatusInternalServerError, st.Code)
	assert.Equal(t, status.CauseIssuanceFailed, st.Details.Causes[0].Type)
	assert.Zero(t, counts()["authn.certificate.wait.timed_out public"])
}

// Every kind of issuance is counted by the listener that took its request:
// issued, or not in time. One without a request isn't counted, and neither is a
// denied CSR.
func TestIssuancesAreCountedByListener(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	const issued, timedOut = "authn.certificate.issued ", "authn.certificate.wait.timed_out "
	kinds := map[string]func(Generator, ...IssueOption) error{
		"session": func(g Generator, o ...IssueOption) error {
			_, err := g.Generate(storage.StrategyOIDC, userAs("alice", "kc", "1", "devs"), o...)
			return err
		},
		"step-up": func(g Generator, o ...IssueOption) error {
			_, err := g.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(userAs("alice", "kc", "1", "devs"), 2), 15*time.Minute, o...)
			return err
		},
		"delegated": func(g Generator, o ...IssueOption) error {
			_, err := g.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "1", "devs"), "dispatcher", "c", time.Hour, o...)
			return err
		},
	}
	// request is the option of a request that l took and that waits that long.
	request := func(l answerby.Listener, wait time.Duration) (o IssueOption) {
		answerby.Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { o = AnswerTo(r.Context()) }),
			answerby.Reserve+wait, l).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil))
		return o
	}
	for name, issue := range kinds {
		t.Run(name, func(t *testing.T) {
			counts := issuancetest.Install(t, zerolog.Nop())
			generator := func(signer func(*fake.Clientset)) Generator {
				cli, _ := fakeSigner(t)
				signer(cli)
				return NewGenerator(&rest.Config{}, CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
					Log(zerolog.Nop()), Lookup(&fakeLookup{}), Storage(&recordingStore{}), CSRClient(cli))
			}
			signs := generator(func(*fake.Clientset) {})
			require.NoError(t, issue(signs, request(answerby.Public, 10*time.Second)))
			require.NoError(t, issue(signs, request(answerby.Internal, 10*time.Second)))
			require.NoError(t, issue(signs, request(answerby.Internal, 10*time.Second)))
			require.NoError(t, issue(signs, AnswerTo(context.Background())), "no request")
			assert.Equal(t, map[string]int64{issued + "public": 1, issued + "internal": 2, timedOut + "public": 0, timedOut + "internal": 0}, counts())

			err := issue(generator(func(c *fake.Clientset) { configtest.NotSigning(c) }), request(answerby.Internal, 300*time.Millisecond))
			_, ok := status.AsSignerTimeout(err)
			assert.True(t, ok, "%v", err)
			err = issue(generator(func(c *fake.Clientset) { configtest.NotSigning(c, certv1.CertificateDenied) }), request(answerby.Public, 10*time.Second))
			require.ErrorContains(t, err, "denied")
			_, ok = status.AsSignerTimeout(err)
			assert.False(t, ok)
			assert.Equal(t, map[string]int64{issued + "public": 1, issued + "internal": 2, timedOut + "public": 0, timedOut + "internal": 1}, counts())
		})
	}
}
