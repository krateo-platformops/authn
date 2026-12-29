package oidc

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refusedGenerator answers every issuance as the credential generator does
// when the cluster's admission policy refuses the Secret's write
// (config's TestPolicyRefusal proves that classification end to end).
type refusedGenerator struct{ err error }

func (g refusedGenerator) Generate(storage.Strategy, userinfo.Info, ...config.IssueOption) (config.Issued, error) {
	return config.Issued{Secret: storage.Written{Namespace: "krateo-system", Name: "alice-clientconfig", Verb: "create", StatusCode: 400}}, g.err
}

func (g refusedGenerator) GenerateStepUp(storage.Strategy, userinfo.Info, time.Duration, ...config.IssueOption) (config.Issued, error) {
	return config.Issued{Secret: storage.Written{Namespace: "krateo-system", Name: "alice-clientconfig-stepup", Verb: "create", StatusCode: 422}}, g.err
}

func (g refusedGenerator) GenerateDelegated(storage.Strategy, userinfo.Info, string, string, time.Duration, ...config.IssueOption) (config.Issued, error) {
	return config.Issued{}, g.err
}

func (g refusedGenerator) CheckDelegated(storage.Strategy, userinfo.Info, string, ...config.IssueOption) error {
	return g.err
}

type refusedBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Details struct {
		Causes []struct {
			Reason     string `json:"reason"`
			Message    string `json:"message"`
			PolicyCode string `json:"policyCode"`
		} `json:"causes"`
	} `json:"details"`
}

// A policy's refusal of the credential is 403 CredentialRefused on the
// login and the step-up alike: the declared code, when there is one, is the
// cause's policyCode, and nothing of the policy's text, nor the person, is
// answered or logged. Other failures stay IssuanceFailed (500).
func TestCredentialRefusedAnsweredByLoginAndStepUp(t *testing.T) {
	claims := map[string]any{"acr": "gold", "auth_time": float64(time.Now().Unix())}
	const webhook = "denied the request: Policy tenant-trial-relogin failed: The trial of alice has expired."
	private := errors.New("creating the credential Secret: Bad Request (400)")

	for _, stepUp := range []bool{false, true} {
		name := "login"
		if stepUp {
			name = "stepup"
		}
		for _, tc := range []struct {
			name     string
			err      error
			code     int
			cause    string
			field    string
			logLevel string
		}{
			{"marked", status.IssueFailure("clientconfig", status.PolicyRefused("trial-expired", private)), 403, "CredentialRefused", "trial-expired", "warn"},
			{"unmarked", status.IssueFailure("clientconfig", status.PolicyRefused("", private)), 403, "CredentialRefused", "", "warn"},
			{"another failure", status.IssueFailure("clientconfig", errors.New("csr not approved")), 500, "IssuanceFailed", "", "error"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				extra := ""
				if stepUp {
					extra = `"stepUp":` + stepUpGold
				}
				rc := oidcEnv(t, extra, claims)
				key := failureKey(t)
				var h http.HandlerFunc
				target := Path + "?name=kc"
				method := http.MethodGet
				if stepUp {
					h = StepUp(t.Context(), rc, StepUpOptions{KubeconfigGenerator: refusedGenerator{tc.err}, JwtPrivateKey: key, JwtKeyID: "k"}).Handler()
					target, method = StepUpPath+"?name=kc", http.MethodPost
				} else {
					h = Login(t.Context(), rc, LoginOptions{KubeconfigGenerator: refusedGenerator{tc.err}, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"}).Handler()
				}
				req, logs := logtest.Request(httptest.NewRequest(method, target, nil))
				req.Header.Set("X-Auth-Code", "code")
				req.Header.Set("X-Code-Verifier", testCodeVerifier)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)

				require.Equal(t, tc.code, rec.Code, rec.Body.String())
				var st refusedBody
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
				require.Len(t, st.Details.Causes, 1)
				assert.Equal(t, tc.cause, st.Details.Causes[0].Reason)
				assert.Equal(t, tc.field, st.Details.Causes[0].PolicyCode)
				if tc.code == 403 {
					assert.Contains(t, st.Message, "a cluster policy refused the credential")
				}
				for _, out := range []string{rec.Body.String(), logs.String()} {
					out = strings.ReplaceAll(out, "trial-expired", "") // the declared code is the one thing allowed
					assert.NotContains(t, out, "trial", "no free text of the webhook")
					assert.NotContains(t, out, "alice")
					assert.NotContains(t, out, webhook)
				}
				assert.Contains(t, logs.String(), `"level":"`+tc.logLevel+`"`)
				if tc.field != "" {
					assert.Contains(t, logs.String(), `"policyCode":"trial-expired"`)
				}
				if tc.code == 403 {
					assert.Contains(t, logs.String(), "Bad Request (400)", "the log keeps the apiserver's class")
				}
			})
		}
	}
}
