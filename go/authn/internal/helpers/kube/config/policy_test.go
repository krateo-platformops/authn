package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
)

func TestDeclaredCode(t *testing.T) {
	for _, tc := range []struct{ name, msg, want string }{
		{"valid", "The trial has expired. [krateo:trial-expired]", "trial-expired"},
		{"single character", "[krateo:a]", "a"},
		{"digits", "x [krateo:9-lives] y", "9-lives"},
		{"first of two", "[krateo:first] and [krateo:second]", "first"},
		{"a malformed one, then a good one", "[krateo:Bad] [krateo:good]", "good"},
		{"max length", "[krateo:" + strings.Repeat("a", 63) + "]", strings.Repeat("a", 63)},
		{"too long", "[krateo:" + strings.Repeat("a", 64) + "]", ""},
		{"uppercase", "[krateo:Trial-Expired]", ""},
		{"leading dash", "[krateo:-trial]", ""},
		{"trailing dash", "[krateo:trial-]", ""},
		{"empty", "[krateo:]", ""},
		{"underscore", "[krateo:trial_expired]", ""},
		{"space", "[krateo: trial]", ""},
		{"unclosed", "[krateo:trial", ""},
		{"other namespace", "[acme:trial]", ""},
		{"no marker", "The trial of alice has expired.", ""},
		{"empty message", "", ""},
		{"inside webhook boilerplate",
			`admission webhook "vpol.validate.kyverno.svc-ignore-finegrained-tenant-trial-relogin" denied the request: Policy tenant-trial-relogin failed: The trial of alice has expired. [krateo:trial-expired]`,
			"trial-expired"},
	} {
		t.Run(tc.name, func(t *testing.T) { assert.Equal(t, tc.want, DeclaredCode(tc.msg)) })
	}
}

// refuseAPI is an apiserver that answers every Secret write with code and a
// Status carrying message. With exists, a create is answered 409 so that the
// update is the write refused.
func refuseAPI(t *testing.T, code int, message string, exists bool, stored ...*corev1.Secret) *rest.Config {
	t.Helper()
	sec := ownedBy(t, "alice-clientconfig", "alice", nil)
	if len(stored) > 0 {
		sec = stored[0]
	}
	have, _ := json.Marshal(sec)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		_ = body
		switch {
		case r.Method == http.MethodGet && exists:
			_, _ = w.Write(have)
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, statusBody(404, "NotFound", "absent"))
		case r.Method == http.MethodPost && exists:
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, statusBody(409, "AlreadyExists", "exists"))
		default:
			w.WriteHeader(code)
			b, _ := json.Marshal(map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure",
				"message": message, "reason": message, "code": code})
			_, _ = w.Write(b)
		}
	}))
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL}
}

const webhookText = `admission webhook "vpol.validate.kyverno.svc-ignore-finegrained-tenant-trial-relogin" denied the request: Policy tenant-trial-relogin failed: The trial of alice has expired.`

type issuer struct {
	name string
	run  func(g *kubeconfigGenerator) (Issued, error)
}

var issuers = []issuer{
	{"login", func(g *kubeconfigGenerator) (Issued, error) {
		return g.Generate(storage.StrategyOIDC, userAs("alice", "kc", "a", "devs"))
	}},
	{"step-up", func(g *kubeconfigGenerator) (Issued, error) {
		return g.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(userAs("alice", "kc", "a", "devs"), 2), time.Hour)
	}},
	{"delegated", func(g *kubeconfigGenerator) (Issued, error) {
		return g.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "kc", "a", "devs"), "dispatcher", "claim-a", time.Hour)
	}},
}

// A 400, 403 or 422 to the Secret's create or update is a 403
// CredentialRefused, for a login, a step-up and a delegation alike, with the
// declared code when the message carries a marker. Nothing else of the
// message is answered or logged.
func TestPolicyRefusal(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, is := range issuers {
		for _, code := range []int{400, 403, 422} {
			for _, exists := range []bool{false, true} {
				for _, marked := range []bool{true, false} {
					name := fmt.Sprintf("%s/%d/exists=%v/marked=%v", is.name, code, exists, marked)
					t.Run(name, func(t *testing.T) {
						msg, want := webhookText, ""
						if marked {
							msg, want = webhookText+" [krateo:trial-expired]", "trial-expired"
						}
						var logs bytes.Buffer
						var stored []*corev1.Secret
						if is.name == "delegated" && exists {
							// A short delegated credential is stored first, through the
							// real store, so the longer one asked for replaces it: an update.
							api, rc := newStoreAPI(t, nil)
							_, err := exactGenerator(t, rc, nil).GenerateDelegated(storage.StrategyOIDC,
								delegatedAs("alice", "kc", "a", "devs"), "dispatcher", "claim-a", MinCertDuration)
							require.NoError(t, err)
							for _, sec := range api.stored {
								stored = append(stored, sec)
							}
							require.Len(t, stored, 1)
						}
						gen := exactGenerator(t, refuseAPI(t, code, msg, exists, stored...), nil)
						gen.log = zerolog.New(&logs)

						issued, err := is.run(gen)
						require.Error(t, err)
						err = status.IssueFailure("clientconfig", err)

						st := status.FromError(err)
						assert.Equal(t, 403, st.Code)
						require.NotNil(t, st.Details)
						require.Len(t, st.Details.Causes, 1)
						assert.Equal(t, status.CauseCredentialRefused, st.Details.Causes[0].Type)
						assert.Equal(t, want, st.Details.Causes[0].PolicyCode)

						// The answer, the log line and the audit's inputs carry no text
						// of the policy's, nor the person's name.
						var out bytes.Buffer
						body, _ := json.Marshal(st)
						out.Write(body)
						var logged bytes.Buffer
						status.LogFailure(zerolog.New(&logged), err).Msg("failed")
						out.Write(logged.Bytes())
						out.Write(logs.Bytes())
						out.WriteString(err.Error())
						for _, leak := range []string{"trial", "alice", "webhook", "kyverno", "expired"} {
							assert.NotContains(t, strings.ToLower(strings.ReplaceAll(out.String(), "trial-expired", "")), leak)
						}
						assert.Contains(t, logged.String(), "(") // the class survives, e.g. Bad Request (400)
						assert.Contains(t, logged.String(), fmt.Sprintf("(%d)", code))
						if marked {
							assert.Contains(t, logged.String(), `"policyCode":"trial-expired"`)
						} else {
							assert.NotContains(t, logged.String(), "policyCode")
						}
						assert.Equal(t, code, issued.Secret.StatusCode, "the audit record keeps the apiserver's code")
					})
				}
			}
		}
	}
}

// Any other answer stays IssuanceFailed (500).
func TestPolicyRefusalOnlyFor400403422(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, code := range []int{401, 404, 409, 429, 500, 503} {
		for _, exists := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/exists=%v", code, exists), func(t *testing.T) {
				if code == 409 && !exists {
					t.Skip("a 409 on create is AlreadyExists, which updates")
				}
				gen := exactGenerator(t, refuseAPI(t, code, webhookText+" [krateo:trial-expired]", exists), nil)
				_, err := gen.Generate(storage.StrategyOIDC, userAs("alice", "kc", "a", "devs"))
				require.Error(t, err)
				st := status.FromError(status.IssueFailure("clientconfig", err))
				assert.Equal(t, 500, st.Code)
				assert.Equal(t, status.CauseIssuanceFailed, st.Details.Causes[0].Type)
				assert.Empty(t, st.Details.Causes[0].PolicyCode)
			})
		}
	}
}
