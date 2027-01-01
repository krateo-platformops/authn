package basic

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

type fakeGenerator struct {
	// real, when set, is the generator that decides (the reserved-prefix tests).
	real  kubeconfig.Generator
	calls int
	err   error
	// written is the write Generate reports with err, when set; otherwise, as
	// for a refusal, the Secret it would have written.
	written storage.Written
	info    userinfo.Info // the identity of the last Generate
	// recorded is how often a sign-in was recorded (Issued.Record).
	recorded int
}

func (g *fakeGenerator) Generate(strategy storage.Strategy, nfo userinfo.Info, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	g.calls++
	g.info = nfo
	if g.real != nil {
		return g.real.Generate(strategy, nfo, opts...)
	}
	if g.err != nil {
		if g.written != (storage.Written{}) {
			return kubeconfig.Issued{Secret: g.written}, g.err
		}
		// As Generate reports a refusal: the Secret it would have written.
		return kubeconfig.Issued{Secret: storage.Written{Namespace: "krateo-system",
			Name: storage.ClientConfigSecretName(nfo.GetUserName()), Verb: "update"}}, g.err
	}
	return kubeconfig.Issued{Kubeconfig: []byte(`{}`), NotAfter: time.Now().Add(time.Hour), Secret: auditlogtest.Created(nfo.GetUserName()),
		Record: func() { g.recorded++ }}, nil
}

func (g *fakeGenerator) GenerateStepUp(storage.Strategy, userinfo.Info, time.Duration, ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	panic("basic login never issues a step-up credential")
}

// reply is one canned apiserver answer: a status code and, for 200, a body.
type reply struct {
	code int
	body string
}

const (
	userAdmin = `{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"User","metadata":{"name":"admin","namespace":"krateo-system"},
		"spec":{"displayName":"Admin","groups":["admins"],"passwordRef":{"name":"admin-password","namespace":"krateo-system","key":"password"}}}`
)

func secretWith(key, val string) string {
	return fmt.Sprintf(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"admin-password","namespace":"krateo-system"},"data":{%q:%q}}`,
		key, base64.StdEncoding.EncodeToString([]byte(val)))
}

// fakeAPIServer answers the two reads of a basic login: the User "admin" and
// its password Secret. Any other User is not found.
func fakeAPIServer(t *testing.T, user, secret reply) *httptest.Server {
	t.Helper()
	write := func(w http.ResponseWriter, rep reply, what string) {
		w.WriteHeader(rep.code)
		if rep.code == http.StatusOK {
			_, _ = w.Write([]byte(rep.body))
			return
		}
		reason := "InternalError"
		if rep.code == http.StatusNotFound {
			reason = "NotFound"
		}
		fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":%q,"message":"%s: boom","code":%d}`, reason, what, rep.code)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/basic.authn.krateo.io/v1alpha1/namespaces/krateo-system/users/admin":
			write(w, user, `users "admin"`)
		case "/api/v1/namespaces/krateo-system/secrets/admin-password":
			write(w, secret, `secrets "admin-password"`)
		default:
			write(w, reply{code: http.StatusNotFound}, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type logged struct {
	Level string `json:"level"`
	Cause string `json:"cause"`
}

// Every failure is a Status whose code says whose failure it is and whose
// details.causes[0].reason names it; it is logged at warn when the caller is
// refused and at error when authn failed.
//
// okf-feature: basic-sign-in
func TestLoginFailureCauses(t *testing.T) {
	user := reply{code: http.StatusOK, body: userAdmin}
	password := reply{code: http.StatusOK, body: secretWith("password", "s3cret")}

	cases := []struct {
		name        string
		noAuth      bool
		username    string
		password    string
		user        reply
		secret      reply
		generateErr error
		code        int
		cause       string
		level       string
	}{
		// Refusals of the caller.
		{name: "no credentials", noAuth: true, code: 401, cause: "MissingCredentials"},
		{name: "unknown user", username: "bob", code: 403, cause: "InvalidCredentials", level: "warn"},
		{name: "unusable user name", username: "../admin", code: 403, cause: "InvalidCredentials", level: "warn"},
		{name: "empty user name", username: "-", code: 403, cause: "InvalidCredentials", level: "warn"},
		{name: "wrong password", password: "guess", code: 403, cause: "InvalidCredentials", level: "warn"},

		// Failures of authn.
		{name: "user lookup fails", user: reply{code: 500}, code: 500, cause: "UserLookupFailed", level: "error"},
		{name: "password secret missing", secret: reply{code: 404}, code: 500, cause: "PasswordSecretMissing", level: "error"},
		{name: "password key missing", secret: reply{code: 200, body: secretWith("other", "s3cret")}, code: 500, cause: "PasswordSecretMissing", level: "error"},
		{name: "password lookup fails", secret: reply{code: 500}, code: 500, cause: "PasswordLookupFailed", level: "error"},
		{name: "clientconfig issuance fails", generateErr: errors.New("csr not approved"), code: 500, cause: "IssuanceFailed", level: "error"},
		{name: "a policy refuses the credential", generateErr: status.PolicyRefused("trial-expired", errors.New("creating the credential Secret: Forbidden (403)")), code: 403, cause: "CredentialRefused", level: "warn"},
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("POD_NAMESPACE", "krateo-system")
			if tc.user == (reply{}) {
				tc.user = user
			}
			if tc.secret == (reply{}) {
				tc.secret = password
			}
			srv := fakeAPIServer(t, tc.user, tc.secret)
			gen := &fakeGenerator{err: tc.generateErr}
			route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})

			var buf bytes.Buffer
			req := httptest.NewRequest(http.MethodGet, Path, nil)
			req = req.WithContext(zerolog.New(&buf).WithContext(req.Context()))
			if !tc.noAuth {
				username, pwd := "admin", "s3cret"
				switch tc.username {
				case "":
				case "-":
					username = ""
				default:
					username = tc.username
				}
				if tc.password != "" {
					pwd = tc.password
				}
				req.SetBasicAuth(username, pwd)
			}
			rec := httptest.NewRecorder()
			route.Handler().ServeHTTP(rec, req)

			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			var out struct {
				Kind    string `json:"kind"`
				Code    int    `json:"code"`
				Details struct {
					Causes []struct {
						Reason string `json:"reason"`
					} `json:"causes"`
				} `json:"details"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
			assert.Equal(t, "Status", out.Kind)
			assert.Equal(t, tc.code, out.Code)
			require.Len(t, out.Details.Causes, 1)
			assert.Equal(t, tc.cause, out.Details.Causes[0].Reason)
			assert.NotContains(t, rec.Body.String(), "accessToken")
			if tc.noAuth {
				assert.NotEmpty(t, rec.Header().Get("WWW-Authenticate"))
			}
			if tc.generateErr == nil {
				assert.Zero(t, gen.calls, "nothing is minted for a failed login")
			}

			if tc.level != "" {
				var line logged
				require.NoError(t, json.Unmarshal(lastLine(buf.Bytes()), &line), buf.String())
				assert.Equal(t, tc.level, line.Level)
				assert.Equal(t, tc.cause, line.Cause)
			}
		})
	}
}

// An unknown user, an unusable user name and a wrong password get the very
// same response, so a caller can't probe which users exist. Only the log tells
// them apart.
//
// okf-feature: basic-sign-in
func TestInvalidCredentialsAreIndistinguishable(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	srv := fakeAPIServer(t, reply{code: 200, body: userAdmin}, reply{code: 200, body: secretWith("password", "s3cret")})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: &fakeGenerator{}, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})

	attempt := func(username, password string) (*httptest.ResponseRecorder, string) {
		var buf bytes.Buffer
		req := httptest.NewRequest(http.MethodGet, Path, nil)
		req = req.WithContext(zerolog.New(&buf).WithContext(req.Context()))
		req.SetBasicAuth(username, password)
		rec := httptest.NewRecorder()
		route.Handler().ServeHTTP(rec, req)
		var line struct {
			Level  string `json:"level"`
			Reason string `json:"reason"`
		}
		require.NoError(t, json.Unmarshal(lastLine(buf.Bytes()), &line), buf.String())
		assert.Equal(t, "warn", line.Level)
		return rec, line.Reason
	}

	wrong, wrongWhy := attempt("admin", "guess")
	unknown, unknownWhy := attempt("bob", "s3cret")
	unusable, unusableWhy := attempt("../admin", "s3cret")

	require.Equal(t, http.StatusForbidden, wrong.Code)
	assert.Equal(t, wrong.Code, unknown.Code)
	assert.Equal(t, wrong.Code, unusable.Code)
	assert.Equal(t, wrong.Header(), unknown.Header())
	assert.Equal(t, wrong.Header(), unusable.Header())
	assert.Equal(t, wrong.Body.String(), unknown.Body.String(), "byte-identical bodies")
	assert.Equal(t, wrong.Body.String(), unusable.Body.String(), "byte-identical bodies")
	assert.NotContains(t, unknown.Body.String(), "bob")

	assert.Contains(t, wrongWhy, "wrong password")
	assert.Contains(t, unknownWhy, "NotFound (404)", "the apiserver's not-found answer, in the log only")
	assert.NotContains(t, unknownWhy, "bob", "the log names no user")
	assert.Contains(t, unusableWhy, "not a valid User name")
}

// okf-feature: basic-sign-in
func TestLoginSucceeds(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	srv := fakeAPIServer(t, reply{code: 200, body: userAdmin}, reply{code: 200, body: secretWith("password", "s3cret")})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	gen := &fakeGenerator{}
	audit, records := auditlogtest.New(t)
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})

	req := httptest.NewRequest(http.MethodGet, Path, nil)
	req.SetBasicAuth("admin", "s3cret")
	rec := httptest.NewRecorder()
	auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, 1, gen.calls)
	// One conformant record of the Secret written (AUDIT-4).
	r := auditlogtest.Only(t, records)
	assert.Equal(t, "authn.login.basic", auditlogtest.String(r, "krateo.action"))
	assert.Equal(t, "admin-clientconfig", auditlogtest.String(r, "krateo.audit.object_ref.name"))
	assert.Equal(t, "admin", auditlogtest.String(r, "user.name"))
	assert.Equal(t, "success", auditlogtest.String(r, "krateo.audit.outcome"))
	assert.Contains(t, rec.Body.String(), "accessToken")
	assert.Contains(t, rec.Body.String(), `"strategy":{"kind":"basic"}`, "basic has no config to name")
	assert.Contains(t, rec.Body.String(), `"previousLogin":"2026-12-23T10:00:00Z"`)
	assert.Equal(t, userinfo.Subject{Issuer: "krateo-system", ID: "admin"}, gen.info.GetSubject(),
		"a basic identity is its User, by namespace and name")
}

func lastLine(b []byte) []byte {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	return lines[len(lines)-1]
}

// A username the name guard won't issue is refused with its own cause, not
// turned into a 500: the caller learns the sign-in won't work, and why in
// general terms.
//
// okf-feature: one-identity-per-username
func TestLoginAnswersTheNameGuardsRefusal(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	srv := fakeAPIServer(t, reply{code: 200, body: userAdmin}, reply{code: 200, body: secretWith("password", "s3cret")})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	gen := &fakeGenerator{err: kubeconfig.Refused(kubeconfig.RefusalProvisioned,
		status.Refused(status.CauseUsernameUnavailable, errors.New(`the username isn't available to this identity`)))}
	audit, records := auditlogtest.New(t)
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})

	req := httptest.NewRequest(http.MethodGet, Path, nil)
	req.SetBasicAuth("admin", "s3cret")
	rec := httptest.NewRecorder()
	auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"reason":"UsernameUnavailable"`)
	assert.NotContains(t, rec.Body.String(), "accessToken")
	// A denied record of the Secret it would have written, with no status code.
	r := auditlogtest.Only(t, records)
	assert.Equal(t, "denied", auditlogtest.String(r, "krateo.audit.outcome"))
	assert.Equal(t, "admin-clientconfig", auditlogtest.String(r, "krateo.audit.object_ref.name"))
}

// A verified user whose Secret write fails is one failure record, conformant,
// naming the Secret, the create sent and the apiserver's answer (AUDIT-4).
func TestLoginIssuanceFailureIsRecorded(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	srv := fakeAPIServer(t, reply{code: 200, body: userAdmin}, reply{code: 200, body: secretWith("password", "s3cret")})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	gen := &fakeGenerator{err: errors.New("creating the session Secret: InternalError (500)"),
		written: auditlogtest.WriteFailed("admin", http.StatusInternalServerError)}
	audit, records := auditlogtest.New(t)
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})

	req := httptest.NewRequest(http.MethodGet, Path, nil)
	req.SetBasicAuth("admin", "s3cret")
	rec := httptest.NewRecorder()
	auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)

	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "accessToken")
	auditlogtest.OnlyWriteFailed(t, records, "authn.login.basic", "admin", http.StatusInternalServerError)
}

// GenerateDelegated is /delegate's (authn#167); no login issues one.
func (g *fakeGenerator) GenerateDelegated(storage.Strategy, userinfo.Info, string, string, time.Duration, ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	return kubeconfig.Issued{}, errors.New("a login never issues a delegated credential")
}

func (g *fakeGenerator) CheckDelegated(storage.Strategy, userinfo.Info, string, ...kubeconfig.IssueOption) error {
	return errors.New("a login never issues a delegated credential")
}

// spec.disabled refuses new sign-ins, but only to the caller who proved the
// password: a wrong password, like an unknown user, gets the ordinary
// InvalidCredentials, so nobody can probe which users are disabled. Setting
// it back to false, or leaving it out, signs the user in again.
//
// okf-feature: basic-sign-in
func TestLoginUserDisabled(t *testing.T) {
	userWith := func(disabled string) reply {
		return reply{code: http.StatusOK, body: fmt.Sprintf(`{"apiVersion":"basic.authn.krateo.io/v1alpha1","kind":"User","metadata":{"name":"admin","namespace":"krateo-system"},
			"spec":{"displayName":"Admin","groups":["admins"]%s,"passwordRef":{"name":"admin-password","namespace":"krateo-system","key":"password"}}}`, disabled)}
	}
	attempt := func(t *testing.T, user reply, password string) (*httptest.ResponseRecorder, *fakeGenerator, string) {
		t.Helper()
		t.Setenv("POD_NAMESPACE", "krateo-system")
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		srv := fakeAPIServer(t, user, reply{code: 200, body: secretWith("password", "s3cret")})
		gen := &fakeGenerator{}
		route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
		var buf bytes.Buffer
		req := httptest.NewRequest(http.MethodGet, Path, nil)
		req = req.WithContext(zerolog.New(&buf).WithContext(req.Context()))
		req.SetBasicAuth("admin", password)
		rec := httptest.NewRecorder()
		route.Handler().ServeHTTP(rec, req)
		return rec, gen, buf.String()
	}

	cases := []struct {
		name     string
		user     reply
		password string
		code     int
		cause    string
		minted   int
	}{
		{name: "disabled, right password", user: userWith(`,"disabled":true`), password: "s3cret", code: 403, cause: "UserDisabled"},
		{name: "disabled, wrong password", user: userWith(`,"disabled":true`), password: "guess", code: 403, cause: "InvalidCredentials"},
		{name: "re-enabled", user: userWith(`,"disabled":false`), password: "s3cret", code: 200, minted: 1},
		{name: "field absent", user: userWith(``), password: "s3cret", code: 200, minted: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, gen, log := attempt(t, tc.user, tc.password)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, tc.minted, gen.calls, "nothing is minted for a refused login")
			if tc.code == http.StatusOK {
				assert.Contains(t, rec.Body.String(), "accessToken")
				return
			}
			assert.NotContains(t, rec.Body.String(), "accessToken")
			var out struct {
				Details struct {
					Causes []struct {
						Reason string `json:"reason"`
					} `json:"causes"`
				} `json:"details"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
			require.Len(t, out.Details.Causes, 1)
			assert.Equal(t, tc.cause, out.Details.Causes[0].Reason)
			assert.NotContains(t, log, "admin", "the log names no user")
			assert.NotContains(t, rec.Body.String(), "admin")
		})
	}

	t.Run("a wrong password is one refusal, disabled or not", func(t *testing.T) {
		disabled, _, _ := attempt(t, userWith(`,"disabled":true`), "guess")
		enabled, _, _ := attempt(t, userWith(``), "guess")
		assert.Equal(t, enabled.Code, disabled.Code)
		assert.Equal(t, enabled.Header(), disabled.Header())
		assert.Equal(t, enabled.Body.String(), disabled.Body.String(), "byte-identical bodies")
	})
}
