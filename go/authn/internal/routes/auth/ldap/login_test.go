package ldap

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/krateo-platformops/audit"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"k8s.io/client-go/rest"
)

type fakeGenerator struct {
	// real, when set, is the generator that decides (the reserved-prefix tests).
	real  kubeconfig.Generator
	calls int
	err   error
	info  userinfo.Info // the identity of the last Generate
}

func (g *fakeGenerator) Generate(strategy storage.Strategy, nfo userinfo.Info, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	g.calls++
	g.info = nfo
	if g.real != nil {
		return g.real.Generate(strategy, nfo, opts...)
	}
	if g.err != nil {
		// As Generate reports a failure before the write: the Secret it would have written.
		return kubeconfig.Issued{Secret: storage.Written{Namespace: "krateo-system",
			Name: storage.ClientConfigSecretName(nfo.GetUserName()), Verb: "create"}}, g.err
	}
	return kubeconfig.Issued{Kubeconfig: []byte(`{}`), NotAfter: time.Now().Add(time.Hour), Secret: auditlogtest.Created(nfo.GetUserName())}, nil
}

func (g *fakeGenerator) GenerateStepUp(storage.Strategy, userinfo.Info, time.Duration, ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	panic("ldap login never issues a step-up credential")
}

const (
	adminDN, aliceDN = "cn=admin,dc=example", "uid=alice,dc=example"
	fakeDialURL      = "ldap://ldap.example:389"
)

// fakeLDAP is the LDAP server as the login sees it. Its errors are the
// *ldap.Error values go-ldap builds from a server's result code. Methods the
// login doesn't call are left to the nil embedded Client and panic.
type fakeLDAP struct {
	ldap.Client
	startTLS   error
	adminBind  error
	userBind   error
	absentBind error // the bind of an entry that doesn't exist; default InvalidCredentials
	search     error
	entries    int
	userDN     string        // the DN of the user's entry; default aliceDN
	userOU     []string      // the user entry's ou values
	uid, mail  string        // the user entry's uid (default alice) and mail
	groupErr   error         // the group search's error
	groups     []*ldap.Entry // the group search's answer; default one group, cn=devs
	searches   int
	requests   []*ldap.SearchRequest // every search, in order
	binds      []string              // every bind DN, in order
	passwords  []string              // every bind password, in order
	ops        []string              // every operation, in order: "starttls", "bind", "search"
	tlsConfig  *tls.Config           // what StartTLS was called with
}

func (f *fakeLDAP) Close() error { return nil }
func (f *fakeLDAP) StartTLS(c *tls.Config) error {
	f.ops = append(f.ops, "starttls")
	f.tlsConfig = c
	return f.startTLS
}
func (f *fakeLDAP) Bind(dn, password string) error {
	f.ops = append(f.ops, "bind")
	f.binds = append(f.binds, dn)
	f.passwords = append(f.passwords, password)
	switch dn {
	case adminDN:
		return f.adminBind
	case f.user():
		return f.userBind
	}
	if f.absentBind != nil {
		return f.absentBind
	}
	return ldapErr(ldap.LDAPResultInvalidCredentials) // no such entry
}

func (f *fakeLDAP) UnauthenticatedBind(username string) error {
	f.ops = append(f.ops, "anonymous bind")
	if username != "" {
		return fmt.Errorf("unexpected anonymous bind as %q", username)
	}
	return nil
}

func (f *fakeLDAP) user() string {
	if f.userDN != "" {
		return f.userDN
	}
	return aliceDN
}

func (f *fakeLDAP) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.ops = append(f.ops, "search")
	f.searches++
	f.requests = append(f.requests, req)
	if f.search != nil {
		return nil, f.search
	}
	if f.searches > 1 { // the group search
		if f.groupErr != nil {
			return nil, f.groupErr
		}
		if f.groups != nil {
			return &ldap.SearchResult{Entries: f.groups}, nil
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("cn=devs,dc=example", map[string][]string{"cn": {"devs"}})}}, nil
	}
	res := &ldap.SearchResult{}
	for i := 0; i < f.entries; i++ {
		attrs := map[string][]string{"uid": {"alice"}, "cn": {"Alice"}}
		if f.uid != "" {
			attrs["uid"], attrs["cn"] = []string{f.uid}, []string{f.uid + " Name"}
		}
		if f.mail != "" {
			attrs["mail"] = []string{f.mail}
		}
		if f.userOU != nil {
			attrs["ou"] = f.userOU
		}
		res.Entries = append(res.Entries, ldap.NewEntry(f.user(), attrs))
	}
	return res, nil
}

var (
	keyOnce sync.Once
	key     *rsa.PrivateKey
)

// testKey is one signing key for every test: generating one per case is slow.
func testKey(t *testing.T) *rsa.PrivateKey {
	keyOnce.Do(func() {
		var err error
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
	})
	return key
}

func ldapErr(code uint16) error { return ldap.NewError(code, errors.New("from the server")) }

// fakeAPIServer serves the LDAPConfig "corp" (dialing dialURL, with StartTLS,
// and with groupSearch as its spec.groupSearch JSON when it isn't empty) and
// its bind Secret, each answering with the given code. The LDAPConfig's status
// says that the connection isn't encrypted, which no sign-in reads.
func fakeAPIServer(t *testing.T, configCode, secretCode int, dialURL, groupSearch string) *httptest.Server {
	t.Helper()
	if groupSearch != "" {
		groupSearch = `,"groupSearch":` + groupSearch
	}
	fail := func(w http.ResponseWriter, code int) {
		w.WriteHeader(code)
		reason := map[int]string{404: "NotFound"}[code]
		fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":%q,"message":"boom","code":%d}`, reason, code)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/ldap.authn.krateo.io/v1alpha1/namespaces/krateo-system/ldapconfigs/corp":
			if configCode != http.StatusOK {
				fail(w, configCode)
				return
			}
			fmt.Fprintf(w, `{"apiVersion":"ldap.authn.krateo.io/v1alpha1","kind":"LDAPConfig","metadata":{"name":"corp","namespace":"krateo-system"},
				"spec":{"dialURL":%q,"baseDN":"dc=example","bindDN":%q,"tls":true,
				"bindSecret":{"name":"ldap-bind","namespace":"krateo-system","key":"password"}%s},
				"status":{"conditions":[{"type":"ConnectionEncrypted","status":"False","reason":"NotEncrypted","message":"m","lastTransitionTime":"2026-01-01T00:00:00Z"}]}}`,
				dialURL, adminDN, groupSearch)
		case "/api/v1/namespaces/krateo-system/secrets/ldap-bind":
			if secretCode != http.StatusOK {
				fail(w, secretCode)
				return
			}
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"ldap-bind","namespace":"krateo-system"},"data":{"password":%q}}`,
				base64.StdEncoding.EncodeToString([]byte("bind-secret")))
		default:
			fail(w, http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type result struct {
	code    int
	cause   string
	level   string
	minted  int
	tokened bool
	body    string
	// record is the issuance's audit record, already checked conformant by
	// loginAs; nil when nothing was issued.
	record *sdklog.Record
}

func login(t *testing.T, name string, configCode, secretCode int, srvLDAP *fakeLDAP, gen *fakeGenerator, realDial bool) result {
	t.Helper()
	return loginAs(t, name, configCode, secretCode, srvLDAP, gen, realDial, "alice", "")
}

// loginAs is login with the given username, and the LDAPConfig's
// spec.groupSearch JSON (none when empty).
func loginAs(t *testing.T, name string, configCode, secretCode int, srvLDAP *fakeLDAP, gen *fakeGenerator, realDial bool,
	username, groupSearch string) result {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	if !realDial {
		orig := dial
		dial = func(url string, _ *tls.Config) (ldap.Client, error) {
			if url != fakeDialURL {
				return nil, fmt.Errorf("unexpected dial to %q", url)
			}
			return srvLDAP, nil
		}
		t.Cleanup(func() { dial = orig })
	}
	dialURL := fakeDialURL
	if realDial {
		dialURL = "ldap://127.0.0.1:1" // nothing listens there
	}
	srv := fakeAPIServer(t, configCode, secretCode, dialURL, groupSearch)
	audit, records := auditlogtest.New(t)
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: testKey(t), JwtKeyID: "k"})

	var buf bytes.Buffer
	body, err := json.Marshal(loginInfo{Username: username, Password: "pw"})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, Path+"?name="+name, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(zerolog.New(&buf).WithContext(req.Context()))
	rec := httptest.NewRecorder()
	auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
	audit.Wait()

	// AUDIT-4: every issuance writes one conformant record, and a login refused
	// before verification writes none.
	refused := 0 // refused sign-ins (authn#254) are recorded apart, in refused_audit_test.go
	for _, r := range records.Records() {
		switch auditlogtest.String(r, "krateo.audit.denial_reason") {
		case "unknown_account", "bad_credentials", "ambiguous_account":
			refused++
		}
	}
	require.Len(t, records.Records(), gen.calls+refused, "one record per issuance")
	var record *sdklog.Record
	if gen.calls == 1 {
		r := auditlogtest.Only(t, records)
		assert.Equal(t, "authn.login.ldap", auditlogtest.String(r, "krateo.action"))
		assert.Equal(t, storage.ClientConfigSecretName(gen.info.GetUserName()), auditlogtest.String(r, "krateo.audit.object_ref.name"))
		record = &r
	}

	res := result{code: rec.Code, minted: gen.calls, tokened: strings.Contains(rec.Body.String(), "accessToken"), body: rec.Body.String(), record: record}
	if rec.Code == http.StatusOK {
		return res
	}
	var out struct {
		Code    int `json:"code"`
		Details struct {
			Causes []struct {
				Reason string `json:"reason"`
			} `json:"causes"`
		} `json:"details"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	require.Equal(t, rec.Code, out.Code, "the body's code matches the HTTP status")
	require.Len(t, out.Details.Causes, 1, rec.Body.String())
	res.cause = out.Details.Causes[0].Reason

	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	var line struct {
		Level string `json:"level"`
		Cause string `json:"cause"`
	}
	require.NoError(t, json.Unmarshal(lines[len(lines)-1], &line), buf.String())
	require.Equal(t, res.cause, line.Cause, "the log line carries the cause")
	res.level = line.Level
	return res
}

// okf-feature: ldap-sign-in
func TestLoginFailureCauses(t *testing.T) {
	cases := []struct {
		name        string
		config      string
		configCode  int
		secretCode  int
		ldap        *fakeLDAP
		realDial    bool
		generateErr error
		code        int
		cause       string
		level       string
	}{
		// Refusals of the caller, and the not-found answers.
		{name: "unknown LDAPConfig", configCode: 404, code: 404, cause: "LDAPConfigNotFound", level: "warn"},
		{name: "unusable LDAPConfig name", config: "..", code: 404, cause: "LDAPConfigNotFound", level: "warn"},
		{name: "no such user", ldap: &fakeLDAP{entries: 0}, code: 403, cause: "InvalidCredentials", level: "warn"},
		{name: "ambiguous user", ldap: &fakeLDAP{entries: 2}, code: 300, cause: "AmbiguousUser", level: "warn"},
		{name: "wrong password", ldap: &fakeLDAP{entries: 1, userBind: ldapErr(ldap.LDAPResultInvalidCredentials)},
			code: 403, cause: "InvalidCredentials", level: "warn"},
		{name: "disabled account", ldap: &fakeLDAP{entries: 1, userBind: ldapErr(ldap.LDAPResultUnwillingToPerform)},
			code: 403, cause: "InvalidCredentials", level: "warn"},
		{name: "empty password", ldap: &fakeLDAP{entries: 1, userBind: ldapErr(ldap.ErrorEmptyPassword)},
			code: 403, cause: "InvalidCredentials", level: "warn"},

		// Failures of authn.
		{name: "LDAPConfig lookup fails", configCode: 500, code: 500, cause: "LDAPConfigLookupFailed", level: "error"},
		{name: "bind secret lookup fails", secretCode: 500, code: 500, cause: "LDAPConfigLookupFailed", level: "error"},
		{name: "server unreachable", realDial: true, code: 500, cause: "LDAPUnavailable", level: "error"},
		{name: "StartTLS fails", ldap: &fakeLDAP{startTLS: ldapErr(ldap.LDAPResultProtocolError)}, code: 500, cause: "LDAPUnavailable", level: "error"},
		{name: "connection lost", ldap: &fakeLDAP{adminBind: ldapErr(ldap.ErrorNetwork)}, code: 500, cause: "LDAPUnavailable", level: "error"},
		{name: "bind DN refused", ldap: &fakeLDAP{adminBind: ldapErr(ldap.LDAPResultInvalidCredentials)}, code: 500, cause: "LDAPBindFailed", level: "error"},
		{name: "user bind fails server-side", ldap: &fakeLDAP{entries: 1, userBind: ldapErr(ldap.LDAPResultUnavailable)},
			code: 500, cause: "LDAPBindFailed", level: "error"},
		{name: "base DN doesn't exist", ldap: &fakeLDAP{search: ldapErr(ldap.LDAPResultNoSuchObject)}, code: 500, cause: "LDAPSearchFailed", level: "error"},
		{name: "clientconfig issuance fails", ldap: &fakeLDAP{entries: 1}, generateErr: errors.New("csr not approved"),
			code: 500, cause: "IssuanceFailed", level: "error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name := "corp"
			if tc.config != "" {
				name = tc.config
			}
			if tc.configCode == 0 {
				tc.configCode = 200
			}
			if tc.secretCode == 0 {
				tc.secretCode = 200
			}
			gen := &fakeGenerator{err: tc.generateErr}
			got := login(t, name, tc.configCode, tc.secretCode, tc.ldap, gen, tc.realDial)

			assert.Equal(t, tc.code, got.code)
			assert.Equal(t, tc.cause, got.cause)
			assert.Equal(t, tc.level, got.level)
			assert.False(t, got.tokened, "no token on failure")
			if tc.generateErr == nil {
				assert.Zero(t, got.minted, "nothing is minted for a failed login")
			}
		})
	}
}

// An unknown user, a wrong password and an empty password get the very same
// response, so a caller can't probe which users exist. Only the log tells
// them apart.
//
// okf-feature: ldap-sign-in
func TestInvalidCredentialsAreIndistinguishable(t *testing.T) {
	attempt := func(srvLDAP *fakeLDAP) (*httptest.ResponseRecorder, string) {
		t.Setenv("POD_NAMESPACE", "krateo-system")
		orig := dial
		dial = func(string, *tls.Config) (ldap.Client, error) { return srvLDAP, nil }
		defer func() { dial = orig }()
		srv := fakeAPIServer(t, 200, 200, fakeDialURL, "")
		route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: &fakeGenerator{}, JwtDuration: time.Hour, JwtPrivateKey: testKey(t), JwtKeyID: "k"})

		var buf bytes.Buffer
		req := httptest.NewRequest(http.MethodPost, Path+"?name=corp", strings.NewReader(`{"username":"alice","password":"pw"}`))
		req = req.WithContext(zerolog.New(&buf).WithContext(req.Context()))
		rec := httptest.NewRecorder()
		route.Handler().ServeHTTP(rec, req)

		lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
		var line struct {
			Level  string `json:"level"`
			Reason string `json:"reason"`
		}
		require.NoError(t, json.Unmarshal(lines[len(lines)-1], &line), buf.String())
		assert.Equal(t, "warn", line.Level)
		return rec, line.Reason
	}

	unknown, unknownWhy := attempt(&fakeLDAP{entries: 0})
	wrong, wrongWhy := attempt(&fakeLDAP{entries: 1, userBind: ldapErr(ldap.LDAPResultInvalidCredentials)})
	empty, emptyWhy := attempt(&fakeLDAP{entries: 1, userBind: ldapErr(ldap.ErrorEmptyPassword)})

	require.Equal(t, http.StatusForbidden, wrong.Code)
	assert.Equal(t, wrong.Code, unknown.Code)
	assert.Equal(t, wrong.Code, empty.Code)
	assert.Equal(t, wrong.Header(), unknown.Header())
	assert.Equal(t, wrong.Body.String(), unknown.Body.String(), "byte-identical bodies")
	assert.Equal(t, wrong.Body.String(), empty.Body.String(), "byte-identical bodies")
	assert.NotContains(t, wrong.Body.String(), "LDAP Result Code")

	assert.Contains(t, unknownWhy, "no users found")
	assert.Contains(t, wrongWhy, "Invalid Credentials")
	assert.Contains(t, emptyWhy, "Empty password")
}

// The user search asks the directory only for the attributes authn reads
// (uid, cn, mail), and no search ever asks for userPassword: authn has no use
// for a password hash, so it doesn't fetch one.
func TestSearchesNeverRequestPasswords(t *testing.T) {
	srvLDAP := &fakeLDAP{entries: 1}
	got := login(t, "corp", 200, 200, srvLDAP, &fakeGenerator{}, false)
	require.Equal(t, http.StatusOK, got.code)

	require.Len(t, srvLDAP.requests, 2, "the user search, then the group search")
	assert.Equal(t, []string{"uid", "cn", "mail"}, srvLDAP.requests[0].Attributes)
	for _, req := range srvLDAP.requests {
		for _, attr := range req.Attributes {
			assert.NotEqual(t, "userpassword", strings.ToLower(attr), "requested by the search under %q", req.BaseDN)
		}
	}
}

// okf-feature: ldap-sign-in
func TestLoginSucceeds(t *testing.T) {
	gen := &fakeGenerator{}
	got := login(t, "corp", 200, 200, &fakeLDAP{entries: 1}, gen, false)
	assert.Equal(t, http.StatusOK, got.code)
	assert.Equal(t, 1, got.minted)
	assert.True(t, got.tokened)
	assert.Contains(t, got.body, `"strategy":{"kind":"ldap","name":"corp"}`)
	assert.Contains(t, got.body, `"previousLogin":"2026-12-23T10:00:00Z"`)
}

// A user the directory verified (the bind succeeded) whose name the name guard
// refuses is one denied record, conformant (loginAs runs it through
// auditlogtest.Only), naming the Secret it would have written, with the
// guard's reason and no status code: authn refused before asking the
// apiserver (AUDIT-4).
func TestLoginRefusalAfterTheBindIsRecorded(t *testing.T) {
	gen := &fakeGenerator{err: kubeconfig.Refused(kubeconfig.RefusalClaimed,
		status.Refused(status.CauseUsernameUnavailable, errors.New("the username isn't available to this identity")))}
	res := login(t, "corp", 200, 200, &fakeLDAP{entries: 1}, gen, false)
	require.Equal(t, http.StatusForbidden, res.code, res.body)
	assert.Equal(t, "UsernameUnavailable", res.cause)
	assert.False(t, res.tokened)
	require.NotNil(t, res.record, "the verified identity's issuance is recorded")
	r := *res.record
	assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(r, "krateo.audit.outcome"))
	assert.Equal(t, audit.DenialReasonNameClaimed, auditlogtest.String(r, "krateo.audit.denial_reason"))
	_, ok := auditlogtest.Int(r, "http.response.status_code")
	assert.False(t, ok, "authn refused before asking the apiserver")
}

// GenerateDelegated is /delegate's (authn#167); no login issues one.
func (g *fakeGenerator) GenerateDelegated(storage.Strategy, userinfo.Info, string, string, time.Duration, ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	return kubeconfig.Issued{}, errors.New("a login never issues a delegated credential")
}

func (g *fakeGenerator) CheckDelegated(storage.Strategy, userinfo.Info, string, ...kubeconfig.IssueOption) error {
	return errors.New("a login never issues a delegated credential")
}
