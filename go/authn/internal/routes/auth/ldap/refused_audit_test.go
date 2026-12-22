package ldap

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// canary is what a caller typed: a name and a password; it is in no record and
// no log line.
const canary = "zz-canary-typed-zz"

type refusedRun struct {
	rec     *httptest.ResponseRecorder
	records *audittest.Recorder
	log     string
	ldap    *fakeLDAP
}

// refusedLogin runs one LDAP login through the real route against f.
func refusedLogin(t *testing.T, f *fakeLDAP, username, password string) refusedRun {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	orig := dial
	dial = func(string, *tls.Config) (ldap.Client, error) { return f, nil }
	t.Cleanup(func() { dial = orig })
	srv := fakeAPIServer(t, http.StatusOK, http.StatusOK, fakeDialURL, "")
	rec, records := auditlogtest.New(t)
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: &fakeGenerator{}, Audit: rec,
		JwtDuration: time.Hour, JwtPrivateKey: testKey(t), JwtKeyID: "k"})
	body, err := json.Marshal(loginInfo{Username: username, Password: password})
	require.NoError(t, err)
	var buf bytes.Buffer
	req := httptest.NewRequest(http.MethodPost, Path+"?name=corp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(zerolog.New(&buf).WithContext(req.Context()))
	out := httptest.NewRecorder()
	auditlog.Middleware(route.Handler()).ServeHTTP(out, req)
	rec.Wait()
	return refusedRun{rec: out, records: records, log: buf.String(), ldap: f}
}

func (r refusedRun) noCanary(t *testing.T) {
	t.Helper()
	assert.NotContains(t, r.log, canary)
	assert.NotContains(t, r.rec.Body.String(), canary)
	for _, rec := range r.records.Records() {
		assert.NotContains(t, fmt.Sprint(rec.Body()), canary)
		for _, kv := range audittest.Attributes(rec) {
			assert.NotContains(t, kv.Value.Emit(), canary, string(kv.Key))
		}
	}
}

func TestLDAPRefusedSignInRecords(t *testing.T) {
	t.Run("no entry is an unknown account, naming nothing", func(t *testing.T) {
		r := refusedLogin(t, &fakeLDAP{entries: 0}, canary, canary)
		require.Equal(t, http.StatusForbidden, r.rec.Code)
		got := auditlogtest.Only(t, r.records)
		assert.Equal(t, "authn.login.ldap", auditlogtest.String(got, "krateo.action"))
		assert.Equal(t, "unknown_account", auditlogtest.String(got, audit.KeyDenialReason))
		assert.Empty(t, auditlogtest.String(got, audit.KeyAffectedUser))
		assert.Empty(t, auditlogtest.String(got, audit.KeyUserName))
		assert.Equal(t, "/ldap/login?name=corp", auditlogtest.String(got, audit.KeyRequestURI))
		r.noCanary(t)
	})
	t.Run("two entries are an ambiguous account, naming nothing", func(t *testing.T) {
		r := refusedLogin(t, &fakeLDAP{entries: 2}, canary, canary)
		require.Equal(t, http.StatusMultipleChoices, r.rec.Code)
		got := auditlogtest.Only(t, r.records)
		assert.Equal(t, "ambiguous_account", auditlogtest.String(got, audit.KeyDenialReason))
		assert.Empty(t, auditlogtest.String(got, audit.KeyAffectedUser))
		r.noCanary(t)
	})
	t.Run("a refused bind is bad credentials of the entry's own username, never the DN or what was typed", func(t *testing.T) {
		f := &fakeLDAP{entries: 1, uid: "carol", userDN: "uid=carol,ou=people,dc=example", userBind: ldapErr(ldap.LDAPResultInvalidCredentials)}
		r := refusedLogin(t, f, canary, canary)
		require.Equal(t, http.StatusForbidden, r.rec.Code)
		got := auditlogtest.Only(t, r.records)
		assert.Equal(t, "bad_credentials", auditlogtest.String(got, audit.KeyDenialReason))
		assert.Equal(t, "carol", auditlogtest.String(got, audit.KeyAffectedUser))
		assert.Empty(t, auditlogtest.String(got, audit.KeyAffectedUserUID), "an entry has no UID here")
		assert.Empty(t, auditlogtest.String(got, audit.KeyUserName))
		r.noCanary(t)
		for _, rec := range r.records.Records() {
			for _, kv := range audittest.Attributes(rec) {
				assert.NotContains(t, kv.Value.Emit(), "ou=people", "never the DN: %s", kv.Key)
			}
		}
	})
	t.Run("a server fault is no refused sign-in", func(t *testing.T) {
		r := refusedLogin(t, &fakeLDAP{entries: 1, userBind: ldapErr(ldap.LDAPResultUnavailable)}, "alice", "pw")
		require.Equal(t, http.StatusInternalServerError, r.rec.Code)
		assert.Empty(t, r.records.Records())
		r = refusedLogin(t, &fakeLDAP{search: ldapErr(ldap.LDAPResultOperationsError)}, "alice", "pw")
		assert.Empty(t, r.records.Records())
	})
}

// Equal work for known and unknown users: the same LDAP operations in the same
// order, the same number, whatever the password, empty included; and the one
// answer.
func TestLDAPEqualWorkForKnownAndUnknownUsers(t *testing.T) {
	for _, pw := range []string{"guess", ""} {
		t.Run(fmt.Sprintf("password %q", pw), func(t *testing.T) {
			known := refusedLogin(t, &fakeLDAP{entries: 1, userBind: ldapErr(ldap.LDAPResultInvalidCredentials)}, "alice", pw)
			unknown := refusedLogin(t, &fakeLDAP{entries: 0}, "nobody", pw)
			assert.Equal(t, known.ldap.ops, unknown.ldap.ops, "the same operations in the same order")
			assert.Equal(t, []string{"starttls", "bind", "search", "bind"}, unknown.ldap.ops)
			assert.Equal(t, known.rec.Code, unknown.rec.Code)
			assert.Equal(t, known.rec.Header(), unknown.rec.Header())
			assert.Equal(t, known.rec.Body.String(), unknown.rec.Body.String())

			// The second bind is an entry that cannot exist, with the typed password.
			dn := unknown.ldap.binds[1]
			assert.True(t, strings.HasPrefix(dn, "cn=authn-absent-") && strings.HasSuffix(dn, ",dc=example"), dn)
			assert.NotContains(t, dn, "nobody")
			assert.Equal(t, pw, unknown.ldap.passwords[1])
			assert.Equal(t, pw, known.ldap.passwords[1])
		})
	}
	// Each unknown user's absent entry is its own.
	a := refusedLogin(t, &fakeLDAP{}, "x", "p")
	b := refusedLogin(t, &fakeLDAP{}, "x", "p")
	assert.NotEqual(t, a.ldap.binds[1], b.ldap.binds[1])
}

// A found user's group search never runs for a refused bind, and an unknown
// user makes no search for groups either.
func TestLDAPRefusedLoginsMakeOneSearch(t *testing.T) {
	r := refusedLogin(t, &fakeLDAP{entries: 0}, "nobody", "pw")
	assert.Equal(t, 1, r.ldap.searches)
	r = refusedLogin(t, &fakeLDAP{entries: 1, userBind: ldapErr(ldap.LDAPResultInvalidCredentials)}, "alice", "pw")
	assert.Equal(t, 1, r.ldap.searches)
}
