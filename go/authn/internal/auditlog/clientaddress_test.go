package auditlog

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testHeader = "X-Krateo-Client-Address"

// recordKinds drives every record authn writes for a received request.
var recordKinds = map[string]func(r *Recorder, req *http.Request){
	"issuance": func(r *Recorder, req *http.Request) {
		r.Issuance(req, LoginAction("basic"), alice(), jwtutil.PrincipalHuman, created(), nil)
	},
	"unmapped": func(r *Recorder, req *http.Request) {
		r.Unmapped(req, ActionDelegate, "u", "", audit.OutcomeDenied, MappingMissing, 0)
	},
	"refused sign-in": func(r *Recorder, req *http.Request) {
		r.Refused(req, Attempt{Action: LoginAction("basic"), Cause: SignInBadPassword, Target: Target{Name: "alice"}})
		r.Wait()
	},
	"exchange": func(r *Recorder, req *http.Request) {
		r.Exchange(req, ExchangeRecord{Requester: "alice", Audience: "a", Outcome: audit.OutcomeSuccess})
	},
	"pam exchange": func(r *Recorder, req *http.Request) {
		r.PAMExchange(req, PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: audit.OutcomeDenied, Cause: "invalid_request"})
	},
	"delegation": func(r *Recorder, req *http.Request) {
		r.Delegation(req, agentMapping(), "agent", nil, nil, audit.OutcomeDenied, DelegationNotAllowed, "")
	},
	"username check": func(r *Recorder, req *http.Request) {
		r.UsernameCheck(req, agentMapping(), "agent", audit.OutcomeSuccess, audit.CheckResultAvailable, NoCheckDenial, 0)
	},
}

// through runs one request, with the given header lines, through handler
// wrapped as a listener is, and writes the record kind from inside it.
func through(t *testing.T, wrap func(http.Handler) http.Handler, kind string, headers [][2]string) (string, bool, []string) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	r, rec := newRecorder(t)
	req := get("/x")
	req.Method = http.MethodPost
	for _, h := range headers {
		req.Header.Add(h[0], h[1])
	}
	wrap(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) { recordKinds[kind](r, req) })).ServeHTTP(httptest.NewRecorder(), req)
	got := rec.Only(t)
	if kind != "unmapped" { // a bare mapping refusal is checked in its own tests
		audittest.AssertConformant(t, audit.WriterRequest, got)
	}
	attrs := audittest.Attributes(got)
	v, ok := attr(t, attrs, audit.KeyClientAddress)
	var ips []string
	if s, has := attr(t, attrs, audit.KeySourceIPs); has {
		ips = []string{s.Emit()}
	}
	return v.AsString(), ok, ips
}

func edge(h http.Handler) http.Handler { return EdgeClientAddress(testHeader, zerolog.Nop(), h) }

// okf-feature: client-address
func TestClientAddressIsRecordedOnEveryKindOnlyFromTheEdge(t *testing.T) {
	for kind := range recordKinds {
		t.Run(kind, func(t *testing.T) {
			got, ok, _ := through(t, edge, kind, [][2]string{{testHeader, "203.0.113.7"}})
			assert.True(t, ok)
			assert.Equal(t, "203.0.113.7", got)

			// Not wrapped by the edge handler (the public and internal listeners):
			// the header is ignored whatever it says.
			_, ok, _ = through(t, func(h http.Handler) http.Handler { return h }, kind, [][2]string{{testHeader, "203.0.113.7"}})
			assert.False(t, ok, "a request that did not arrive on the edge listener has no client address")

			// Switch off: the edge handler passes through untouched.
			_, ok, _ = through(t, func(h http.Handler) http.Handler { return EdgeClientAddress("", zerolog.Nop(), h) }, kind, [][2]string{{testHeader, "203.0.113.7"}})
			assert.False(t, ok)
		})
	}
}

// okf-feature: client-address
func TestClientAddressForms(t *testing.T) {
	canon := map[string]string{
		"203.0.113.7":           "203.0.113.7",
		"2001:db8::1":           "2001:db8::1",
		"2001:0DB8:0:0:0:0:0:1": "2001:db8::1",
		"::ffff:203.0.113.7":    "203.0.113.7",
	}
	for in, want := range canon {
		got, ok, _ := through(t, edge, "exchange", [][2]string{{testHeader, in}})
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{
		"", "203.0.113.7, 198.51.100.1", "203.0.113.7:443", "[2001:db8::1]", "[2001:db8::1]:443", "fe80::1%eth0",
		"example.com", "203.0.113.007", " ", "203.0.113.7 198.51.100.1", "203.0.113.7\x00", "\xff\xfe", "unknown", "203.0.113.0/24",
	} {
		_, ok, _ := through(t, edge, "exchange", [][2]string{{testHeader, in}})
		assert.False(t, ok, "%q is not one bare address", in)
	}
}

func TestClientAddressRepeatedHeaderIsLeftOut(t *testing.T) {
	_, ok, _ := through(t, edge, "exchange", [][2]string{{testHeader, "203.0.113.7"}, {testHeader, "203.0.113.7"}})
	assert.False(t, ok, "the same value twice is still two values")
	// Different letter case is the same header.
	_, ok, _ = through(t, edge, "exchange", [][2]string{{testHeader, "203.0.113.7"}, {strings.ToLower(testHeader), "198.51.100.1"}})
	assert.False(t, ok, "two lines in different case are repeated")
	got, ok, _ := through(t, edge, "exchange", [][2]string{{strings.ToUpper(testHeader), "203.0.113.7"}})
	assert.True(t, ok, "the name matches in any letter case")
	assert.Equal(t, "203.0.113.7", got)
}

// X-Forwarded-For never sets it, and source_ips stays what it was.
//
// okf-feature: client-address
func TestForwardedForNeverSetsTheClientAddress(t *testing.T) {
	_, ok, ips := through(t, edge, "exchange", [][2]string{{"X-Forwarded-For", "203.0.113.7"}})
	assert.False(t, ok)
	assert.Equal(t, []string{`["203.0.113.7","10.0.0.9"]`}, ips, "source_ips: the entries, then the peer")

	_, ok, ips = through(t, edge, "exchange", [][2]string{{"X-Forwarded-For", "198.51.100.1"}, {testHeader, "203.0.113.7"}})
	assert.True(t, ok)
	assert.Equal(t, []string{`["198.51.100.1","10.0.0.9"]`}, ips, "source_ips is unchanged by the client address")
}

func TestValidClientAddressHeader(t *testing.T) {
	for _, n := range []string{"X-Krateo-Client-Address", "x-real-ip", "CF-Connecting-IP"} {
		assert.True(t, ValidClientAddressHeader(n), n)
	}
	for _, n := range []string{"", "X-Forwarded-For", "x-forwarded-for", "A B", "A:B", "X_Y", "Ä", "A\n"} {
		assert.False(t, ValidClientAddressHeader(n), "%q", n)
	}
}

// The debug line never carries the value.
func TestClientAddressDebugLineHasNoValue(t *testing.T) {
	var sb strings.Builder
	log := zerolog.New(&sb).Level(zerolog.DebugLevel)
	req := get("/x")
	req.Header.Set(testHeader, "203.0.113.7:99")
	rec := httptest.NewRecorder()
	EdgeClientAddress(testHeader, log, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)
	require.NotEmpty(t, sb.String(), "a debug line says the value was not recorded")
	assert.NotContains(t, sb.String(), "203.0.113.7")
}

// authn's own rule, before the audit library's Emit applies its own: what the
// edge handler puts in the context is canonical, and nothing else is put there.
func TestEdgeHandlerContextValue(t *testing.T) {
	seen := func(lines ...[2]string) string {
		req := get("/x")
		for _, l := range lines {
			req.Header.Add(l[0], l[1])
		}
		var got string
		edge(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = ClientAddress(r.Context()) })).ServeHTTP(httptest.NewRecorder(), req)
		return got
	}
	assert.Equal(t, "203.0.113.7", seen([2]string{testHeader, "203.0.113.7"}))
	assert.Equal(t, "203.0.113.7", seen([2]string{testHeader, "::ffff:203.0.113.7"}), "IPv4-mapped is written as IPv4")
	assert.Equal(t, "2001:db8::1", seen([2]string{testHeader, "2001:0DB8:0:0:0:0:0:1"}), "IPv6 in its short form")
	for _, bad := range []string{"", "203.0.113.7, 198.51.100.1", "203.0.113.7:443", "[2001:db8::1]", "fe80::1%eth0", "example.com", "\xff"} {
		assert.Empty(t, seen([2]string{testHeader, bad}), "%q", bad)
	}
	assert.Empty(t, seen([2]string{testHeader, "203.0.113.7"}, [2]string{testHeader, "203.0.113.7"}))
	assert.Empty(t, seen([2]string{"X-Forwarded-For", "203.0.113.7"}))
}
