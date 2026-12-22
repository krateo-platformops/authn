package usernames

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
)

// postAudited is post with an audit Recorder.
func postAudited(t *testing.T, rc *rest.Config, naming storage.Naming, path, reqBody string) (*httptest.ResponseRecorder, *audittest.Recorder) {
	t.Helper()
	ar, rec := auditlogtest.New(t)
	opts := Options{Audience: "authn", Naming: naming, Audit: ar.WithNaming(naming)}
	h := ReserveRoute(rc, opts).Handler()
	if path == ReleasePath {
		h = ReleaseRoute(rc, opts).Handler()
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer t")
	resp := httptest.NewRecorder()
	auditlog.Middleware(h).ServeHTTP(resp, req)
	return resp, rec
}

// Every reserve or release of an authenticated caller is one conformant
// record: the caller's mapping as actor, the name's Secret as target, the verb
// create or delete, the outcome and, when refused, the reason. A change names
// the Secret's uid and resourceVersion and the apiserver's status.
func TestReservationRecords(t *testing.T) {
	type want struct {
		action, verb, outcome, reason string
		code                          int64
		uid                           bool
	}
	other := shell(exactNaming, "alice", "someone-else")
	for _, tc := range []struct {
		name  string
		path  string
		spec  string
		body  string
		setup func(c *cluster)
		secs  []corev1.Secret
		http  int
		want  want
	}{
		{name: "a reservation written", path: ReservePath, spec: optedInReserve, body: oidcBody("alice", "9f1"), http: 200,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeSuccess, "", 201, true}},
		{name: "a reservation already held", path: ReservePath, spec: optedInReserve, body: oidcBody("alice", "someone-else"), secs: []corev1.Secret{other}, http: 200,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeSuccess, "", 0, false}},
		{name: "a name another identity holds", path: ReservePath, spec: optedInReserve, body: oidcBody("alice", "9f1"), secs: []corev1.Secret{other}, http: 409,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeDenied, audit.DenialReasonNameClaimed, 0, false}},
		{name: "a reserved name", path: ReservePath, spec: optedInReserve, body: oidcBody("admin", "9f1"), http: 409,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeDenied, audit.DenialReasonNameReserved, 0, false}},
		{name: "a name not issuable", path: ReservePath, spec: optedInReserve, body: oidcBody("Alice@Example", "9f1"), http: 422,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeDenied, audit.DenialReasonNameNotIssued, 0, false}},
		{name: "a provisioned name", path: ReservePath, spec: optedInReserve, body: oidcBody("alice", "9f1"), setup: func(c *cluster) { c.users["alice"] = true }, http: 409,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeDenied, audit.DenialReasonNameProvisioned, 0, false}},
		{name: "a bound name", path: ReservePath, spec: optedInReserve, body: oidcBody("alice", "9f1"), setup: func(c *cluster) { c.bound = []string{"alice"} }, http: 409,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeDenied, audit.DenialReasonNameBound, 0, false}},
		{name: "a caller that didn't opt in", path: ReservePath, spec: optedIn, body: oidcBody("alice", "9f1"), http: 403,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeDenied, audit.DenialReasonUsernameReserveNotAllowed, 0, false}},
		{name: "a request that names no claimant", path: ReservePath, spec: optedInReserve, body: `{"username":"alice"}`, http: 400,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeDenied, audit.DenialReasonInvalidRequest, 0, false}},
		{name: "a store that fails", path: ReservePath, spec: optedInReserve, body: oidcBody("alice", "9f1"), setup: func(c *cluster) { c.createStatus = 500 }, http: 503,
			want: want{auditlog.ActionUsernameReserve, "create", audit.OutcomeFailure, "", 500, false}},

		{name: "a reservation released", path: ReleasePath, spec: optedInReserve, body: oidcBody("alice", "someone-else"), secs: []corev1.Secret{other}, http: 200,
			want: want{auditlog.ActionUsernameRelease, "delete", audit.OutcomeSuccess, "", 200, true}},
		{name: "nothing to release", path: ReleasePath, spec: optedInReserve, body: oidcBody("alice", "9f1"), http: 200,
			want: want{auditlog.ActionUsernameRelease, "delete", audit.OutcomeSuccess, "", 0, false}},
		{name: "a release of another's", path: ReleasePath, spec: optedInReserve, body: oidcBody("alice", "9f1"), secs: []corev1.Secret{other}, http: 200,
			want: want{auditlog.ActionUsernameRelease, "delete", audit.OutcomeSuccess, "", 0, false}},
		{name: "a release of a session", path: ReleasePath, spec: optedInReserve, body: oidcBody("alice", "someone-else"),
			secs: []corev1.Secret{func() corev1.Secret {
				s := shell(exactNaming, "alice", "someone-else")
				s.Annotations[storage.StrategyAnnotation] = "oidc"
				s.Data = map[string][]byte{storage.ClientCertLabel: []byte("c")}
				return s
			}()}, http: 409,
			want: want{auditlog.ActionUsernameRelease, "delete", audit.OutcomeDenied, audit.DenialReasonNameInUse, 0, false}},
		{name: "a release by a caller that didn't opt in", path: ReleasePath, spec: optedIn, body: oidcBody("alice", "9f1"), http: 403,
			want: want{auditlog.ActionUsernameRelease, "delete", audit.OutcomeDenied, audit.DenialReasonUsernameReserveNotAllowed, 0, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rc := newCluster(t, tc.spec, tc.secs...)
			if tc.setup != nil {
				tc.setup(c)
			}
			resp, rec := postAudited(t, rc, exactNaming, tc.path, tc.body)
			require.Equal(t, tc.http, resp.Code, resp.Body.String())
			r := only(t, rec)

			assert.Equal(t, tc.want.action, auditlogtest.String(r, "krateo.action"))
			assert.Equal(t, tc.want.verb, auditlogtest.String(r, audit.KeyVerb))
			assert.Equal(t, tc.want.outcome, auditlogtest.String(r, audit.KeyOutcome))
			assert.Equal(t, "identity-lifecycle-controller", auditlogtest.String(r, "user.name"), "the actor is the caller's mapping")
			assert.Equal(t, "secrets", auditlogtest.String(r, "krateo.audit.object_ref.resource"))
			if tc.want.reason != "" {
				assert.Equal(t, tc.want.reason, auditlogtest.String(r, audit.KeyDenialReason))
			} else {
				assert.False(t, has(r, audit.KeyDenialReason))
			}
			code, hasCode := statusCode(r)
			assert.Equal(t, tc.want.code != 0, hasCode)
			assert.Equal(t, tc.want.code, code)
			assert.Equal(t, tc.want.uid, has(r, "krateo.audit.object_ref.uid"))
			if tc.name != "a request that names no claimant" && tc.name != "a reserved name" && tc.want.reason != audit.DenialReasonNameNotIssued {
				assert.Equal(t, "alice-clientconfig", auditlogtest.String(r, "krateo.audit.object_ref.name"), "the target is the name's Secret")
			}
			assert.NotContains(t, auditlogtest.String(r, "message"), "alice")

			// The account the request names, in authn's form: the requested
			// account's, never the holder's, and absent when the body couldn't
			// be read.
			wantClaim := requestedClaim(tc.body)
			if tc.want.reason == audit.DenialReasonInvalidRequest {
				wantClaim = ""
			}
			assert.Equal(t, wantClaim, auditlogtest.String(r, audit.KeyReservedForClaim))
			assert.Equal(t, wantClaim != "", has(r, audit.KeyReservedForClaim))
			// A success that wrote nothing says so, with no status and no uid.
			nothing := tc.want.outcome == audit.OutcomeSuccess && tc.want.code == 0
			assert.Equal(t, nothing, has(r, audit.KeyNoChange))
			if nothing {
				assert.True(t, boolAttr(r, audit.KeyNoChange), "no_change is true")
			}
			// verb and method are those of the Secret's write, with no_change too.
			wantMethod := map[string]string{"create": "POST", "delete": "DELETE"}[tc.want.verb]
			assert.Equal(t, wantMethod, auditlogtest.String(r, "http.request.method"))
			// Whoever holds the name, the record doesn't say.
			if tc.name == "a name another identity holds" || tc.name == "a release of another's" {
				assert.Contains(t, auditlogtest.String(r, audit.KeyReservedForClaim), "9f1", "the requested account's")
				assert.NotContains(t, auditlogtest.String(r, audit.KeyReservedForClaim), "someone-else", "never the holder's")
			}
		})
	}
}

// requestedClaim is the claim of the claimant a request body names, "" when it
// names none.
func requestedClaim(body string) string {
	var b struct {
		Claimant *struct{ Strategy, Issuer, Subject string }
	}
	if json.Unmarshal([]byte(body), &b) != nil || b.Claimant == nil {
		return ""
	}
	return storage.EncodeClaim(storage.Strategy(strings.ToLower(b.Claimant.Strategy)), b.Claimant.Issuer, b.Claimant.Subject)
}

// A caller the TokenReview verified but no mapping names is recorded under
// the reserve and the release action as well (authn#132).
func TestReservationRecordsAnUnmappedCaller(t *testing.T) {
	for _, path := range []string{ReservePath, ReleasePath} {
		// The TokenReview verifies the caller; no mapping names it.
		rc := apiserver(t, review(caller), mappings(""))
		resp, rec := postAudited(t, rc, exactNaming, path, oidcBody("alice", "9f1"))
		require.Equal(t, http.StatusForbidden, resp.Code)
		r := only(t, rec, unmapped...)
		action := auditlog.ActionUsernameReserve
		if path == ReleasePath {
			action = auditlog.ActionUsernameRelease
		}
		assert.Equal(t, action, auditlogtest.String(r, "krateo.action"))
		assert.Equal(t, audit.DenialReasonNoMapping, auditlogtest.String(r, audit.KeyDenialReason))
		assert.False(t, has(r, audit.KeyReservedForClaim), "the body was not read")
	}
}

// No log line of a reserve or a release names the caller or the name, the
// claimant's issuer or subject, whatever the outcome: the audit record carries
// the caller and the Secret.
func TestReservationLogsNoIdentity(t *testing.T) {
	user := logtest.User
	for _, tc := range []struct {
		name  string
		path  string
		spec  string
		body  string
		setup func(c *cluster)
		code  int
	}{
		{"reserved", ReservePath, optedInReserve, claimantBody(user, "oidc", issuer, logtest.Marker+"-sub"), nil, 200},
		{"a name bound", ReservePath, optedInReserve, claimantBody(user, "oidc", issuer, logtest.Marker+"-sub"), func(c *cluster) { c.bound = []string{user} }, 409},
		{"a name claimed", ReservePath, optedInReserve, claimantBody(user, "oidc", issuer, logtest.Marker+"-sub"), func(c *cluster) {
			c.put(shell(storage.Naming{}, user, logtest.Marker+"-other"))
		}, 409},
		{"a store that fails", ReservePath, optedInReserve, claimantBody(user, "oidc", issuer, logtest.Marker+"-sub"), func(c *cluster) { c.createStatus = 500 }, 503},
		{"not opted in", ReservePath, optedIn, claimantBody(user, "oidc", issuer, logtest.Marker+"-sub"), nil, 403},
		{"not JSON", ReservePath, optedInReserve, user, nil, 400},
		{"released", ReleasePath, optedInReserve, claimantBody(user, "oidc", issuer, logtest.Marker+"-sub"), func(c *cluster) {
			c.put(shell(storage.Naming{}, user, logtest.Marker+"-sub"))
		}, 200},
		{"a release of another's", ReleasePath, optedInReserve, claimantBody(user, "oidc", issuer, logtest.Marker+"-sub"), func(c *cluster) {
			c.put(shell(storage.Naming{}, user, logtest.Marker+"-other"))
		}, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rc := newCluster(t, tc.spec)
			if tc.setup != nil {
				tc.setup(c)
			}
			opts := Options{Audience: "authn", Now: time.Now}
			h := ReserveRoute(rc, opts).Handler()
			if tc.path == ReleasePath {
				h = ReleaseRoute(rc, opts).Handler()
			}
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer t")
			req, logs := logtest.Request(req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			logtest.NoIdentity(t, logs)
		})
	}
}

// boolAttr is the record's bool attribute key.
func boolAttr(r sdklog.Record, key string) bool {
	for _, kv := range audittest.Attributes(r) {
		if string(kv.Key) == key {
			return kv.Value.AsBool()
		}
	}
	return false
}

// A claimant with unusual characters (an LDAP DN with commas, an umlaut and
// quotes) is recorded in authn's claim form, exactly as the Secret holds it, on
// a reserve and on a release.
func TestReservationRecordsAnUnusualClaimant(t *testing.T) {
	dn := `CN=Müller\, Hans,OU="Ops, EU",DC=example,DC=org`
	body := claimantBody("hans", "ldap", "corp-ldap", dn)
	want := storage.EncodeClaim(storage.StrategyLDAP, "corp-ldap", dn)
	for _, path := range []string{ReservePath, ReleasePath} {
		_, rc := newCluster(t, optedInReserve)
		resp, rec := postAudited(t, rc, exactNaming, path, body)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		r := only(t, rec)
		assert.Equal(t, want, auditlogtest.String(r, audit.KeyReservedForClaim), path)
	}
}
