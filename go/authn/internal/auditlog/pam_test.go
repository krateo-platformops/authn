package auditlog

import (
	"net/http"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every cause the exchange can refuse with maps to its own declared reason,
// and the approver is recorded only where the schema allows it.
func TestPAMExchangeReasonsAndApprover(t *testing.T) {
	reasons := map[string]string{
		"stepup_missing":            audit.DenialReasonStepUpRequired,
		"stepup_stale":              audit.DenialReasonStaleAuthentication,
		"invalid_request":           audit.DenialReasonInvalidRequest,
		"grant_not_found":           "grant_not_found",
		"grant_expired":             "grant_expired",
		"grant_revoked":             "grant_revoked",
		"grant_not_active":          "grant_not_active",
		"grant_not_approved":        "grant_not_approved",
		"requester_mismatch":        "requester_mismatch",
		"credential_grant_mismatch": "credential_grant_mismatch",
		"session_ended":             audit.DenialReasonSessionEnded,
	}
	require.Len(t, pamDenialReasons, len(reasons))
	for cause, want := range reasons {
		t.Run("denied "+cause, func(t *testing.T) {
			r, rec := newRecorder(t)
			req := get("/pam/exchange")
			req.Method = http.MethodPost
			// Even a stray approvedBy is not recorded off grant_not_approved.
			r.PAMExchange(req, PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: audit.OutcomeDenied, Cause: cause, ApprovedBy: "bob"})
			got := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, got)
			v, ok := attr(t, audittest.Attributes(got), audit.KeyDenialReason)
			require.True(t, ok)
			assert.Equal(t, want, v.AsString())
			_, has := attr(t, audittest.Attributes(got), audit.KeyApproverUserName)
			assert.False(t, has)
		})
	}

	run := func(rec PAMExchangeRecord) (string, bool, string) {
		r, recd := newRecorder(t)
		req := get("/pam/exchange")
		req.Method = http.MethodPost
		r.PAMExchange(req, rec)
		got := recd.Only(t)
		// A malformed approver is omitted and marked: conformant only with the
		// gap allowed, which is the point of the marker.
		if strings.ContainsRune(rec.ApprovedBy, 0) {
			audittest.AssertConformant(t, audit.WriterRequest, got, audittest.AllowIncomplete(audit.KeyApproverUserName))
		} else {
			audittest.AssertConformant(t, audit.WriterRequest, got)
		}
		attrs := audittest.Attributes(got)
		a, has := attr(t, attrs, audit.KeyApproverUserName)
		inc, _ := attr(t, attrs, audit.KeyIncomplete)
		return a.AsString(), has, inc.AsString()
	}
	t.Run("success carries the approver", func(t *testing.T) {
		a, has, _ := run(PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: audit.OutcomeSuccess, ApprovedBy: "bob"})
		assert.True(t, has)
		assert.Equal(t, "bob", a)
	})
	t.Run("a malformed approver is omitted and marked", func(t *testing.T) {
		_, has, inc := run(PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: audit.OutcomeSuccess, ApprovedBy: "bo\x00b"})
		assert.False(t, has)
		assert.Contains(t, inc, audit.MarkerApprover)
	})
	t.Run("self-approval is recorded on grant_not_approved", func(t *testing.T) {
		a, has, _ := run(PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: audit.OutcomeDenied, Cause: "grant_not_approved", ApprovedBy: "alice"})
		assert.True(t, has)
		assert.Equal(t, "alice", a)
	})
	t.Run("nobody approved: absent", func(t *testing.T) {
		_, has, _ := run(PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: audit.OutcomeDenied, Cause: "grant_not_approved"})
		assert.False(t, has)
	})
	t.Run("failure never carries it", func(t *testing.T) {
		_, has, _ := run(PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: audit.OutcomeFailure, ApprovedBy: "bob"})
		assert.False(t, has)
	})
}

// A request naming no Grant targets the endpoint's path and has no object.
func TestPAMExchangeWithoutGrantHasNoObject(t *testing.T) {
	r, rec := newRecorder(t)
	req := get("/pam/exchange?grant=secret")
	req.Method = http.MethodPost
	r.PAMExchange(req, PAMExchangeRecord{Requester: "alice", Outcome: audit.OutcomeDenied, Cause: "invalid_request"})
	got := rec.Only(t)
	audittest.AssertConformant(t, audit.WriterRequest, got)
	audittest.AssertRequiredKeysDetected(t, audit.WriterRequest, got)
	attrs := audittest.Attributes(got)
	for _, kv := range attrs {
		k := string(kv.Key)
		assert.False(t, strings.HasPrefix(k, "krateo.audit.object_ref") || strings.HasPrefix(k, "k8s."), k)
		assert.NotContains(t, kv.Value.Emit(), "secret", k)
	}
	v, ok := attr(t, attrs, "url.path")
	require.True(t, ok)
	assert.Equal(t, "/pam/exchange", v.AsString())
}
