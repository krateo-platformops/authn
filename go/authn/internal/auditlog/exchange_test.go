package auditlog

import (
	"net/http"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The exchange's record conforms in every outcome, carries the endpoint's
// path (no query) as its target and no object_ref key at all, and the
// requested audience only where it is meant to ride.
func TestExchangeRecordsConform(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rec          ExchangeRecord
		wantAudience bool
		denial       string
	}{
		{"issued", ExchangeRecord{Requester: "alice", Roles: []string{"devs"}, Audience: "krateo-x", Outcome: audit.OutcomeSuccess}, true, ""},
		{"audience_not_allowed", ExchangeRecord{Requester: "alice", Audience: "nope", Outcome: audit.OutcomeDenied, Cause: "audience_not_allowed"}, true, audit.DenialReasonAudienceNotAllowed},
		{"stepup_missing", ExchangeRecord{Requester: "alice", Audience: "krateo-x", Outcome: audit.OutcomeDenied, Cause: "stepup_missing"}, false, audit.DenialReasonStepUpRequired},
		{"stepup_stale", ExchangeRecord{Requester: "alice", Audience: "krateo-x", Outcome: audit.OutcomeDenied, Cause: "stepup_stale"}, false, audit.DenialReasonStaleAuthentication},
		{"invalid_request", ExchangeRecord{Requester: "alice", Outcome: audit.OutcomeDenied, Cause: "invalid_request"}, false, audit.DenialReasonInvalidRequest},
		{"failed", ExchangeRecord{Requester: "alice", Audience: "krateo-x", Outcome: audit.OutcomeFailure}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, rec := newRecorder(t)
			req := get("/exchange?audience=secret-in-query")
			req.Method = http.MethodPost
			r.Exchange(req, tc.rec)
			got := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, got)
			audittest.AssertRequiredKeysDetected(t, audit.WriterRequest, got)

			attrs := audittest.Attributes(got)
			for _, kv := range attrs {
				k := string(kv.Key)
				assert.False(t, strings.HasPrefix(k, "krateo.audit.object_ref"), "object_ref key %s", k)
				assert.NotContains(t, kv.Value.Emit(), "secret-in-query", k)
			}
			v, ok := attr(t, attrs, "url.path")
			require.True(t, ok)
			assert.Equal(t, "/exchange", v.AsString())
			v, _ = attr(t, attrs, "krateo.action")
			assert.Equal(t, ActionTokenExchange, v.AsString())
			a, has := attr(t, attrs, "krateo.audit.token.audience")
			assert.Equal(t, tc.wantAudience, has)
			if has {
				assert.Equal(t, tc.rec.Audience, a.AsString())
			}
			if tc.denial != "" {
				d, _ := attr(t, attrs, "krateo.audit.denial_reason")
				assert.Equal(t, tc.denial, d.AsString())
			}
			// The audience is never in the body.
			for _, kv := range attrs {
				if kv.Value.Emit() == tc.rec.Audience && tc.rec.Audience != "" {
					assert.Equal(t, "krateo.audit.token.audience", string(kv.Key))
				}
			}
		})
	}
}

// The exchange's record and /delegate's, side by side: the actions differ and
// the exchange names no object while /delegate's names its mapping.
func TestExchangeRecordIsNotDelegates(t *testing.T) {
	assert.NotEqual(t, ActionDelegate, ActionTokenExchange)
	assert.Equal(t, "token.exchange", ActionTokenExchange)

	r, rec := newRecorder(t)
	dreq := get("/delegate")
	dreq.Method = http.MethodPost
	r.Delegation(dreq, agentMapping(), jwtutil.PrincipalAgent, nil, nil, audit.OutcomeDenied, DelegationNotAllowed, "")
	ereq := get("/exchange")
	ereq.Method = http.MethodPost
	r.Exchange(ereq, ExchangeRecord{Requester: "alice", Audience: "krateo-x", Outcome: audit.OutcomeSuccess})

	recs := rec.Records()
	require.Len(t, recs, 2)
	var action [2]string
	var objectRefs [2]int
	for i, rc := range recs {
		for _, kv := range audittest.Attributes(rc) {
			k := string(kv.Key)
			if k == "krateo.action" {
				action[i] = kv.Value.AsString()
			}
			if strings.HasPrefix(k, "krateo.audit.object_ref") {
				objectRefs[i]++
			}
		}
	}
	assert.Equal(t, [2]string{ActionDelegate, ActionTokenExchange}, action)
	assert.NotEqual(t, action[0], action[1])
	assert.Positive(t, objectRefs[0], "/delegate names its mapping")
	assert.Zero(t, objectRefs[1], "the exchange names no object")
}
