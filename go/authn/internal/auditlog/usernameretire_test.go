package auditlog

import (
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A caller without a mapping has a record of its own, and no recorder writes none.
func TestUsernameRetireUnmapped(t *testing.T) {
	r, rec := newRecorder(t)
	r.UsernameRetire(post("/usernames/retire"), RetireRecord{User: "system:serviceaccount:x:y", Outcome: audit.OutcomeDenied, Unmapped: MappingMissing, Username: "alice"})
	r.Wait()
	got := rec.Only(t)
	audittest.AssertConformant(t, audit.WriterRequest, got,
		audittest.AllowIncomplete("krateo.audit.actor_class", audit.KeyVerb, "http.request.method", "krateo.audit.preview"))
	_, has := attr(t, audittest.Attributes(got), audit.KeyAffectedUser)
	assert.False(t, has)
	var none *Recorder
	none.UsernameRetire(post("/usernames/retire"), RetireRecord{})
}

// What a record says, case by case.
func TestUsernameRetireEvent(t *testing.T) {
	r, _ := newRecorder(t)
	caller := &sav1alpha1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}, Spec: sav1alpha1.ServiceAccountSpec{Groups: []string{"svc"}}}
	held := `["oidc","kc","alice-id"]`
	n := func(i int64) *int64 { return &i }
	for name, tc := range map[string]struct {
		rec  RetireRecord
		want audit.Event
	}{
		"retired": {RetireRecord{Outcome: audit.OutcomeSuccess, StatusCode: 200, UID: "u", Claim: held, Counted: true, Removed: 3},
			audit.Event{Message: msgRetired, StatusCode: 200, ObjectUID: "u", AffectedUserClaim: held, SessionCredentialsRemoved: n(3)}},
		"retired, never used": {RetireRecord{Outcome: audit.OutcomeSuccess, StatusCode: 200, UID: "u", NoClaim: true, Counted: true},
			audit.Event{Message: msgRetired, StatusCode: 200, ObjectUID: "u", AffectedUserNoClaim: true, SessionCredentialsRemoved: n(0)}},
		"already": {RetireRecord{Outcome: audit.OutcomeSuccess, StatusCode: 200, UID: "u", Claim: held, Counted: true, NoChange: true},
			audit.Event{Message: msgRetired, NoChange: true, SessionCredentialsRemoved: n(0)}},
		"failed, nothing changed": {RetireRecord{Outcome: audit.OutcomeFailure, StatusCode: 503, UID: "u", Claim: held},
			audit.Event{Message: msgRetireFailed, StatusCode: 503, AffectedUserClaim: held}},
		"failed in part": {RetireRecord{Outcome: audit.OutcomeFailure, StatusCode: 503, UID: "u", Claim: held, Counted: true, Remaining: 2},
			audit.Event{Message: msgRetireFailed, StatusCode: 503, AffectedUserClaim: held, SessionCredentialsRemoved: n(0), SessionCredentialsRemaining: n(2)}},
		"failed in part, uncounted": {RetireRecord{Outcome: audit.OutcomeFailure, StatusCode: 503, Counted: true, Removed: 1},
			audit.Event{Message: msgRetireFailed, StatusCode: 503, SessionCredentialsRemoved: n(1)}},
		"no right":         {denied(RetireNotAllowed, held), audit.Event{Message: msgRetireRefused, DenialReason: "retire_not_allowed"}},
		"not a person":     {denied(RetireNotAPerson, held), audit.Event{Message: msgRetireRefused, DenialReason: "retire_not_a_person"}},
		"not readable":     {denied(RetireInvalidRequest, held), audit.Event{Message: msgRetireRefused, DenialReason: "invalid_request"}},
		"identity unknown": {denied(RetireIdentityUnknown, held), audit.Event{Message: msgRetireRefused, DenialReason: "retire_identity_unknown"}},
		"not blocked":      {denied(RetireNotBlocked, held), audit.Event{Message: msgRetireRefused, DenialReason: "retire_not_blocked", AffectedUserClaim: held}},
		"not ended":        {denied(RetireNotEnded, held), audit.Event{Message: msgRetireRefused, DenialReason: "retire_not_ended", AffectedUserClaim: held}},
		"another's":        {denied(RetireClaimantMismatch, held), audit.Event{Message: msgRetireRefused, DenialReason: "retire_claimant_mismatch", AffectedUserClaim: held}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.rec.Caller, tc.rec.Principal, tc.rec.Username = caller, jwtutil.PrincipalController, "alice"
			tc.rec.Namespace = "people"
			tc.rec.Cause = audit.CauseRef{Resource: "userlifecycles", Name: "x"}
			req := post("/usernames/retire")
			want := tc.want
			want.UserName, want.UserRoles, want.ActorClass = "lifecycle", []string{"svc"}, audit.ClassController
			want.Action, want.Outcome, want.Verb, want.HTTPMethod = audit.ActionAuthnUsernameRetire, tc.rec.Outcome, "update", "POST"
			want.Group, want.Version, want.Resource, want.Namespace, want.ObjectName = "person.authn.krateo.io", "v1alpha1", "people", "people", "alice"
			want.AffectedUser, want.AssertedCause, want.Preview = "alice", tc.rec.Cause, audit.PreviewFalse
			r.request(req, &want, nil)
			got := r.usernameRetireEvent(req, tc.rec)
			assert.Equal(t, want, got)
			assert.Empty(t, got.URLPath, "the Person is the one target")
			assert.Equal(t, "/usernames/retire", got.RequestURI)
			assert.NotEmpty(t, got.SourceIPs)
			conformant(t, got, tc.rec)

			// The caller's own name: nobody else is affected.
			tc.rec.Username = "lifecycle"
			got = r.usernameRetireEvent(req, tc.rec)
			assert.Empty(t, got.AffectedUser)
			assert.Equal(t, "lifecycle", got.ObjectName)
			if tc.rec.Outcome == audit.OutcomeDenied { // the route refuses it, always
				conformant(t, got, tc.rec)
			}
		})
	}
}

func denied(why RetireDenial, claim string) RetireRecord {
	return RetireRecord{Outcome: audit.OutcomeDenied, Why: why, UID: "u", Claim: claim, Counted: true, Removed: 1, Remaining: 1}
}

// conformant emits rec and holds the record against the audit library's rules:
// it is complete, and nothing of ev was left out.
func conformant(t *testing.T, ev audit.Event, rec RetireRecord) {
	t.Helper()
	r, out := newRecorder(t)
	r.UsernameRetire(post("/usernames/retire"), rec)
	r.Wait()
	got := out.Only(t)
	audittest.AssertConformant(t, audit.WriterRequest, got)
	audittest.AssertRequiredKeysDetected(t, audit.WriterRequest, got)
	audittest.AssertNothingLeftOut(t, ev, got)
}
