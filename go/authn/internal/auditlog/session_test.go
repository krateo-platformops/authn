package auditlog

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func post(target string) *http.Request {
	req := get(target)
	req.Method = http.MethodPost
	return req
}

// Every outcome of ending and unblocking a sign-in is one conformant record,
// and nothing the event sets is left out of it.
func TestSessionRecords(t *testing.T) {
	caller := &sav1alpha1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "identity-lifecycle-controller"}}
	claim := storage.EncodeClaim(storage.StrategyOIDC, "https://kc.example/realms/r", "sub-alice")
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	cause := audit.CauseRef{Group: "identity.krateo.io", Version: "v1alpha1", Resource: "userlifecycles", Name: "x", UID: "u-1", Generation: 3}
	for name, tc := range map[string]struct {
		action string
		rec    SessionRecord
		absent []string
	}{
		"ended and blocked": {ActionSessionEnd, SessionRecord{Username: "alice", Outcome: audit.OutcomeSuccess, StatusCode: 200,
			Claim: claim, Blocked: true, IssuedBefore: at, Counted: true, Removed: 3, Cause: cause}, nil},
		"ended, not blocked": {ActionSessionEnd, SessionRecord{Username: "alice", Outcome: audit.OutcomeSuccess, StatusCode: 200,
			Claim: claim, IssuedBefore: at, Counted: true, Removed: 1}, nil},
		"nothing left to end": {ActionSessionEnd, SessionRecord{Username: "alice", Outcome: audit.OutcomeSuccess, StatusCode: 200, IssuedBefore: at, Counted: true}, nil},
		"partly ended": {ActionSessionEnd, SessionRecord{Username: "alice", Outcome: audit.OutcomeFailure, StatusCode: 503,
			Claim: claim, Blocked: true, IssuedBefore: at, Counted: true, Removed: 1, Remaining: 2}, []string{audit.KeySessionSigninBlocked}},
		"failed before anything": {ActionSessionEnd, SessionRecord{Username: "alice", Outcome: audit.OutcomeFailure, StatusCode: 503},
			[]string{audit.KeySessionCredentialsRemoved, audit.KeySessionCredentialsRemaining}},
		"not allowed":              {ActionSessionEnd, SessionRecord{Username: "alice", Outcome: audit.OutcomeDenied, Why: SessionEndNotAllowed, Cause: cause}, nil},
		"not allowed, no username": {ActionSessionEnd, SessionRecord{Outcome: audit.OutcomeDenied, Why: SessionEndNotAllowed}, []string{audit.KeyAffectedUser}},
		"unreadable request":       {ActionSessionEnd, SessionRecord{Outcome: audit.OutcomeDenied, Why: SessionInvalidRequest}, []string{audit.KeyAffectedUser}},
		"another identity's name":  {ActionSessionEnd, SessionRecord{Username: "alice", Outcome: audit.OutcomeDenied, Why: SessionNameClaimed}, []string{audit.KeyAffectedUserClaim}},
		"unblocked":                {ActionSessionUnblock, SessionRecord{Username: "alice", Outcome: audit.OutcomeSuccess, StatusCode: 200, Claim: claim, Changed: true, Cause: cause}, []string{audit.KeyNoChange}},
		"nothing was blocked":      {ActionSessionUnblock, SessionRecord{Username: "alice", Outcome: audit.OutcomeSuccess, StatusCode: 200, Claim: claim}, []string{audit.KeyHTTPStatusCode}},
		"unblock failed":           {ActionSessionUnblock, SessionRecord{Username: "alice", Outcome: audit.OutcomeFailure, StatusCode: 503}, nil},
		"unblock not allowed":      {ActionSessionUnblock, SessionRecord{Username: "alice", Outcome: audit.OutcomeDenied, Why: SessionEndNotAllowed}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			path := "/sessions/end"
			if tc.action == ActionSessionUnblock {
				path = "/sessions/unblock"
			}
			r, rec := newRecorder(t)
			req := post(path)
			r.Session(req, tc.action, caller, jwtutil.PrincipalController, tc.rec)
			got := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, got)
			audittest.AssertRequiredKeysDetected(t, audit.WriterRequest, got)
			audittest.AssertNothingLeftOut(t, r.sessionEvent(req, tc.action, caller, jwtutil.PrincipalController, tc.rec), got)
			attrs := audittest.Attributes(got)
			for _, k := range tc.absent {
				_, has := attr(t, attrs, k)
				assert.False(t, has, k)
			}
			v, has := attr(t, attrs, "user.name")
			require.True(t, has)
			assert.Equal(t, "identity-lifecycle-controller", v.AsString(), "the service did it, not the person")
			if tc.action == ActionSessionEnd && tc.rec.Outcome == audit.OutcomeSuccess {
				v, has = attr(t, attrs, audit.KeySessionSigninBlocked)
				require.True(t, has, "false is written too")
				assert.Equal(t, tc.rec.Blocked, v.AsBool())
				v, has = attr(t, attrs, audit.KeySessionCredentialsRemoved)
				require.True(t, has, "0 is written too")
				assert.EqualValues(t, tc.rec.Removed, v.AsInt64())
			}
		})
	}
}

// Credentials from before identities were recorded have no claim. An end that
// removes one says so on the record (the audit library's marker), and the claim
// is never filled in from elsewhere.
func TestAnEndThatRemovedAnUnclaimedCredentialIsMarked(t *testing.T) {
	caller := &sav1alpha1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "identity-lifecycle-controller"}}
	for name, tc := range map[string]struct {
		claim   string
		removed int
		marked  bool
	}{
		"no claim":                 {"", 1, true},
		"a malformed claim":        {"alice", 1, true},
		"no claim, nothing to end": {"", 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			r, rec := newRecorder(t)
			r.Session(post("/sessions/end"), ActionSessionEnd, caller, jwtutil.PrincipalController,
				SessionRecord{Username: "alice", Outcome: audit.OutcomeSuccess, StatusCode: 200, Counted: true, Removed: tc.removed, Claim: tc.claim})
			got := rec.Only(t)
			var opts []audittest.Option
			if tc.marked {
				opts = append(opts, audittest.AllowIncomplete(audit.KeyAffectedUserClaim))
			}
			audittest.AssertConformant(t, audit.WriterRequest, got, opts...)
			attrs := audittest.Attributes(got)
			_, has := attr(t, attrs, audit.KeyAffectedUserClaim)
			assert.False(t, has)
			v, has := attr(t, attrs, audit.KeyIncomplete)
			assert.Equal(t, tc.marked, has)
			if has {
				assert.Contains(t, v.String(), audit.MarkerAffectedUserClaim)
			}
		})
	}
}

// A caller without a mapping is recorded under its own name, and the person
// isn't known.
func TestSessionUnmapped(t *testing.T) {
	for _, action := range []string{ActionSessionEnd, ActionSessionUnblock} {
		for _, why := range []MappingDenial{MappingMissing, MappingAmbiguous, NotAServiceAccount} {
			r, rec := newRecorder(t)
			r.SessionUnmapped(post("/sessions/end"), action, "system:serviceaccount:x:y", audit.OutcomeDenied, why, 0)
			got := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, got,
				audittest.AllowIncomplete("krateo.audit.actor_class", audit.KeyVerb, "http.request.method", "krateo.audit.preview"))
			v, _ := attr(t, audittest.Attributes(got), audit.KeyDenialReason)
			assert.Equal(t, string(why), v.AsString())
			_, has := attr(t, audittest.Attributes(got), audit.KeyAffectedUser)
			assert.False(t, has)
		}
	}
}

// Both exchanges say that the sign-in was ended, not that the request was bad.
func TestTheExchangesRecordAnEndedSignIn(t *testing.T) {
	r, rec := newRecorder(t)
	r.Exchange(post("/exchange"), ExchangeRecord{Requester: "alice", Outcome: audit.OutcomeDenied, Cause: "session_ended"})
	r.PAMExchange(post("/pam/exchange"), PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: audit.OutcomeDenied, Cause: "session_ended"})
	all := rec.Records()
	require.Len(t, all, 2)
	for _, got := range all {
		audittest.AssertConformant(t, audit.WriterRequest, got)
		v, _ := attr(t, audittest.Attributes(got), audit.KeyDenialReason)
		assert.Equal(t, audit.DenialReasonSessionEnded, v.AsString())
	}
}
