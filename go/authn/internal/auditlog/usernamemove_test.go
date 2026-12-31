package auditlog

import (
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Without the audit library's action the move can't be switched on and writes no
// record that says something else. The release that sets the action replaces this
// test with one of conformant records (as TestSessionRecords).
func TestUsernameMoveHasNoRecordYet(t *testing.T) {
	require.Empty(t, actionUsernameMove, "set: test the records")
	require.Error(t, UsernameMoveReady())
	r, rec := newRecorder(t)
	r.UsernameMove(post("/usernames/move"), MoveRecord{Caller: "root-admin", Outcome: audit.OutcomeSuccess, Username: "alice"})
	assert.Empty(t, rec.Records())
	r.UsernameMove(post("/usernames/move"), MoveRecord{Outcome: audit.OutcomeDenied, Why: MoveTokenInvalid})
	r.Wait()
	assert.Empty(t, rec.Records())
	var none *Recorder
	none.UsernameMove(post("/usernames/move"), MoveRecord{})
}

// What a record says.
func TestUsernameMoveEvent(t *testing.T) {
	at := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	base := MoveRecord{Caller: "root-admin", Roles: []string{"admins"}, Principal: jwtutil.PrincipalHuman, AuthTime: at, Methods: []string{"password", "otp"},
		Username: "alice", HeldClaim: `["oidc","kc","old"]`, NewClaim: `["oidc","kc","new"]`, Reason: "account_recreated"}
	r, _ := newRecorder(t)
	event := func(change func(*MoveRecord)) audit.Event {
		rec := base
		change(&rec)
		return r.usernameMoveEvent(post("/usernames/move"), rec)
	}

	moved := event(func(m *MoveRecord) {
		m.Outcome, m.StatusCode, m.Counted, m.Removed = audit.OutcomeSuccess, 200, true, 3
	})
	assert.Equal(t, "root-admin", moved.UserName, "the administrator did it")
	assert.Equal(t, "alice", moved.AffectedUser)
	assert.Equal(t, base.HeldClaim, moved.AffectedUserClaim)
	assert.Equal(t, at, moved.AuthenticationTime)
	assert.Equal(t, base.Methods, moved.AuthenticationMethods)
	assert.Equal(t, 200, moved.StatusCode)
	require.NotNil(t, moved.SessionCredentialsRemoved)
	assert.EqualValues(t, 3, *moved.SessionCredentialsRemoved)
	assert.False(t, moved.NoChange)

	repeated := event(func(m *MoveRecord) {
		m.Outcome, m.StatusCode, m.NoChange, m.HeldClaim = audit.OutcomeSuccess, 200, true, ""
	})
	assert.True(t, repeated.NoChange)
	assert.Zero(t, repeated.StatusCode)
	require.NotNil(t, repeated.SessionCredentialsRemoved, "0 is written too")

	refused := event(func(m *MoveRecord) { m.Outcome, m.Why = audit.OutcomeDenied, MoveUserBlocked })
	assert.Equal(t, "move_user_blocked", refused.DenialReason)
	assert.Nil(t, refused.SessionCredentialsRemoved)

	stopped := event(func(m *MoveRecord) {
		m.Outcome, m.StatusCode, m.Counted, m.Removed, m.Remaining = audit.OutcomeFailure, 503, true, 1, 2
	})
	assert.EqualValues(t, 1, *stopped.SessionCredentialsRemoved)
	assert.EqualValues(t, 2, *stopped.SessionCredentialsRemaining)
	assert.Empty(t, stopped.DenialReason)
	uncounted := event(func(m *MoveRecord) {
		m.Outcome, m.StatusCode, m.Counted, m.Removed = audit.OutcomeFailure, 503, true, 1
	})
	assert.Nil(t, uncounted.SessionCredentialsRemaining, "0 can mean that nobody could count")
}

// Every record says whether it was a dry run. One that passed is a success that
// wrote nothing: no count, no status, and no "nothing to do" either. One that is
// refused has the refusal's own reason.
func TestUsernameMoveEventOfADryRun(t *testing.T) {
	r, _ := newRecorder(t)
	base := MoveRecord{Caller: "root-admin", Principal: jwtutil.PrincipalHuman, Username: "alice", HeldClaim: `["oidc","kc","old"]`}
	event := func(change func(*MoveRecord)) audit.Event {
		rec := base
		change(&rec)
		return r.usernameMoveEvent(post("/usernames/move"), rec)
	}
	passed := event(func(m *MoveRecord) {
		m.Outcome, m.StatusCode, m.DryRun, m.NoChange = audit.OutcomeSuccess, 200, true, true
	})
	assert.Equal(t, audit.OutcomeSuccess, passed.Outcome)
	assert.True(t, passed.DryRun)
	assert.Empty(t, passed.DenialReason)
	assert.Nil(t, passed.SessionCredentialsRemoved)
	assert.Nil(t, passed.SessionCredentialsRemaining)
	assert.False(t, passed.NoChange)
	assert.Zero(t, passed.StatusCode)
	assert.Equal(t, "alice", passed.AffectedUser)
	assert.Equal(t, base.HeldClaim, passed.AffectedUserClaim)

	refused := event(func(m *MoveRecord) { m.Outcome, m.Why, m.DryRun = audit.OutcomeDenied, MoveToHasName, true })
	assert.Equal(t, audit.OutcomeDenied, refused.Outcome)
	assert.Equal(t, "move_to_has_name", refused.DenialReason)
	assert.True(t, refused.DryRun)

	done := event(func(m *MoveRecord) { m.Outcome = audit.OutcomeSuccess })
	assert.False(t, done.DryRun)
	assert.False(t, done.DryRunUnknown)
	unread := event(func(m *MoveRecord) { m.Outcome, m.Why, m.DryRunUnknown = audit.OutcomeDenied, MoveInvalidRequest, true })
	assert.True(t, unread.DryRunUnknown, "a request that can't be read is marked, not called a real one")
}

// Each reason is the record's word for word.
func TestUsernameMoveEventReasons(t *testing.T) {
	r, _ := newRecorder(t)
	for why, want := range map[MoveDenial]string{
		MoveStepUpMissing: "insufficient_assurance", MoveStepUpStale: "stale_authentication", MoveInvalidRequest: "invalid_request",
		MoveCallerEnded: "session_ended", MoveCallerBlocked: "account_blocked",
		MoveNameReserved: "name_reserved", MoveNameNotIssued: "name_not_issued",
		MoveTokenExpired: "subject_token_expired", MoveTokenInvalid: "subject_token_invalid",
		MoveNotAllowed: "move_not_allowed", MoveOwnAccount: "move_own_account", MoveUserBlocked: "move_user_blocked",
		MoveFromMismatch: "move_from_mismatch", MoveNotHeld: "move_not_held", MoveToHasName: "move_to_has_name",
		MoveToNotConfigured: "move_to_not_configured", MoveLookupIncomplete: "move_lookup_incomplete", MoveNotAPerson: "move_not_a_person",
	} {
		ev := r.usernameMoveEvent(post("/usernames/move"), MoveRecord{Caller: "root-admin", Outcome: audit.OutcomeDenied, Why: why, Username: "alice"})
		assert.Equal(t, want, ev.DenialReason)
		assert.Nil(t, ev.SessionCredentialsRemoved, want)
		assert.Empty(t, ev.AffectedUserClaim, "%s: no identity on the record when none was found", want)
	}
}

// With a token that didn't verify nobody is known, and nothing of the request is on
// the record, whatever the route filled in.
func TestUsernameMoveEventOfAnUnverifiedToken(t *testing.T) {
	r, _ := newRecorder(t)
	for _, why := range []MoveDenial{MoveTokenExpired, MoveTokenInvalid} {
		req := post("/usernames/move")
		full := MoveRecord{Outcome: audit.OutcomeDenied, Why: why, Caller: "who", Roles: []string{"admins"}, Principal: jwtutil.PrincipalHuman,
			AuthTime: time.Now(), Methods: []string{"otp"}, StatusCode: 401, DryRun: true, Username: "alice", HeldClaim: "h", NewClaim: "n",
			Reason: "other", Reference: "OPS-1", Counted: true, Removed: 1}
		ev := r.usernameMoveEvent(req, full)
		assert.Equal(t, r.usernameMoveEvent(req, MoveRecord{Outcome: audit.OutcomeDenied, Why: why}), ev)
		assert.Equal(t, string(why), ev.DenialReason)
		assert.Empty(t, ev.UserName)
		assert.Empty(t, ev.UserRoles)
		assert.Empty(t, ev.ActorClass)
		assert.Empty(t, ev.AffectedUser)
		assert.Empty(t, ev.AffectedUserClaim)
		assert.Empty(t, ev.AuthenticationMethods)
		assert.True(t, ev.AuthenticationTime.IsZero())
		assert.True(t, ev.DryRunUnknown)
	}
}
