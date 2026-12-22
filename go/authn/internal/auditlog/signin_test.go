package auditlog

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// canary is what a caller "typed": it is in the request the records are
// written from, and must be in no record.
const canary = "zz-canary-typed-by-the-caller-zz"

// clock is a fake clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func limited1(t *testing.T) (*Recorder, *audittest.Recorder, *clock) {
	r, rec := newRecorder(t)
	c := &clock{t: testNow}
	return r.WithClock(c.Now), rec, c
}

// typed is a request as a caller who typed canary makes it: in the query, in
// a header and in the user agent.
func typed(path string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path+"?name=cfg&d="+canary, nil)
	req.RemoteAddr = "10.0.0.9:51234"
	req.Header.Set("User-Agent", "test-agent")
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	ctx := withSession(context.WithValue(req.Context(), receivedKey{}, testNow), req.Header)
	return req.WithContext(ctx)
}

func attrs(r sdklog.Record) []attribute.KeyValue { return audittest.Attributes(r) }

func str(t *testing.T, r sdklog.Record, key string) string {
	t.Helper()
	v, _ := attr(t, attrs(r), key)
	return v.Emit()
}

func has(t *testing.T, r sdklog.Record, key string) bool {
	t.Helper()
	_, ok := attr(t, attrs(r), key)
	return ok
}

// nothingTyped fails when canary is anywhere in the record: a key, a value, or
// the body.
func nothingTyped(t *testing.T, r sdklog.Record) {
	t.Helper()
	assert.NotContains(t, fmt.Sprint(r.Body()), canary)
	for _, kv := range attrs(r) {
		assert.NotContains(t, string(kv.Key), canary)
		assert.NotContains(t, kv.Value.Emit(), canary, string(kv.Key))
	}
}

// Every cause has a schema denial reason, and a stale entry fails too.
func TestEverySignInCauseHasADenialReason(t *testing.T) {
	all := []SignInCause{SignInUnknownAccount, SignInBadPassword, SignInAmbiguousAccount, SignInCodeRefused,
		SignInIDTokenRejected, SignInSubjectTokenInvalid, SignInSubjectTokenExpired, SignInAccountDisabled}
	for _, c := range all {
		why, ok := signInDenialReasons[c]
		require.True(t, ok, "no denial reason for %q", c)
		assert.True(t, slices.Contains(audit.SignInReasons(), why) || strings.HasPrefix(why, "subject_token_"), "%q is not a sign-in reason", why)
	}
	assert.Len(t, signInDenialReasons, len(all), "no stale entries")
	for _, c := range statusCauses {
		assert.Contains(t, all, c)
	}
}

// One record per cause, as the route would write it, conforms, names nothing
// the caller typed, and carries the request's one place of addresses.
func TestRefusedRecords(t *testing.T) {
	for _, tc := range []struct {
		name    string
		a       Attempt
		reason  string
		user    string
		target  string
		methods bool
	}{
		{"unknown account", Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInUnknownAccount}, "unknown_account", "", "", false},
		{"wrong password", Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInBadPassword, Target: Target{Name: "alice", UID: "uid-1"}}, "bad_credentials", "", "alice", false},
		{"ldap wrong password", Attempt{Action: LoginAction(storage.StrategyLDAP), Cause: SignInBadPassword, Target: Target{Name: "alice"}}, "bad_credentials", "", "alice", false},
		{"ldap ambiguous", Attempt{Action: LoginAction(storage.StrategyLDAP), Cause: SignInAmbiguousAccount}, "ambiguous_account", "", "", false},
		{"oidc code", Attempt{Action: LoginAction(storage.StrategyOIDC), Cause: SignInCodeRefused}, "code_rejected", "", "", false},
		{"oauth code", Attempt{Action: LoginAction(storage.StrategyOAuth), Cause: SignInCodeRefused}, "code_rejected", "", "", false},
		{"step-up id token", Attempt{Action: ActionStepUp, Cause: SignInIDTokenRejected}, "id_token_rejected", "", "", false},
		{"exchange token invalid", Attempt{Action: ActionTokenExchange, Cause: SignInSubjectTokenInvalid}, "subject_token_invalid", "", "", false},
		{"exchange token expired", Attempt{Action: ActionTokenExchange, Cause: SignInSubjectTokenExpired}, "subject_token_expired", "", "", false},
		{"pam token invalid", Attempt{Action: ActionPAMExchange, Cause: SignInSubjectTokenInvalid}, "subject_token_invalid", "", "", false},
		{"disabled basic", Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInAccountDisabled, User: "bob"}, "account_disabled", "bob", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, rec, _ := limited1(t)
			req := typed("/x")
			refuse(r, req, tc.a)
			got := rec.Only(t)
			// audit v0.26.0-rc.1 lists only five reasons as "caller unknown":
			// a token that did not verify is not one of them, so its record
			// marks user.name and the actor class as unknown (a gap marker).
			var opts []audittest.Option
			if strings.HasPrefix(tc.reason, "subject_token_") {
				opts = append(opts, audittest.AllowIncomplete(audit.KeyUserName, audit.KeyActorClass))
			}
			audittest.AssertConformant(t, audit.WriterRequest, got, opts...)
			nothingTyped(t, got)

			assert.Equal(t, audit.OutcomeDenied, str(t, got, audit.KeyOutcome))
			assert.Equal(t, tc.reason, str(t, got, audit.KeyDenialReason))
			assert.Equal(t, tc.a.Action, str(t, got, "krateo.action"))
			assert.Equal(t, tc.user, str(t, got, audit.KeyUserName))
			assert.Equal(t, tc.target, str(t, got, audit.KeyAffectedUser))
			assert.Equal(t, tc.a.Target.UID, str(t, got, audit.KeyAffectedUserUID))
			assert.Equal(t, tc.methods, has(t, got, audit.KeyAuthenticationMethods))
			assert.Equal(t, tc.user != "", has(t, got, audit.KeyActorClass), "an actor only when the caller is known")
			if len(opts) == 0 {
				audittest.AssertRequiredKeysDetected(t, audit.WriterRequest, got)
			}
			assert.False(t, has(t, got, "krateo.audit.object_ref.name"), "no object: only the path")
			assert.Equal(t, "/x", str(t, got, audit.KeyURLPath))
			// The addresses come from the one place every record takes them from.
			assert.Contains(t, str(t, got, audit.KeySourceIPs), "203.0.113.7")
		})
	}
}

// The query of a basic login (its d parameter is the caller's) never reaches
// a record; the config name of the other logins does.
func TestRefusedKeepsOnlyWhatTheRouteVerified(t *testing.T) {
	r, rec, _ := limited1(t)
	refuse(r, typed("/basic/login"), Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInUnknownAccount})
	assert.Equal(t, "/basic/login", str(t, rec.Only(t), audit.KeyRequestURI))
	rec.Reset()
	refuse(r, typed("/oidc/login"), Attempt{Action: LoginAction(storage.StrategyOIDC), Cause: SignInCodeRefused})
	got := rec.Only(t)
	assert.Equal(t, "/oidc/login?name=cfg", str(t, got, audit.KeyRequestURI))
	nothingTyped(t, got)
}

// The edge listener's client address is on an individual refusal record.
func TestRefusedCarriesTheClientAddress(t *testing.T) {
	r, rec, _ := limited1(t)
	req := typed("/basic/login")
	req = req.WithContext(context.WithValue(req.Context(), clientAddressKey{}, "198.51.100.9"))
	refuse(r, req, Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInBadPassword, Target: Target{Name: "alice"}})
	got := rec.Only(t)
	audittest.AssertConformant(t, audit.WriterRequest, got)
	assert.Equal(t, "198.51.100.9", str(t, got, audit.KeyClientAddress))
}

// The record is written even when the caller has gone: the context it is
// written on is not the request's.
type ctxProbe struct {
	cancelled atomic.Int32
	emitted   atomic.Int32
}

func TestRefusedSurvivesTheCallersDisconnect(t *testing.T) {
	r, rec, _ := limited1(t)
	probe := &ctxProbe{}
	r.req = audit.New(&probeLogger{Logger: rec.Logger(ScopeRequest), probe: probe}, audit.WithWriter(audit.WriterRequest))
	req := typed("/basic/login")
	ctx, cancel := context.WithCancel(req.Context())
	req = req.WithContext(ctx)
	cancel() // the caller disconnected before the record
	refuse(r, req, Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInUnknownAccount})
	assert.Equal(t, int32(1), probe.emitted.Load())
	assert.Zero(t, probe.cancelled.Load(), "the record is written on a context that is not cancelled")
	_ = rec.Only(t)
}

// A reason is written only for a cause that has one.
func TestRefusedUnknownCauseWritesNothing(t *testing.T) {
	r, rec, _ := limited1(t)
	refuse(r, typed("/x"), Attempt{Action: LoginAction(storage.StrategyBasic), Cause: "nope"})
	assert.Empty(t, rec.Records())
}

func TestRefusedByReadsTheMarkAndTheAnswersCause(t *testing.T) {
	r, rec, _ := limited1(t)
	// Marked: the cause and target of the mark.
	err := Refusing(status.Refused("InvalidCredentials", errors.New("invalid credentials")), SignInBadPassword, Target{Name: "alice", UID: "u"})
	refuseBy(r, typed("/x"), LoginAction(storage.StrategyBasic), err)
	assert.Equal(t, "alice", str(t, rec.Only(t), audit.KeyAffectedUser))
	assert.Equal(t, "invalid credentials", err.Error(), "a mark changes no answer")
	var ce status.CauseError
	assert.True(t, errors.As(err, &ce), "the answer's cause stays reachable")

	for cause, want := range map[status.CauseType]string{
		"AuthorizationCodeRejected": "code_rejected", "IDTokenInvalid": "id_token_rejected", "IssuerMismatch": "id_token_rejected",
		"AudienceMismatch": "id_token_rejected", "TokenExpired": "id_token_rejected",
	} {
		rec.Reset()
		refuseBy(r, typed("/x"), LoginAction(storage.StrategyOIDC), status.Refused(cause, errors.New("x")))
		assert.Equal(t, want, str(t, rec.Only(t), audit.KeyDenialReason), string(cause))
	}
	// Not a sign-in refusal: nothing.
	rec.Reset()
	for _, e := range []error{status.BadRequest(status.CauseMissingConfigName, errors.New("x")),
		status.Failed("TokenExchangeFailed", errors.New("x")), errors.New("plain")} {
		refuseBy(r, typed("/x"), LoginAction(storage.StrategyOIDC), e)
	}
	assert.Empty(t, rec.Records())
}

func TestRefusedSubjectToken(t *testing.T) {
	r, rec, _ := limited1(t)
	for err, want := range map[error]string{
		nil:                         "subject_token_invalid",
		jwtutil.ErrTokenInvalid:     "subject_token_invalid",
		jwtutil.ErrTokenExpired:     "subject_token_expired",
		errors.New("anything else"): "subject_token_invalid",
	} {
		rec.Reset()
		refuseToken(r, typed("/exchange"), ActionTokenExchange, err)
		assert.Equal(t, want, str(t, rec.Only(t), audit.KeyDenialReason))
	}
	rec.Reset()
	refuseToken(r, typed("/exchange"), ActionTokenExchange, fmt.Errorf("x: %w", jwtutil.ErrKeyUnavailable))
	assert.Empty(t, rec.Records(), "authn's own failure is no refused sign-in")
}

// The five caller-unknown reasons are written as AssertConformant wants them
// with no user.name; account_disabled with it.
func TestPolicyRefusedIssuance(t *testing.T) {
	policy := func(code string) error {
		return status.IssueFailure("clientconfig", status.PolicyRefused(code, errors.New("Forbidden (403)")))
	}
	t.Run("a declared code is a refusal with the code", func(t *testing.T) {
		for _, action := range []string{LoginAction(storage.StrategyBasic), LoginAction(storage.StrategyLDAP),
			LoginAction(storage.StrategyOIDC), LoginAction(storage.StrategyOAuth), ActionStepUp} {
			r, rec := newRecorder(t)
			r.Issuance(get("/x"), action, alice(), jwtutil.PrincipalHuman, wouldUpdate(), policy("password-policy"))
			got := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, got)
			assert.Equal(t, audit.OutcomeDenied, str(t, got, audit.KeyOutcome), action)
			assert.Equal(t, "policy_refused", str(t, got, audit.KeyDenialReason))
			assert.Equal(t, "password-policy", str(t, got, audit.KeyPolicyCode))
			assert.Equal(t, "alice", str(t, got, audit.KeyUserName), "the caller is known")
		}
	})
	t.Run("no code stays a failure with the apiserver's status", func(t *testing.T) {
		r, rec := newRecorder(t)
		issued := wouldUpdate()
		issued.Secret.StatusCode = 403
		r.Issuance(get("/x"), LoginAction(storage.StrategyBasic), alice(), jwtutil.PrincipalHuman, issued, policy(""))
		got := rec.Only(t)
		audittest.AssertConformant(t, audit.WriterRequest, got)
		assert.Equal(t, audit.OutcomeFailure, str(t, got, audit.KeyOutcome))
		assert.Equal(t, "403", str(t, got, "http.response.status_code"))
		assert.False(t, has(t, got, audit.KeyDenialReason))
		assert.False(t, has(t, got, audit.KeyPolicyCode))
	})
	t.Run("the policy's text never gets into the record", func(t *testing.T) {
		r, rec := newRecorder(t)
		err := status.IssueFailure("clientconfig", status.PolicyRefused("password-policy",
			errors.New("admission webhook said: "+canary+" [krateo:password-policy]")))
		r.Issuance(get("/x"), LoginAction(storage.StrategyBasic), alice(), jwtutil.PrincipalHuman, wouldUpdate(), err)
		nothingTyped(t, rec.Only(t))
	})
	t.Run("the delegated credential's action is not one the schema lets carry it", func(t *testing.T) {
		r, rec := newRecorder(t)
		r.Issuance(get("/x"), ActionDelegateCredential, alice(), jwtutil.PrincipalService, wouldUpdate(), policy("password-policy"))
		got := rec.Only(t)
		assert.Equal(t, audit.OutcomeFailure, str(t, got, audit.KeyOutcome))
		assert.False(t, has(t, got, audit.KeyPolicyCode))
	})
}

// Methods [password] on a basic and an LDAP record whose caller is known; the
// other logins state none yet.
func TestPasswordMethodOnKnownCallers(t *testing.T) {
	for action, want := range map[string]bool{
		LoginAction(storage.StrategyBasic): true, LoginAction(storage.StrategyLDAP): true,
		LoginAction(storage.StrategyOIDC): false, LoginAction(storage.StrategyOAuth): false, ActionStepUp: false,
	} {
		r, rec := newRecorder(t)
		r.Issuance(get("/x"), action, alice(), jwtutil.PrincipalHuman, created(), nil)
		got := rec.Only(t)
		audittest.AssertConformant(t, audit.WriterRequest, got)
		assert.Equal(t, want, has(t, got, audit.KeyAuthenticationMethods), action)
		if want {
			assert.Equal(t, "password", strings.Trim(str(t, got, audit.KeyAuthenticationMethods), `["]`))
		}
	}
}

// ---- the flood limit ----

func attempt(r *Recorder, cause SignInCause, target string) {
	refuse(r, typed("/basic/login"), Attempt{Action: LoginAction(storage.StrategyBasic), Cause: cause, Target: Target{Name: target}})
}

func summaries(rec *audittest.Recorder) []sdklog.Record {
	var out []sdklog.Record
	for _, r := range rec.Records() {
		for _, kv := range attrs(r) {
			if kv.Key == audit.KeyRepeatedCount {
				out = append(out, r)
			}
		}
	}
	return out
}

func TestFloodFirstFiveThenOneSummary(t *testing.T) {
	r, rec, c := limited1(t)
	for i := 0; i < 5+37; i++ {
		attempt(r, SignInBadPassword, "alice")
		c.Add(time.Second)
	}
	assert.Len(t, rec.Records(), 5, "the first five are written one by one")
	assert.Empty(t, summaries(rec), "the window has not ended")
	c.Add(time.Minute)
	r.lim.sweep()
	require.Len(t, rec.Records(), 6)
	s := summaries(rec)
	require.Len(t, s, 1)
	audittest.AssertConformant(t, audit.WriterRequest, s[0])
	audittest.AssertRequiredKeysDetected(t, audit.WriterRequest, s[0])
	nothingTyped(t, s[0])
	assert.Equal(t, "37", str(t, s[0], audit.KeyRepeatedCount))
	assert.Equal(t, fmt.Sprint(testNow.Add(5*time.Second).UnixNano()), str(t, s[0], audit.KeyRepeatedFirstTime))
	assert.Equal(t, fmt.Sprint(testNow.Add(41*time.Second).UnixNano()), str(t, s[0], audit.KeyRepeatedLastTime))
	assert.Equal(t, "alice", str(t, s[0], audit.KeyAffectedUser))
	for _, k := range []string{audit.KeySourceIPs, audit.KeyRequestURI, audit.KeyUserAgent, audit.KeyClientAddress, audit.KeyUserName} {
		assert.False(t, has(t, s[0], k), "a summary stands for many requests: %s", k)
	}
	// One summary only: the group is closed.
	c.Add(time.Hour)
	r.lim.sweep()
	assert.Len(t, summaries(rec), 1)
	assert.Empty(t, r.lim.groups)
}

func TestFloodNoSummaryWithoutCountedAttempts(t *testing.T) {
	r, rec, c := limited1(t)
	for i := 0; i < 5; i++ {
		attempt(r, SignInBadPassword, "alice")
	}
	c.Add(2 * time.Minute)
	r.lim.sweep()
	assert.Empty(t, summaries(rec))
}

// Accounts are groups of their own; all unknown callers of one action and
// reason share one.
func TestFloodGroups(t *testing.T) {
	r, rec, c := limited1(t)
	for i := 0; i < 8; i++ {
		attempt(r, SignInBadPassword, "alice")
		attempt(r, SignInBadPassword, "bob")
		attempt(r, SignInUnknownAccount, "")
		// Another action is another group.
		refuse(r, typed("/ldap/login"), Attempt{Action: LoginAction(storage.StrategyLDAP), Cause: SignInUnknownAccount})
	}
	assert.Len(t, rec.Records(), 4*5)
	c.Add(time.Minute)
	r.lim.sweep()
	got := map[string]string{}
	for _, s := range summaries(rec) {
		audittest.AssertConformant(t, audit.WriterRequest, s)
		got[str(t, s, "krateo.action")+"/"+str(t, s, audit.KeyDenialReason)+"/"+str(t, s, audit.KeyAffectedUser)] = str(t, s, audit.KeyRepeatedCount)
	}
	assert.Equal(t, map[string]string{
		"authn.login.basic/bad_credentials/alice": "3",
		"authn.login.basic/bad_credentials/bob":   "3",
		"authn.login.basic/unknown_account/":      "3",
		"authn.login.ldap/unknown_account/":       "3",
	}, got)
}

// A group whose window ended is closed by the next attempt, without a sweep.
func TestFloodWindowEndStartsAFreshGroup(t *testing.T) {
	r, rec, c := limited1(t)
	for i := 0; i < 8; i++ {
		attempt(r, SignInBadPassword, "alice")
	}
	c.Add(LimitWindow)
	attempt(r, SignInBadPassword, "alice")
	assert.Len(t, summaries(rec), 1, "the old window's summary, written by the attempt that closed it")
	assert.Len(t, rec.Records(), 5+1+1, "five, the summary, and the new window's first")
}

// The window is a minute, no more, no less.
func TestFloodWindowBoundary(t *testing.T) {
	r, rec, c := limited1(t)
	for i := 0; i < 6; i++ {
		attempt(r, SignInBadPassword, "alice")
	}
	c.Add(LimitWindow - time.Nanosecond)
	r.lim.sweep()
	assert.Empty(t, summaries(rec))
	c.Add(time.Nanosecond)
	r.lim.sweep()
	assert.Len(t, summaries(rec), 1)
}

// A graceful shutdown writes what is pending, window ended or not.
func TestFloodFlushOnShutdown(t *testing.T) {
	r, rec, _ := limited1(t)
	for i := 0; i < 9; i++ {
		attempt(r, SignInBadPassword, "alice")
	}
	r.FlushSummaries()
	s := summaries(rec)
	require.Len(t, s, 1)
	assert.Equal(t, "4", str(t, s[0], audit.KeyRepeatedCount))
	r.FlushSummaries()
	assert.Len(t, summaries(rec), 1, "written once")
}

// At the cap, attempts against a further account join the group with no
// account: bounded memory, every attempt still recorded or counted, none named.
func TestFloodCap(t *testing.T) {
	r, rec, c := limited1(t)
	r.lim.cap = 3
	for _, name := range []string{"a", "b", "c"} {
		attempt(r, SignInBadPassword, name)
	}
	rec.Reset()
	for i := 0; i < 8; i++ {
		attempt(r, SignInBadPassword, fmt.Sprintf("late-%d", i))
	}
	assert.LessOrEqual(t, len(r.lim.groups), 4, "the cap, plus the one nameless group of its action and reason")
	recs := rec.Records()
	require.Len(t, recs, 5, "the nameless group's burst")
	for _, got := range recs {
		audittest.AssertConformant(t, audit.WriterRequest, got)
		assert.False(t, has(t, got, audit.KeyAffectedUser), "no account is named at the cap")
		assert.Equal(t, "bad_credentials", str(t, got, audit.KeyDenialReason))
	}
	c.Add(time.Minute)
	r.lim.sweep()
	s := summaries(rec)
	require.Len(t, s, 1)
	assert.Equal(t, "3", str(t, s[0], audit.KeyRepeatedCount))
	assert.False(t, has(t, s[0], audit.KeyAffectedUser))
	assert.Empty(t, r.lim.groups, "ended windows free their groups")
}

// A known caller's refusal and a success never enter the limiter.
func TestFloodSparesKnownCallersAndSuccesses(t *testing.T) {
	r, rec, _ := limited1(t)
	for i := 0; i < 20; i++ {
		refuse(r, typed("/basic/login"), Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInAccountDisabled, User: "bob"})
		r.Issuance(typed("/basic/login"), LoginAction(storage.StrategyBasic), alice(), jwtutil.PrincipalHuman, created(), nil)
	}
	assert.Len(t, rec.Records(), 40)
	assert.Empty(t, r.lim.groups)
}

// A success after failures has its own record, whatever the count.
func TestFloodSuccessAfterFailures(t *testing.T) {
	r, rec, _ := limited1(t)
	for i := 0; i < 12; i++ {
		attempt(r, SignInBadPassword, "alice")
	}
	r.Issuance(typed("/basic/login"), LoginAction(storage.StrategyBasic), alice(), jwtutil.PrincipalHuman, created(), nil)
	recs := rec.Records()
	require.Len(t, recs, 6)
	assert.Equal(t, audit.OutcomeSuccess, str(t, recs[5], audit.KeyOutcome))
}

// Concurrent attempts count exactly (run with -race in CI).
func TestFloodConcurrent(t *testing.T) {
	r, rec, c := limited1(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				r.Refused(typed("/basic/login"), Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInBadPassword, Target: Target{Name: "alice"}})
			}
		}()
	}
	wg.Wait()
	r.Wait()
	c.Add(time.Minute)
	r.lim.sweep()
	s := summaries(rec)
	require.Len(t, s, 1)
	assert.Equal(t, "395", str(t, s[0], audit.KeyRepeatedCount))
	assert.Len(t, rec.Records(), 6)
}

// A recorder that writes nothing needs no clock and no group.
func TestNilAndOffRecordersAreInert(t *testing.T) {
	var nilRec *Recorder
	nilRec.Refused(typed("/x"), Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInUnknownAccount})
	nilRec.FlushSummaries()
	off := New(nil, nil)
	off.Refused(typed("/x"), Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInUnknownAccount})
	off.FlushSummaries()
	off.Run(context.Background())
	assert.Nil(t, off.WithClock(time.Now).lim)
	_ = zerolog.Nop()
}

// probeLogger notes the context each record is emitted on.
type probeLogger struct {
	log.Logger
	probe *ctxProbe
}

func (p *probeLogger) Emit(ctx context.Context, rec log.Record) {
	p.probe.emitted.Add(1)
	if ctx.Err() != nil {
		p.probe.cancelled.Add(1)
	}
	p.Logger.Emit(ctx, rec)
}

// Run returns when its context ends, and a recorder with no limit has nothing to run.
func TestRunStopsWithItsContext(t *testing.T) {
	r, _, _ := limited1(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	cancel()
	<-done
}

func refuse(r *Recorder, req *http.Request, a Attempt) { r.Refused(req, a); r.Wait() }
func refuseBy(r *Recorder, req *http.Request, action string, err error) {
	r.RefusedBy(req, action, err)
	r.Wait()
}
func refuseToken(r *Recorder, req *http.Request, action string, err error) {
	r.RefusedSubjectToken(req, action, err)
	r.Wait()
}

// A blocked exporter delays no answer: the record is handed off after the
// handler returns, and the limiter and the emit run on their own.
type gateLogger struct {
	log.Logger
	gate chan struct{}
}

func (g *gateLogger) Emit(ctx context.Context, rec log.Record) {
	<-g.gate
	g.Logger.Emit(ctx, rec)
}

func TestRefusedNeverDelaysTheAnswer(t *testing.T) {
	r, rec, _ := limited1(t)
	gate := make(chan struct{})
	r.req = audit.New(&gateLogger{Logger: rec.Logger(ScopeRequest), gate: gate}, audit.WithWriter(audit.WriterRequest))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("no"))
		r.Refused(req, Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInBadPassword, Target: Target{Name: "alice"}})
	}))
	defer srv.Close()
	res, err := http.Get(srv.URL) // returns while Emit is still blocked
	require.NoError(t, err)
	_ = res.Body.Close()
	assert.Equal(t, http.StatusForbidden, res.StatusCode)
	assert.Empty(t, rec.Records(), "the record is still being written")
	close(gate)
	r.Wait()
	assert.Len(t, rec.Records(), 1)
}

// Shutdown waits for the hand-offs, then writes the summaries; a stuck emit
// does not hold it past the bound.
func TestFlushWaitsForHandOffs(t *testing.T) {
	r, rec, _ := limited1(t)
	gate := make(chan struct{})
	r.req = audit.New(&gateLogger{Logger: rec.Logger(ScopeRequest), gate: gate}, audit.WithWriter(audit.WriterRequest))
	for i := 0; i < 7; i++ {
		r.Refused(typed("/basic/login"), Attempt{Action: LoginAction(storage.StrategyBasic), Cause: SignInUnknownAccount})
	}
	done := make(chan struct{})
	go func() { r.FlushSummaries(); close(done) }()
	select {
	case <-done:
		t.Fatal("the flush did not wait for the hand-offs")
	case <-time.After(50 * time.Millisecond):
	}
	close(gate)
	<-done
	assert.Len(t, summaries(rec), 1)
	assert.Len(t, rec.Records(), 6)
}

// Hand-offs overtake each other: first is the earliest counted time and last
// the latest, whatever the order they arrive in.
func TestFloodFirstAndLastAreTheExtremesOfTheCountedTimes(t *testing.T) {
	r, rec, c := limited1(t)
	ev := audit.Event{Action: LoginAction(storage.StrategyBasic), DenialReason: "unknown_account", Verb: "get"}
	for i := 0; i < 5; i++ {
		_, _ = r.lim.admit(ev, testNow)
	}
	late, early := testNow.Add(30*time.Second), testNow.Add(10*time.Second)
	_, w := r.lim.admit(ev, late)
	assert.False(t, w)
	_, w = r.lim.admit(ev, early) // arrives second, older
	assert.False(t, w)
	c.Add(time.Minute)
	r.lim.sweep()
	s := summaries(rec)
	require.Len(t, s, 1)
	assert.Equal(t, fmt.Sprint(early.UnixNano()), str(t, s[0], audit.KeyRepeatedFirstTime))
	assert.Equal(t, fmt.Sprint(late.UnixNano()), str(t, s[0], audit.KeyRepeatedLastTime))
	audittest.AssertConformant(t, audit.WriterRequest, s[0])
}
