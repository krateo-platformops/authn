package sessions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	mayRetire  = `,"usernameRetire":{"allowed":true}`
	retireBody = `{"username":"alice","claimant":{"strategy":"oidc","issuer":"idp","subject":"sub-alice"},"cause":{"group":"identity.krateo.io","version":"v1alpha1","resource":"userlifecycles","name":"alice"}}`
)

// endedSecret is alice's session Secret as an end two days ago left it.
func endedSecret() *corev1.Secret {
	s := secret("alice-clientconfig", "alice")
	s.Data = nil
	s.Annotations[storage.BlockedAnnotation] = t0.Add(-48 * time.Hour).Format(time.RFC3339)
	s.Annotations[endpoints.ValidAfterAnnotation] = t0.Add(-48 * time.Hour).Format(time.RFC3339)
	return s
}

func blockedAlice() *memStore {
	return &memStore{objs: map[string]*people.Person{"alice": {Username: "alice", State: people.Blocked, ValidAfter: t0.Add(-48 * time.Hour).Format(time.RFC3339)}}}
}

func callRetire(t *testing.T, spec string, c *fake.Clientset, st people.Store, body string) (*httptest.ResponseRecorder, []auditlog.RetireRecord) {
	t.Helper()
	var records []auditlog.RetireRecord
	opts := RetireOptions{
		Options:         Options{Audience: "authn", Naming: storage.Naming{Exact: true}, Client: c, Namespace: "krateo-system", Now: func() time.Time { return t0 }},
		PeopleNamespace: "people",
		Longest:         func(context.Context) (time.Duration, error) { return 24 * time.Hour, nil },
		Record:          func(_ *http.Request, r auditlog.RetireRecord) { records = append(records, r) },
	}
	if st != nil {
		opts.People = st
	}
	req := httptest.NewRequest(http.MethodPost, RetirePath, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer sa-token")
	rec := httptest.NewRecorder()
	RetireRoute(apiserver(t, spec), opts).Handler().ServeHTTP(rec, req)
	return rec, records
}

func TestRetireAnswersAndRecords(t *testing.T) {
	c, st := fake.NewSimpleClientset(endedSecret()), blockedAlice()
	rec, records := callRetire(t, mayRetire, c, st, retireBody)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"retired":true}`, rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.True(t, st.objs["alice"].Retired())
	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, "identity-lifecycle-controller", r.Caller.Name)
	assert.Equal(t, [5]any{"alice", audit.OutcomeSuccess, 200, 1, false}, [5]any{r.Username, r.Outcome, r.StatusCode, r.Removed, r.NoChange})
	assert.Equal(t, storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-alice"), r.Claim, "read from the Secret")
	assert.False(t, r.NoClaim)
	assert.Equal(t, "people", r.Namespace)
	assert.Equal(t, "userlifecycles", r.Cause.Resource)

	// Again: the same answer, and the record says that nothing changed. Nothing
	// says whose the name was any more, so the record doesn't either.
	rec, records = callRetire(t, mayRetire, c, st, retireBody)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"retired":true}`, rec.Body.String())
	require.Len(t, records, 1)
	assert.True(t, records[0].NoChange)
	assert.Empty(t, records[0].Claim)
	assert.False(t, records[0].NoClaim)

	// A name nobody signed in with: the claimant is only what the caller says.
	rec, records = callRetire(t, mayRetire, fake.NewSimpleClientset(), blockedAlice(), retireBody)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Len(t, records, 1)
	assert.Equal(t, audit.OutcomeSuccess, records[0].Outcome)
	assert.Empty(t, records[0].Claim)
	assert.True(t, records[0].NoClaim)
}

// Each refusal: the answer, and one record. The identity on it is the one on the
// Secret, never the claimant, who is nowhere in the answer either.
func TestRetireRefusalsAreAnsweredAndRecorded(t *testing.T) {
	mine := storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-alice")
	another := strings.Replace(retireBody, "sub-alice", "sub-another", 1)
	recent := blockedAlice()
	recent.objs["alice"].ValidAfter = t0.Add(-time.Hour).Format(time.RFC3339)
	unknown := blockedAlice()
	unknown.objs["alice"].ValidAfter = ""
	active := blockedAlice()
	active.objs["alice"].State = people.Active
	noClaim := endedSecret()
	delete(noClaim.Annotations, storage.ClaimAnnotation)
	noTime := endedSecret()
	delete(noTime.Annotations, endpoints.ValidAfterAnnotation)
	for name, tc := range map[string]struct {
		spec, body string
		sec        *corev1.Secret
		st         people.Store
		code       int
		cause      string
		why        auditlog.RetireDenial
		notBefore  string
	}{
		"no right":             {"", retireBody, endedSecret(), blockedAlice(), 403, "UsernameRetireNotAllowed", auditlog.RetireNotAllowed, ""},
		"another right":        {optedIn, retireBody, endedSecret(), blockedAlice(), 403, "UsernameRetireNotAllowed", auditlog.RetireNotAllowed, ""},
		"no claimant":          {mayRetire, `{"username":"alice"}`, endedSecret(), blockedAlice(), 400, "InvalidRequestBody", auditlog.RetireInvalidRequest, ""},
		"half a claimant":      {mayRetire, `{"username":"alice","claimant":{"strategy":"oidc"}}`, endedSecret(), blockedAlice(), 400, "InvalidRequestBody", auditlog.RetireInvalidRequest, ""},
		"no username":          {mayRetire, `{}`, endedSecret(), blockedAlice(), 400, "MissingUsername", auditlog.RetireInvalidRequest, ""},
		"an unknown field":     {mayRetire, strings.Replace(retireBody, "{", `{"force":true,`, 1), endedSecret(), blockedAlice(), 400, "InvalidRequestBody", auditlog.RetireInvalidRequest, ""},
		"a service's name":     {mayRetire, strings.Replace(retireBody, "alice", "system:x", 1), endedSecret(), blockedAlice(), 409, "NotAPerson", auditlog.RetireNotAPerson, ""},
		"the caller's own":     {mayRetire, strings.ReplaceAll(retireBody, `"alice"`, `"identity-lifecycle-controller"`), endedSecret(), blockedAlice(), 409, "NotAPerson", auditlog.RetireNotAPerson, ""},
		"another's":            {mayRetire, another, endedSecret(), blockedAlice(), 409, "NameClaimed", auditlog.RetireClaimantMismatch, ""},
		"nobody's":             {mayRetire, retireBody, noClaim, blockedAlice(), 409, "IdentityUnknown", auditlog.RetireIdentityUnknown, ""},
		"not blocked":          {mayRetire, retireBody, endedSecret(), active, 409, "NotBlocked", auditlog.RetireNotBlocked, ""},
		"no object":            {mayRetire, retireBody, endedSecret(), &memStore{objs: map[string]*people.Person{}}, 409, "NotBlocked", auditlog.RetireNotBlocked, ""},
		"too early":            {mayRetire, retireBody, endedSecret(), recent, 409, "NotEndedYet", auditlog.RetireNotEnded, "2026-12-24T09:00:01Z"},
		"since when?":          {mayRetire, retireBody, noTime, unknown, 409, "NotEndedYet", auditlog.RetireNotEnded, ""},
		"no people.namespace":  {mayRetire, retireBody, endedSecret(), nil, 409, "PeopleNamespaceNotSet", "", ""},
		"the store is failing": {mayRetire, retireBody, endedSecret(), &failingStore{}, 503, "UsernameRetireFailed", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := fake.NewSimpleClientset(tc.sec)
			rec, records := callRetire(t, tc.spec, c, tc.st, tc.body)
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, tc.cause, reason(t, rec))
			assert.NotContains(t, rec.Body.String(), "sub-")
			var b struct {
				Details struct {
					Causes []map[string]any `json:"causes"`
				} `json:"details"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &b))
			got, has := b.Details.Causes[0]["notBefore"]
			assert.Equal(t, tc.notBefore != "", has)
			if has {
				assert.Equal(t, tc.notBefore, got)
			}
			require.Len(t, records, 1)
			r := records[0]
			assert.Equal(t, tc.why, r.Why)
			switch tc.why {
			case auditlog.RetireClaimantMismatch, auditlog.RetireNotBlocked, auditlog.RetireNotEnded:
				assert.Equal(t, mine, r.Claim)
			default:
				if name != "the store is failing" {
					assert.Empty(t, r.Claim)
				}
			}
			assert.False(t, r.Counted)
			assert.False(t, r.NoClaim)
			assert.NotContains(t, fmt.Sprintf("%+v", r), "sub-another")
			if tc.why == "" {
				assert.Equal(t, audit.OutcomeFailure, r.Outcome)
				assert.Equal(t, tc.code, r.StatusCode)
			} else {
				assert.Equal(t, audit.OutcomeDenied, r.Outcome)
			}
			for _, a := range c.Actions() {
				assert.Contains(t, []string{"get", "list"}, a.GetVerb(), "nothing written")
			}
		})
	}
}

type failingStore struct{ memStore }

func (*failingStore) Get(context.Context, string) (*people.Person, error) {
	return nil, errors.New("boom")
}

// Stopped after the first write: 503, and a repeat finishes.
func TestAStoppedRetireIsRepeated(t *testing.T) {
	c, st := fake.NewSimpleClientset(endedSecret()), blockedAlice()
	broken := true
	c.PrependReactor("delete", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return broken, nil, errors.New("boom") })
	rec, records := callRetire(t, mayRetire, c, st, retireBody)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, string(CauseUsernameRetireFailed), reason(t, rec))
	require.Len(t, records, 1)
	assert.Equal(t, audit.OutcomeFailure, records[0].Outcome)
	assert.Equal(t, [3]any{true, 0, 1}, [3]any{records[0].Counted, records[0].Removed, records[0].Remaining})
	assert.True(t, st.objs["alice"].Retired())
	broken = false
	rec, _ = callRetire(t, mayRetire, c, st, retireBody)
	assert.Equal(t, http.StatusOK, rec.Code)
}

// A caller the TokenReview verified that has no mapping is recorded too.
func TestRetireRecordsACallerWithoutAMapping(t *testing.T) {
	spec := `}},{"metadata":{"name":"x","namespace":"krateo-system"},"spec":{"serviceAccountRef":{"namespace":"krateo-system","name":"identity-lifecycle-controller"}`
	rec, records := callRetire(t, spec, fake.NewSimpleClientset(), blockedAlice(), retireBody)
	assert.NotEqual(t, http.StatusOK, rec.Code, "two mappings for one ServiceAccount")
	require.Len(t, records, 1)
	assert.Nil(t, records[0].Caller)
	assert.Equal(t, caller, records[0].User)
	assert.Empty(t, records[0].Username)
}

func TestUnblockOfARetiredNameIsRefused(t *testing.T) {
	st := blockedAlice()
	st.objs["alice"] = &people.Person{Username: "alice", State: people.Blocked, RetiredAt: "2026-12-23T09:00:00Z"}
	rec := call(t, optedIn, fake.NewSimpleClientset(), st, UnblockPath, `{"username":"alice"}`)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, string(CauseNameRetired), reason(t, rec))
}

// alreadyBlocked is whether the person was blocked before the call.
func TestEndSaysWhetherThePersonWasBlockedAlready(t *testing.T) {
	already := func(rec *httptest.ResponseRecorder) any {
		t.Helper()
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var b map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &b))
		v, ok := b["alreadyBlocked"]
		if !ok {
			return nil
		}
		return v
	}
	const block = `{"username":"alice","block":true}`
	store := func() people.Store { return &lockedStore{memStore: memStore{objs: map[string]*people.Person{}}} }
	for name, st := range map[string]people.Store{"with people.namespace": store(), "without": nil} {
		c := fake.NewSimpleClientset(secret("alice-clientconfig", "alice"))
		assert.Equal(t, false, already(call(t, optedIn, c, st, EndPath, block)), name)
		assert.Equal(t, true, already(call(t, optedIn, c, st, EndPath, block)), name)
		assert.Nil(t, already(call(t, optedIn, c, st, EndPath,
			`{"username":"alice","block":false,"claimant":{"strategy":"oidc","issuer":"idp","subject":"sub-alice"}}`)), name)
	}

	// Only the Secret says it.
	marked := secret("alice-clientconfig", "alice")
	marked.Annotations[storage.BlockedAnnotation] = "2026-12-23T09:00:00Z"
	assert.Equal(t, true, already(call(t, optedIn, fake.NewSimpleClientset(marked), store(), EndPath, block)))

	// Only the object does, with an older valid-after: this call moves it.
	st := blockedAlice()
	assert.Equal(t, true, already(call(t, optedIn, fake.NewSimpleClientset(), st, EndPath, block)))
	assert.NotEqual(t, t0.Add(-48*time.Hour).Format(time.RFC3339), st.objs["alice"].ValidAfter)

	// Two calls at the same moment: exactly one blocked.
	for range 20 {
		st, c := store(), fake.NewSimpleClientset(secret("alice-clientconfig", "alice"))
		rc := apiserver(t, optedIn)
		h := EndRoute(rc, Options{Audience: "authn", Naming: storage.Naming{Exact: true}, Client: c, Namespace: "krateo-system", People: st, Now: func() time.Time { return t0 }}).Handler()
		got := make([]string, 2)
		var wg sync.WaitGroup
		for i := range got {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, EndPath, strings.NewReader(block))
				req.Header.Set("Authorization", "Bearer sa-token")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				got[i] = rec.Body.String()
			}()
		}
		wg.Wait()
		all := strings.Join(got, "")
		assert.Equal(t, 1, strings.Count(all, `"alreadyBlocked":false`), all)
		assert.Equal(t, 1, strings.Count(all, `"alreadyBlocked":true`), all)
	}
}

// lockedStore is a memStore for more than one call at a time.
type lockedStore struct {
	memStore
	mu sync.Mutex
}

func (l *lockedStore) Get(ctx context.Context, u string) (*people.Person, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.memStore.Get(ctx, u)
}

func (l *lockedStore) Upsert(ctx context.Context, u string, apply func(*people.Person) *people.Person) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.memStore.Upsert(ctx, u, apply)
}
