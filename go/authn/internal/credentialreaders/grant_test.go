package credentialreaders

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/krateo-platformops/authn/internal/credentialreaders/readerstest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	legacy = storage.Naming{}
	exact  = storage.Naming{Exact: true}
)

// one is a cluster with one Role, so that everybody is in it, and a replica.
func one(t *testing.T) (*readerstest.API, *Readers) {
	t.Helper()
	a := readerstest.New("r")
	return a, replica(a)
}

func replica(a *readerstest.API) *Readers {
	return New(a.Client(), readerstest.Namespace, []string{"r"}, "authn", zerolog.Nop())
}

func rule(names ...string) []rbacv1.PolicyRule {
	return []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: names, Verbs: []string{"get"}}}
}

// The first sign-in writes one rule, get on exactly these names, sorted. The
// next one reads the Role, and nothing else.
func TestGrantWritesOneRuleAndOnlyWhenANameIsMissing(t *testing.T) {
	a, r := one(t)
	a.PutSecret(readerstest.Session(t, legacy, "bob"))
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	require.NoError(t, r.Grant(t.Context(), "bob", "bob-clientconfig", "bob-clientconfig-stepup"))
	require.NoError(t, r.Grant(t.Context(), "alice", "alice-clientconfig"))
	want := rule("alice-clientconfig", "bob-clientconfig", "bob-clientconfig-stepup")
	assert.Equal(t, want, a.Role("r").Rules)
	assert.Equal(t, map[string]string{"chart": "authn"}, a.Role("r").Labels, "the rest of the Role stays")
	assert.Empty(t, a.Role("r").Annotations)

	a.Calls()
	require.NoError(t, r.Grant(t.Context(), "bob", "bob-clientconfig", "bob-clientconfig-stepup"))
	assert.Equal(t, []string{"get roles"}, a.Calls())
	assert.Equal(t, want, a.Role("r").Rules)
}

// The Role follows from the username alone, whatever the Secret is called, and
// is the same in every version: another choice would leave every name behind.
func TestTheRoleIsChosenByTheUsername(t *testing.T) {
	var roles []string
	for i := range 16 {
		roles = append(roles, fmt.Sprintf("r-%d", i))
	}
	a := readerstest.New(roles...)
	r := New(a.Client(), readerstest.Namespace, roles, "authn", zerolog.Nop())
	delegated := readerstest.Delegated(t, "alice", "dispatcher")
	for _, sec := range []*corev1.Secret{readerstest.Session(t, legacy, "alice"), delegated,
		readerstest.Session(t, legacy, "bob"), readerstest.Session(t, legacy, "carol")} {
		a.PutSecret(sec)
	}
	r.Stored("alice", "alice-clientconfig")
	r.Stored("alice", delegated.Name)
	r.Stored("bob", "bob-clientconfig")
	r.Stored("carol", "carol-clientconfig")
	assert.Equal(t, []string{"alice-clientconfig", "alice-clientconfig-stepup", delegated.Name}, a.Names("r-15"))
	assert.Equal(t, []string{"bob-clientconfig", "bob-clientconfig-stepup"}, a.Names("r-10"))
	assert.Equal(t, []string{"carol-clientconfig", "carol-clientconfig-stepup"}, a.Names("r-14"))
}

// Only authn writes these Roles: what else is in one goes at the next write.
func TestAForeignRuleIsReplaced(t *testing.T) {
	a, r := one(t)
	role := a.Role("r")
	role.Rules = append(rule("zoe-clientconfig", "db-password"),
		rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}, ResourceNames: []string{"eve-clientconfig"}},
		rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get"}, ResourceNames: []string{"eve-clientconfig"}})
	a.PutRole(role)
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	require.NoError(t, r.Grant(t.Context(), "alice", "alice-clientconfig"))
	assert.Equal(t, rule("alice-clientconfig", "zoe-clientconfig"), a.Role("r").Rules)
}

// A write that meets another replica's reads the Role again: both names are there.
func TestAConflictReadsTheRoleAgain(t *testing.T) {
	a, r := one(t)
	other := replica(a)
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	a.PutSecret(readerstest.Session(t, legacy, "bob"))
	var met atomic.Bool
	a.Before = func(call, _ string) {
		// Not a sync.Once: the other replica's own write comes through here too.
		if call == "update roles" && met.CompareAndSwap(false, true) {
			assert.NoError(t, other.Grant(context.Background(), "bob", "bob-clientconfig"))
		}
	}
	require.NoError(t, r.Grant(t.Context(), "alice", "alice-clientconfig"))
	assert.Equal(t, rule("alice-clientconfig", "bob-clientconfig"), a.Role("r").Rules)
}

// Two replicas at once lose no name.
func TestTwoReplicasAtOnce(t *testing.T) {
	a, _ := one(t)
	replicas := []*Readers{replica(a), replica(a)}
	var want []string
	var wg sync.WaitGroup
	for i := range 8 {
		u := fmt.Sprintf("user-%d", i)
		a.PutSecret(readerstest.Session(t, legacy, u))
		want = append(want, u+"-clientconfig")
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, replicas[i%2].Grant(context.Background(), u, u+"-clientconfig"))
		}()
	}
	wg.Wait()
	assert.Equal(t, rule(want...), a.Role("r").Rules)
}

// A Role that never stops changing ends the attempts.
func TestConflictsAreBounded(t *testing.T) {
	a, r := one(t)
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	a.Fail["update roles"] = apierrors.NewConflict(schema.GroupResource{Resource: "roles"}, "r", assert.AnError)
	err := r.Grant(t.Context(), "alice", "alice-clientconfig")
	require.Error(t, err)
	assert.Equal(t, maxAttempts, readerstest.Writes(a.Calls()))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Error(t, r.Grant(ctx, "alice", "alice-clientconfig"))
	assert.Less(t, readerstest.Writes(a.Calls()), maxAttempts, "nor does it go on past its time")
}

// A Role near what an object may be takes no more names, and keeps the ones it
// has. The line and the counter say so, and name nobody.
func TestAFullRoleTakesNoMoreNames(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	a := readerstest.New("r")
	var logs bytes.Buffer
	r := New(a.Client(), readerstest.Namespace, []string{"r"}, "authn", zerolog.New(&logs))
	require.Equal(t, map[string]int64{"written": 0, "failed": 0, "full": 0}, counts(t, reader))

	role := a.Role("r")
	var names []string
	for i := range 15600 {
		names = append(names, fmt.Sprintf("%042d-a-long-clientconfig", i))
	}
	role.Rules = rule(names...)
	require.Greater(t, sizeOf(role), maxRoleBytes, "more than authn writes")
	a.PutRole(role)
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	before := a.Role("r")
	a.Calls()

	r.Stored("alice", "alice-clientconfig")
	assert.Zero(t, readerstest.Writes(a.Calls()))
	assert.Equal(t, before, a.Role("r"))
	assert.Contains(t, logs.String(), "is full")
	assert.NotContains(t, logs.String(), "alice")
	assert.Equal(t, map[string]int64{"written": 0, "failed": 0, "full": 1}, counts(t, reader))

	n, err := r.add(t.Context(), 0, []string{"alice-clientconfig"})
	assert.Zero(t, n)
	assert.ErrorIs(t, err, errFull)
	assert.Equal(t, before, a.Role("r"))

	// A name that is there is no problem for a full Role.
	a.PutSecret(readerstest.Session(t, legacy, strings.TrimSuffix(names[0], "-clientconfig")))
	assert.NoError(t, r.Grant(t.Context(), strings.TrimSuffix(names[0], "-clientconfig"), names[0]))
}

// The leader adds as many names as fit, and its count of a Role's size is the
// real one.
func TestTheLeaderFillsARoleToItsLimit(t *testing.T) {
	a, r := one(t)
	var names []string
	for i := range 20 {
		names = append(names, fmt.Sprintf("user-%02d-clientconfig", i))
	}
	ten := map[string]bool{}
	for _, n := range names[:10] {
		ten[n] = true
	}
	r.maxBytes = sizeOf(withNames(a.Role("r"), ten, nil)) + 2
	n, err := r.add(t.Context(), 0, names)
	assert.ErrorIs(t, err, errFull)
	assert.Equal(t, 10, n)
	assert.Equal(t, rule(names[:10]...), a.Role("r").Rules)
	assert.LessOrEqual(t, sizeOf(a.Role("r")), r.maxBytes)
}

func counts(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "authn.credential_readers.writes" {
				continue
			}
			for _, p := range m.Data.(metricdata.Sum[int64]).DataPoints {
				require.Equal(t, 1, p.Attributes.Len(), "the result and nothing else")
				v, _ := p.Attributes.Value("result")
				out[v.AsString()] += p.Value
			}
		}
	}
	return out
}

// A failure is counted each time and logged once a minute, without a name.
func TestAFailureIsCountedAndLoggedWithoutAName(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	a := readerstest.New("r")
	var logs bytes.Buffer
	r := New(a.Client(), readerstest.Namespace, []string{"r"}, "authn", zerolog.New(&logs))
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	a.Fail["update roles"] = apierrors.NewForbidden(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "roles"}, "r",
		fmt.Errorf("may not grant get on alice-clientconfig"))
	for range 3 {
		r.Stored("alice", "alice-clientconfig")
	}
	assert.Equal(t, 1, strings.Count(logs.String(), "\n"), logs.String())
	assert.Contains(t, logs.String(), "Forbidden (403)")
	assert.NotContains(t, logs.String(), "alice")
	assert.Equal(t, map[string]int64{"written": 0, "failed": 3, "full": 0}, counts(t, reader))

	delete(a.Fail, "update roles")
	r.Stored("alice", "alice-clientconfig")
	assert.Equal(t, map[string]int64{"written": 1, "failed": 3, "full": 0}, counts(t, reader))
}

// No username brings a Secret into a Role that isn't the credential authn wrote
// for exactly it.
func TestNoUsernameBringsInAnotherSecret(t *testing.T) {
	password := func(name string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name}, Data: map[string][]byte{"password": []byte("p")}}
	}
	with := func(s *corev1.Secret, k, v string) *corev1.Secret { s.Annotations[k] = v; return s }
	for name, tc := range map[string]struct {
		username, secret string
		there            *corev1.Secret
	}{
		"empty":                                {"", "-clientconfig", password("-clientconfig")},
		"empty, a credential":                  {"", "alice-clientconfig", readerstest.Session(t, legacy, "alice")},
		"dots":                                 {"..", "-clientconfig", password("-clientconfig")},
		"slashes":                              {"../db-password", "db-password", password("db-password")},
		"authn":                                {"authn", "authn-clientconfig", readerstest.Session(t, legacy, "authn")},
		"authn's by its shortened name":        {"au.thn", "authn-clientconfig", readerstest.Session(t, legacy, "au.thn")},
		"authn's own credential":               {"authn", "authn-clientconfig", readerstest.Credential(t, "authn-clientconfig", "authn", storage.StrategySelf, "authn")},
		"a name that ends like a credential's": {"alice-clientconfig", "alice-clientconfig", readerstest.Session(t, legacy, "alice")},
		"another's under the same shortened name": {"john.doe", "johndoe-clientconfig", readerstest.Session(t, legacy, "johndoe")},
		"a password under that name":              {"john.doe", "johndoe-clientconfig", password("johndoe-clientconfig")},
		"a password":                              {"db", "db-password", password("db-password")},
		"the signing key":                         {"authn-jwt", "authn-jwt-signing-key", password("authn-jwt-signing-key")},
		"marks, and another Secret's name": {"alice", "bob-clientconfig",
			readerstest.Credential(t, "bob-clientconfig", "alice", storage.StrategyOIDC, userinfo.HumanGroup)},
		"marks that name somebody else": {"alice", "alice-clientconfig",
			with(readerstest.Session(t, legacy, "bob"), storage.UsernameAnnotation, "alice")},
		"a service identity's": {"svc", "svc-clientconfig", readerstest.Credential(t, "svc-clientconfig", "svc", storage.StrategyServiceAccount, "devs")},
		"a reservation": {"alice", "alice-clientconfig", &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig",
			Annotations: map[string]string{storage.UsernameAnnotation: "alice", storage.ClaimAnnotation: `["oidc","idp","a"]`}}}},
		"an unknown origin": {"alice", "alice-clientconfig", readerstest.Credential(t, "alice-clientconfig", "alice", storage.StrategyUnknown, "devs")},
		"without the person's mark": {"alice", "alice-clientconfig",
			readerstest.Credential(t, "alice-clientconfig", "alice", storage.StrategyOIDC, "devs")},
		"another's step-up": {"john.doe", "johndoe-clientconfig-stepup", readerstest.StepUp(t, legacy, "johndoe")},
		"a delegated one of other groups": {"alice", readerstest.Delegated(t, "alice", "x").Name,
			with(readerstest.Delegated(t, "alice", "x"), storage.GroupsAnnotation, "admins\n"+userinfo.DelegatedGroup)},
		"a delegated one of another actor": {"alice", readerstest.Delegated(t, "alice", "x").Name,
			with(readerstest.Delegated(t, "alice", "x"), endpoints.ActorAnnotation, "y")},
		"no Secret": {"alice", "alice-clientconfig", nil},
	} {
		t.Run(name, func(t *testing.T) {
			a, r := one(t)
			if tc.there != nil {
				tc.there.Name = tc.secret
				a.PutSecret(tc.there)
			}
			assert.ErrorIs(t, r.Grant(t.Context(), tc.username, tc.secret), errNotCredential)
			r.Stored(tc.username, tc.secret)
			assert.Empty(t, a.Role("r").Rules)

			// The same Secret gets in through the leader only if it is somebody's.
			_, _, err := r.Pass(t.Context(), nil)
			require.NoError(t, err)
			for _, n := range a.Names("r") {
				assert.Contains(t, []string{"alice-clientconfig", "alice-clientconfig-stepup", "johndoe-clientconfig", "johndoe-clientconfig-stepup"}, n)
				assert.Contains(t, []string{"empty, a credential", "a name that ends like a credential's",
					"another's under the same shortened name", "another's step-up"}, name, n)
			}
		})
	}
}

// Every credential of a person gets in, under either naming; the step-up name
// comes with the session's, before there is such a Secret. Another person's
// step-up Secret under that name doesn't.
func TestEveryCredentialOfAPersonGetsIn(t *testing.T) {
	stripped := storage.StripCredential(readerstest.Session(t, legacy, "alice"), metav1.Now().Time)
	for name, tc := range map[string]struct {
		username string
		sec      *corev1.Secret
		want     []string
	}{
		"session, legacy": {"john.doe", readerstest.Session(t, legacy, "john.doe"), []string{"johndoe-clientconfig", "johndoe-clientconfig-stepup"}},
		"session, exact":  {"john.doe", readerstest.Session(t, exact, "john.doe"), []string{"john.doe-clientconfig", "john.doe-clientconfig-stepup"}},
		"step-up, legacy": {"john.doe", readerstest.StepUp(t, legacy, "john.doe"), []string{"johndoe-clientconfig-stepup"}},
		"step-up, exact":  {"john.doe", readerstest.StepUp(t, exact, "john.doe"), []string{"john.doe-clientconfig-stepup"}},
		"delegated":       {"john.doe", readerstest.Delegated(t, "john.doe", "x"), []string{readerstest.Delegated(t, "john.doe", "x").Name}},
		"ended":           {"alice", stripped, []string{"alice-clientconfig", "alice-clientconfig-stepup"}},
	} {
		t.Run(name, func(t *testing.T) {
			a, r := one(t)
			a.PutSecret(tc.sec)
			r.Stored(tc.username, tc.sec.Name)
			assert.Equal(t, rule(tc.want...), a.Role("r").Rules)
		})
	}

	a, r := one(t)
	a.PutSecret(readerstest.Session(t, legacy, "john.doe"))
	a.PutSecret(readerstest.StepUp(t, legacy, "johndoe"))
	require.NoError(t, r.Grant(t.Context(), "john.doe", "johndoe-clientconfig", "johndoe-clientconfig-stepup"))
	assert.Equal(t, rule("johndoe-clientconfig"), a.Role("r").Rules)
}

// Without Roles there is nothing that could read or write.
func TestWithoutRolesNothingIsThere(t *testing.T) {
	a := readerstest.New()
	r := New(a.Client(), readerstest.Namespace, nil, "authn", zerolog.Nop())
	require.Nil(t, r)
	r.Stored("alice", "alice-clientconfig")
	require.NoError(t, r.Grant(t.Context(), "alice", "alice-clientconfig"))
	r.Run(t.Context(), 0)
	assert.Empty(t, a.Calls())
}

func TestLoadRoles(t *testing.T) {
	for _, raw := range []string{"", " ", "[]", "null"} {
		got, err := LoadRoles(raw)
		require.NoError(t, err, raw)
		assert.Empty(t, got, raw)
	}
	got, err := LoadRoles(`["a-0","a-1"]`)
	require.NoError(t, err)
	assert.Equal(t, []string{"a-0", "a-1"}, got)
	for _, raw := range []string{"a-0", `{"a":1}`, `["a","a"]`, `[""]`, `["A b"]`} {
		_, err := LoadRoles(raw)
		assert.Error(t, err, raw)
	}
}

// What a leaving name is must survive being written and read.
func TestLeavingIsReadAsWritten(t *testing.T) {
	role := withNames(&rbacv1.Role{}, map[string]bool{"a-clientconfig": true}, map[string]bool{"a-clientconfig": true})
	var names []string
	require.NoError(t, json.Unmarshal([]byte(role.Annotations[LeavingAnnotation]), &names))
	assert.Equal(t, []string{"a-clientconfig"}, names)
	assert.Equal(t, map[string]bool{"a-clientconfig": true}, leavingOf(role))
	assert.NotContains(t, withNames(role, nil, nil).Annotations, LeavingAnnotation)
}

// Each thing owner asks, on its own: everything else about the Secret is right.
func TestWhoseASecretIs(t *testing.T) {
	_, r := one(t)
	human, oidc := userinfo.HumanGroup, storage.StrategyOIDC
	delegated := func(username string, groups ...string) *corev1.Secret {
		sec := readerstest.Credential(t, storage.DelegatedSecretName(username, "x", groups), username, oidc, groups...)
		sec.Annotations[endpoints.ActorAnnotation] = "x"
		return sec
	}
	type want struct {
		username string
		v        verdict
	}
	yes, no, dontKnow := want{"alice", persons}, want{"", notPersons}, want{"", unclear}
	pam, scoped := userinfo.PAMPrefix+"alice", userinfo.ScopedUsernamePrefix+"p:ns"
	for name, tc := range map[string]struct {
		sec  *corev1.Secret
		want want
	}{
		"a session":                             {readerstest.Session(t, legacy, "alice"), yes},
		"a step-up":                             {readerstest.StepUp(t, legacy, "alice"), yes},
		"a delegated one":                       {delegated("alice", "devs", userinfo.DelegatedGroup), yes},
		"a reserved username":                   {readerstest.Session(t, legacy, pam), no},
		"a reserved username, step-up":          {readerstest.StepUp(t, legacy, pam), no},
		"a reserved username, scoped":           {delegated(scoped, "devs", userinfo.DelegatedGroup), no},
		"authn's username, delegated":           {delegated("authn", "devs", userinfo.DelegatedGroup), no},
		"a step-up under another's name":        {readerstest.Credential(t, "bob-clientconfig-stepup", "alice", oidc, human), no},
		"a session under another's name":        {readerstest.Credential(t, "bob-clientconfig", "alice", oidc, human), no},
		"a session without a marker":            {readerstest.Credential(t, "alice-clientconfig", "alice", oidc, "devs"), dontKnow},
		"a step-up without a marker":            {readerstest.Credential(t, "alice-clientconfig-stepup", "alice", oidc, "devs"), dontKnow},
		"a delegated one without a marker":      {delegated("alice", "devs"), dontKnow},
		"a session with the delegated marker":   {readerstest.Credential(t, "alice-clientconfig", "alice", oidc, userinfo.DelegatedGroup), dontKnow},
		"a step-up with the delegated marker":   {readerstest.Credential(t, "alice-clientconfig-stepup", "alice", oidc, userinfo.DelegatedGroup), dontKnow},
		"a delegated one with the human marker": {delegated("alice", "devs", human), dontKnow},
	} {
		t.Run(name, func(t *testing.T) {
			require.True(t, isCredentialName(tc.sec.Name), tc.sec.Name)
			username, v := r.owner(tc.sec)
			assert.Equal(t, tc.want, want{username, v})
		})
	}
}
