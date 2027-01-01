package sessions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/people/peopletest"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// objectAPI holds Secrets and Person objects as an API server does, which
// client-go's fakes don't: every write changes the resourceVersion, an update
// that names an older one is a conflict, and a delete's preconditions count.
type objectAPI struct {
	mu      sync.Mutex
	version int
	secrets map[string]*corev1.Secret
	persons map[string]*unstructured.Unstructured
	calls   []string
	// before is asked about each call, without the lock: it may change the
	// objects, and an error is the answer instead of the call.
	before func(call string, n int) error
	// after is the same once the call was done: its error is a lost answer.
	after func(call string, n int) error
	// dropRetired: the Person kind doesn't know status.retiredAt.
	dropRetired bool
}

func newAPI(secrets ...*corev1.Secret) *objectAPI {
	a := &objectAPI{secrets: map[string]*corev1.Secret{}, persons: map[string]*unstructured.Unstructured{}}
	for _, s := range secrets {
		a.putSecret(s)
	}
	return a
}

func (a *objectAPI) putSecret(s *corev1.Secret) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.version++
	c := s.DeepCopy()
	c.ResourceVersion = strconv.Itoa(a.version)
	if c.UID == "" {
		c.UID = types.UID("uid-" + c.Name + "-" + c.ResourceVersion)
	}
	a.secrets[c.Name] = c
}

func (a *objectAPI) putPerson(username string, status map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.version++
	a.persons[people.Name(username)] = &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": people.Group + "/" + people.Version, "kind": people.Kind,
		"metadata": map[string]any{"name": people.Name(username), "namespace": "people", "uid": "p-" + username, "resourceVersion": strconv.Itoa(a.version),
			"labels": map[string]any{people.StateLabel: status["state"]}},
		"spec": map[string]any{"username": username}, "status": status,
	}}
}

func (a *objectAPI) status(username string) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.persons[people.Name(username)]
	if u == nil {
		return nil
	}
	m, _, _ := unstructured.NestedMap(u.Object, "status")
	return m
}

func (a *objectAPI) retired(username string) bool { return a.status(username)["retiredAt"] != nil }

// snapshot is every object but username's own, as JSON.
func (a *objectAPI) snapshot(t *testing.T, not ...string) map[string]string {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]string{}
	put := func(name string, o any) {
		if slices.Contains(not, name) {
			return
		}
		b, err := json.Marshal(o)
		require.NoError(t, err)
		out[name] = string(b)
	}
	for n, s := range a.secrets {
		put(n, s)
	}
	for n, p := range a.persons {
		put(n, p.Object)
	}
	return out
}

func (a *objectAPI) secretNames() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Sorted(maps.Keys(a.secrets))
}

func (a *objectAPI) react(action k8stesting.Action) (bool, runtime.Object, error) {
	res := action.GetResource().Resource
	name := ""
	switch x := action.(type) {
	case k8stesting.GetAction:
		name = x.GetName()
	case k8stesting.DeleteActionImpl:
		name = x.GetName()
	case k8stesting.UpdateAction:
		o, _ := x.GetObject().(interface{ GetName() string })
		name = o.GetName()
	}
	call := strings.TrimSpace(action.GetVerb() + " " + res + " " + name)
	a.mu.Lock()
	a.calls = append(a.calls, call)
	n := len(a.calls)
	a.mu.Unlock()
	if a.before != nil {
		if err := a.before(call, n); err != nil {
			return true, nil, err
		}
	}
	obj, err := a.serve(action, res, name)
	if a.after != nil { // also after a refusal: that answer can be lost too
		if err := a.after(call, n); err != nil {
			return true, nil, err
		}
	}
	return true, obj, err
}

func (a *objectAPI) serve(action k8stesting.Action, res, name string) (runtime.Object, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	gr := schema.GroupResource{Resource: res}
	conflict := apierrors.NewConflict(gr, name, errors.New("changed"))
	a.version++
	if res == "people" {
		have := a.persons[name]
		switch action.GetVerb() {
		case "get":
			if have == nil {
				return nil, apierrors.NewNotFound(gr, name)
			}
			return have.DeepCopy(), nil
		case "list":
			l := &unstructured.UnstructuredList{Object: map[string]any{"apiVersion": people.Group + "/" + people.Version, "kind": "PersonList"}}
			for _, n := range slices.Sorted(maps.Keys(a.persons)) {
				l.Items = append(l.Items, *a.persons[n].DeepCopy())
			}
			return l, nil
		case "create", "update":
			u := action.(k8stesting.UpdateAction).GetObject().(*unstructured.Unstructured).DeepCopy()
			switch {
			case action.GetVerb() == "create" && have != nil:
				return nil, apierrors.NewAlreadyExists(gr, name)
			case action.GetVerb() == "update" && have == nil:
				return nil, apierrors.NewNotFound(gr, name)
			case action.GetVerb() == "update" && u.GetResourceVersion() != have.GetResourceVersion():
				return nil, conflict
			}
			if a.dropRetired {
				unstructured.RemoveNestedField(u.Object, "status", "retiredAt")
			}
			u.SetResourceVersion(strconv.Itoa(a.version))
			a.persons[name] = u
			return u.DeepCopy(), nil
		}
		return nil, fmt.Errorf("unexpected %s of a person", action.GetVerb())
	}
	have := a.secrets[name]
	switch action.GetVerb() {
	case "get":
		if have == nil {
			return nil, apierrors.NewNotFound(gr, name)
		}
		return have.DeepCopy(), nil
	case "list":
		l := &corev1.SecretList{}
		for _, n := range slices.Sorted(maps.Keys(a.secrets)) {
			l.Items = append(l.Items, *a.secrets[n].DeepCopy())
		}
		return l, nil
	case "update":
		s := action.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).DeepCopy()
		if have == nil {
			return nil, apierrors.NewNotFound(gr, name)
		}
		if s.ResourceVersion != have.ResourceVersion {
			return nil, conflict
		}
		s.ResourceVersion = strconv.Itoa(a.version)
		a.secrets[name] = s
		return s.DeepCopy(), nil
	case "delete":
		if have == nil {
			return nil, apierrors.NewNotFound(gr, name)
		}
		p := action.(k8stesting.DeleteActionImpl).DeleteOptions.Preconditions
		if p == nil || p.UID == nil || p.ResourceVersion == nil {
			return nil, errors.New("a delete without preconditions")
		}
		if *p.UID != have.UID || *p.ResourceVersion != have.ResourceVersion {
			return nil, conflict
		}
		delete(a.secrets, name)
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected %s of a Secret", action.GetVerb())
}

// options are those of a replica with clients of its own.
func (a *objectAPI) options() Options {
	kc := fake.NewSimpleClientset()
	kc.PrependReactor("*", "*", a.react)
	dc := dynfake.NewSimpleDynamicClient(runtime.NewScheme())
	dc.PrependReactor("*", "*", a.react)
	return Options{Client: kc, Namespace: ns, Naming: storage.Naming{Exact: true}, People: people.NewStore(dc, "people"),
		Log: zerolog.Nop(), Now: func() time.Time { return retireAt }}
}

func (a *objectAPI) count(prefixes ...string) (n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range a.calls {
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(c, p) }) {
			n++
		}
	}
	return n
}

func (a *objectAPI) writes() int { return a.count("create", "update", "delete") }

const (
	john    = "john.doe"
	dayLong = 24 * time.Hour
)

// blockedSince is john.doe's valid-after, retireAt a moment when everything of
// his has ended.
var (
	blockedSince = t0
	retireAt     = t0.Add(dayLong + time.Second)
)

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// endedSession is a session Secret as POST /sessions/end leaves it.
func endedSession(name, user string) *corev1.Secret {
	s := &corev1.Secret{Data: map[string][]byte{storage.CALabel: []byte("ca")}}
	s.Name, s.Namespace = name, ns
	s.Annotations = map[string]string{
		storage.UsernameAnnotation: user, storage.StrategyAnnotation: "oidc", storage.ClaimAnnotation: claim(user),
		storage.BlockedAnnotation: stamp(blockedSince), endpoints.ValidAfterAnnotation: stamp(blockedSince),
		storage.CredentialStrippedAtAnnotation: stamp(blockedSince),
	}
	return s
}

func blockedStatus() map[string]any {
	return map[string]any{"state": "Blocked", "strategy": "oidc", "principal": "human",
		"credentialUntil": stamp(blockedSince.Add(time.Hour)), "stepUpUntil": stamp(blockedSince.Add(time.Minute)), "validAfter": stamp(blockedSince)}
}

var johnsSecrets = []string{"john.doe-clientconfig", "johndoe-clientconfig", "john.doe-clientconfig-stepup"}

// johnBlocked is john.doe, blocked a day ago, with a Secret of every kind.
func johnBlocked() *objectAPI {
	a := newAPI(delegated(john))
	for _, n := range johnsSecrets {
		a.putSecret(endedSession(n, john))
	}
	a.putPerson(john, blockedStatus())
	return a
}

func retireJohn(a *objectAPI) (RetireResult, error) {
	return Retire(context.Background(), a.options(), johnsRetire())
}

func johnsRetire() RetireRequest {
	return RetireRequest{Username: john, Claimant: Claimant{Strategy: storage.StrategyOIDC, Issuer: "idp", Subject: "sub-" + john},
		Longest: func(context.Context) (time.Duration, error) { return dayLong, nil }}
}

// did is the result of a retire of john's that went through.
func did(a *objectAPI, res RetireResult) RetireResult {
	res.Retired, res.UID = true, string(a.persons[people.Name(john)].GetUID())
	return res
}

func wantRetired(t *testing.T, a *objectAPI) {
	t.Helper()
	assert.Equal(t, map[string]any{"state": "Blocked", "retiredAt": stamp(retireAt)}, a.status(john), "the name, the state and the time, nothing else")
}

// Only the name is kept: the object says when, the Secrets are gone, under the
// exact and the legacy name, whichever naming is on.
func TestRetireKeepsOnlyTheName(t *testing.T) {
	for _, exact := range []bool{true, false} {
		a := johnBlocked()
		o := a.options()
		o.Naming.Exact = exact
		res, err := Retire(t.Context(), o, johnsRetire())
		require.NoError(t, err)
		assert.Equal(t, did(a, RetireResult{Changed: true, Claim: claim(john), SecretsRemoved: 4}), res)
		wantRetired(t, a)
		assert.Empty(t, a.secretNames())
		u := a.persons[people.Name(john)]
		assert.Equal(t, map[string]any{"username": john}, u.Object["spec"])
		assert.Equal(t, "Blocked", u.GetLabels()[people.StateLabel])
		label, ok := storage.UsernameLabel(john)
		require.True(t, ok)
		assert.Equal(t, label, u.GetLabels()[people.UsernameLabel], "a rule finds what belongs to the name by it")

		// Again: the same answer, and nothing is written.
		before, writes := a.snapshot(t), a.writes()
		res, err = Retire(t.Context(), o, johnsRetire())
		require.NoError(t, err)
		assert.Equal(t, did(a, RetireResult{}), res)
		assert.Equal(t, before, a.snapshot(t))
		assert.Equal(t, writes, a.writes())
	}
}

// Nobody signed in under the name, or only a reservation holds it.
func TestRetireANameNobodyUsed(t *testing.T) {
	never := map[string]any{"state": "Blocked", "validAfter": stamp(blockedSince)}
	a := newAPI()
	a.putPerson(john, never)
	res, err := retireJohn(a)
	require.NoError(t, err)
	assert.Equal(t, did(a, RetireResult{Changed: true, NoAccount: true}), res, "nobody had the name, as far as authn knows")
	wantRetired(t, a)

	a = newAPI(reservation("john.doe-clientconfig", john))
	a.putPerson(john, never)
	res, err = retireJohn(a)
	require.NoError(t, err)
	assert.Equal(t, did(a, RetireResult{Changed: true, Claim: claim(john), SecretsRemoved: 1}), res)
	wantRetired(t, a)
	assert.Empty(t, a.secretNames())
}

// Everything that refuses, and nothing is written then.
func TestRetireRefusals(t *testing.T) {
	change := func(name string, f func(*corev1.Secret)) func(*objectAPI) {
		return func(a *objectAPI) { f(a.secrets[name]) }
	}
	note := func(name, key, value string) func(*objectAPI) {
		return change(name, func(s *corev1.Secret) { s.Annotations[key] = value })
	}
	person := func(key string, value any) func(*objectAPI) {
		return func(a *objectAPI) {
			st := blockedStatus()
			if st[key] = value; value == nil {
				delete(st, key)
			}
			a.putPerson(john, st)
		}
	}
	del := delegated(john).Name
	other := storage.EncodeClaim(storage.StrategyOIDC, "idp", "another")
	later := retireAt.Add(time.Hour)
	const (
		exact, legacy, stepUp = "john.doe-clientconfig", "johndoe-clientconfig", "john.doe-clientconfig-stepup"
	)
	for name, tc := range map[string]struct {
		prepare func(*objectAPI)
		want    error
		until   time.Time
	}{
		"another holds the exact name":  {note(exact, storage.ClaimAnnotation, other), ErrNameClaimed, time.Time{}},
		"another holds the legacy name": {note(legacy, storage.ClaimAnnotation, other), ErrNameClaimed, time.Time{}},
		"another's step-up":             {note(stepUp, storage.ClaimAnnotation, other), ErrNameClaimed, time.Time{}},
		"an other strategy, no claim": {change(exact, func(s *corev1.Secret) {
			delete(s.Annotations, storage.ClaimAnnotation)
			s.Annotations[storage.StrategyAnnotation] = "ldap"
		}), ErrNameClaimed, time.Time{}},
		"no claim": {change(legacy, func(s *corev1.Secret) { delete(s.Annotations, storage.ClaimAnnotation) }), ErrNoIdentity, time.Time{}},
		"a Secret that names nobody": {change(legacy, func(s *corev1.Secret) {
			delete(s.Annotations, storage.UsernameAnnotation)
		}), ErrNoIdentity, time.Time{}},
		"a service's":             {note(exact, storage.StrategyAnnotation, "serviceaccount"), ErrNotAPerson, time.Time{}},
		"no object":               {func(a *objectAPI) { a.persons = map[string]*unstructured.Unstructured{} }, ErrNotBlocked, time.Time{}},
		"active":                  {person("state", "Active"), ErrNotBlocked, time.Time{}},
		"reserved":                {person("state", "Reserved"), ErrNotBlocked, time.Time{}},
		"ended an hour ago":       {person("validAfter", stamp(later.Add(-dayLong))), ErrNotEndedYet, later.Add(time.Second)},
		"ended later on a Secret": {note(legacy, endpoints.ValidAfterAnnotation, stamp(later.Add(-dayLong))), ErrNotEndedYet, later.Add(time.Second)},
		"ended this second":       {person("validAfter", stamp(retireAt.Add(-dayLong))), ErrNotEndedYet, retireAt.Add(time.Second)},
		"the credential's end":    {person("credentialUntil", stamp(later)), ErrNotEndedYet, later.Add(time.Second)},
		"the step-up's end":       {person("stepUpUntil", stamp(later)), ErrNotEndedYet, later.Add(time.Second)},
		"a Secret's end":          {note(stepUp, storage.NotAfterAnnotation, stamp(later)), ErrNotEndedYet, later.Add(time.Second)},
		"a delegated one's end":   {note(del, storage.NotAfterAnnotation, stamp(later)), ErrNotEndedYet, later.Add(time.Second)},
		"nothing says since when": {func(a *objectAPI) {
			a.secrets = map[string]*corev1.Secret{}
			a.putPerson(john, map[string]any{"state": "Blocked"})
		}, ErrNotEndedYet, time.Time{}},
		"unreadable valid-after":    {note(exact, endpoints.ValidAfterAnnotation, "soon"), ErrUnreadable, time.Time{}},
		"unreadable end":            {note(del, storage.NotAfterAnnotation, "soon"), ErrUnreadable, time.Time{}},
		"unreadable on the object":  {person("credentialUntil", "soon"), ErrUnreadable, time.Time{}},
		"a credential without date": {change(exact, func(s *corev1.Secret) { s.Data[storage.ClientKeyLabel] = []byte("k") }), ErrUnreadable, time.Time{}},
	} {
		t.Run(name, func(t *testing.T) {
			a := johnBlocked()
			tc.prepare(a)
			before := a.snapshot(t)
			res, err := retireJohn(a)
			require.ErrorIs(t, err, tc.want)
			require.NotErrorIs(t, err, ErrPartial)
			assert.Equal(t, [3]any{false, false, 0}, [3]any{res.Changed, res.Retired, res.SecretsRemaining})
			switch { // whose the name is, as the Secrets say
			case len(a.secrets) == 0:
				assert.Empty(t, res.Claim, "nothing says it")
			case errors.Is(err, ErrNotBlocked), errors.Is(err, ErrNotEndedYet):
				assert.Equal(t, claim(john), res.Claim)
			case errors.Is(err, ErrNameClaimed) && strings.HasPrefix(name, "another"):
				assert.Equal(t, other, res.Claim, "the one that holds it")
			}
			assert.Equal(t, before, a.snapshot(t), "nothing written")
			assert.Zero(t, a.writes())
			var until *NotEndedError
			if errors.As(err, &until) {
				assert.WithinDuration(t, tc.until, until.NotBefore, 0)
			} else {
				assert.True(t, tc.until.IsZero())
			}
		})
	}

	// A certificate that is still valid counts, whatever the annotations say.
	a := johnBlocked()
	a.secrets[exact].Data = session(t, exact, john).Data
	o := a.options()
	o.Now = time.Now
	req := johnsRetire()
	req.Longest = func(context.Context) (time.Duration, error) { return time.Nanosecond, nil }
	_, err := Retire(t.Context(), o, req)
	require.ErrorIs(t, err, ErrNotEndedYet)

	// From the moment that was answered on it goes through.
	a = johnBlocked()
	a.putPerson(john, map[string]any{"state": "Blocked", "validAfter": stamp(later.Add(-dayLong))})
	o = a.options()
	_, err = Retire(t.Context(), o, johnsRetire())
	var until *NotEndedError
	require.ErrorAs(t, err, &until)
	o.Now = func() time.Time { return until.NotBefore }
	_, err = Retire(t.Context(), o, johnsRetire())
	require.NoError(t, err)

	a = johnBlocked()
	req = johnsRetire()
	req.Longest = func(context.Context) (time.Duration, error) { return 0, errors.New("boom") }
	_, err = Retire(t.Context(), a.options(), req)
	require.Error(t, err)
	req.Longest = nil
	_, err = Retire(t.Context(), a.options(), req)
	require.Error(t, err)
	req = johnsRetire()
	req.Username = "krateo:pam:user:x"
	_, err = Retire(t.Context(), a.options(), req)
	require.ErrorIs(t, err, ErrNotAPerson)
	o = a.options()
	o.People = nil
	_, err = Retire(t.Context(), o, johnsRetire())
	require.ErrorIs(t, err, ErrPeopleNamespaceNotSet)
	assert.Zero(t, a.writes())
}

// A retire changes nothing of anybody else's, however alike the names are.
func TestRetireTouchesNobodyElse(t *testing.T) {
	a := johnBlocked()
	delete(a.secrets, "johndoe-clientconfig")
	for _, user := range []string{"johndoe", "john", "john.doe2", "john.doe.x"} {
		a.putSecret(endedSession(endpointsName(t, user), user))
		a.putSecret(endedSession(user+"-clientconfig-stepup", user))
		a.putSecret(delegated(user))
		a.putPerson(user, blockedStatus())
	}
	plain := &corev1.Secret{}
	plain.Name, plain.Namespace, plain.Annotations = "john.doe", ns, map[string]string{storage.UsernameAnnotation: john}
	a.putSecret(plain)
	require.Contains(t, a.secretNames(), "johndoe-clientconfig", "johndoe's Secret has john.doe's legacy name")
	own := append([]string{people.Name(john), delegated(john).Name}, "john.doe-clientconfig", "john.doe-clientconfig-stepup")
	before := a.snapshot(t, own...)
	require.Len(t, before, 17)

	res, err := retireJohn(a)
	require.NoError(t, err)
	assert.Equal(t, 3, res.SecretsRemoved)
	assert.Equal(t, before, a.snapshot(t, own...), "byte for byte")
	wantRetired(t, a)
}

func endpointsName(t *testing.T, user string) string {
	t.Helper()
	n, ok := endpoints.ExactSecretName(user)
	require.True(t, ok)
	return n
}

// Stopped at every single call, before it was done or with its answer lost:
// never a Secret less while the object doesn't say retired, and a repeat finishes.
func TestRetireStoppedAnywhereIsFinishedByARepeat(t *testing.T) {
	a := johnBlocked()
	_, err := retireJohn(a)
	require.NoError(t, err)
	calls := slices.Clone(a.calls)
	firstWrite := slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, "update people") }) + 1
	require.Positive(t, firstWrite)
	require.Equal(t, 5, a.writes(), "the object and four Secrets")

	for _, how := range []error{context.DeadlineExceeded, apierrors.NewInternalError(errors.New("boom")), apierrors.NewForbidden(schema.GroupResource{}, "", nil)} {
		for i, call := range calls {
			for _, lost := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d %s lost=%v %T", i+1, call, lost, how), func(t *testing.T) {
					a := johnBlocked()
					fail := func(_ string, n int) error {
						if n == i+1 {
							return how
						}
						return nil
					}
					if lost {
						a.after = fail
					} else {
						a.before = fail
					}
					before := a.snapshot(t)
					res, err := retireJohn(a)
					require.Error(t, err)
					for _, refusal := range []error{ErrNameClaimed, ErrNotBlocked, ErrNotEndedYet, ErrNoIdentity, ErrNotAPerson} {
						assert.NotErrorIs(t, err, refusal, "a failure is no refusal")
					}
					if i+1 < firstWrite || i+1 == firstWrite && !lost {
						assert.Equal(t, before, a.snapshot(t), "nothing written, nothing deleted")
					} else {
						assert.ErrorIs(t, err, ErrPartial)
						assert.True(t, a.retired(john))
					}
					left := len(a.secretNames())
					a.before, a.after = nil, nil
					if res.Retired {
						assert.True(t, a.retired(john))
						assert.Equal(t, left, res.SecretsRemaining)
					} else {
						assert.Zero(t, res.SecretsRemaining)
					}
					_, err = retireJohn(a)
					require.NoError(t, err)
					wantRetired(t, a)
					assert.Empty(t, a.secretNames())
				})
			}
		}
	}
}

// The same call twice at the same moment, each replica with its own client.
func TestTwoRetiresAtOnce(t *testing.T) {
	for range 50 {
		a := johnBlocked()
		var wg sync.WaitGroup
		errs := make([]error, 2)
		removed := make([]int, 2)
		for i := range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, err := retireJohn(a)
				errs[i], removed[i] = err, res.SecretsRemoved
			}()
		}
		wg.Wait()
		for _, err := range errs {
			// One that lost a race is a failure to repeat, never a refusal.
			if err != nil {
				require.ErrorIs(t, err, ErrPartial)
			}
		}
		assert.Equal(t, 4, removed[0]+removed[1])
		wantRetired(t, a)
		assert.Empty(t, a.secretNames())
		_, err := retireJohn(a)
		require.NoError(t, err)
	}

	// The other one does everything between this one's first look and its look at the object.
	a := johnBlocked()
	ran := a.hook("get people", func() { _, err := retireJohn(a); assert.NoError(t, err) })
	res, err := retireJohn(a)
	require.NoError(t, err)
	assert.True(t, *ran)
	assert.False(t, res.Changed)
	wantRetired(t, a)
}

// hook runs do once, right before the first call that starts with call.
func (a *objectAPI) hook(call string, do func()) *bool {
	ran := false
	a.before = func(c string, _ int) error {
		if !ran && strings.HasPrefix(c, call) {
			ran = true
			do()
		}
		return nil
	}
	return &ran
}

// What changes between the checks and the writes.
func TestRetireAndAnotherCallAtTheSameMoment(t *testing.T) {
	const exact = "john.doe-clientconfig"

	// A sign-in under way stores a Secret after the first look: it goes too.
	a := johnBlocked()
	delete(a.secrets, exact)
	ran := a.hook("delete secrets", func() { a.putSecret(session(t, exact, john)) })
	_, err := retireJohn(a)
	require.NoError(t, err)
	assert.True(t, *ran)
	assert.Empty(t, a.secretNames())
	wantRetired(t, a)

	// The same with another identity's: it stays, and the call says that it isn't done.
	a = johnBlocked()
	delete(a.secrets, exact)
	a.hook("delete secrets", func() {
		s := session(t, exact, john)
		s.Annotations[storage.ClaimAnnotation] = storage.EncodeClaim(storage.StrategyOIDC, "idp", "another")
		a.putSecret(s)
	})
	_, err = retireJohn(a)
	require.ErrorIs(t, err, ErrPartial)
	assert.Contains(t, a.secretNames(), exact)

	// The block is lifted after the checks: the object isn't the one checked.
	a = johnBlocked()
	ran = a.hook("update people", func() { a.putPerson(john, map[string]any{"state": "Active", "strategy": "oidc"}) })
	_, err = retireJohn(a)
	require.Error(t, err)
	assert.True(t, *ran)
	assert.Equal(t, "Active", a.status(john)["state"])
	assert.Len(t, a.secretNames(), 4, "nothing deleted")

	// Another valid-after written meanwhile.
	a = johnBlocked()
	a.hook("update people", func() {
		st := blockedStatus()
		st["validAfter"] = stamp(retireAt)
		a.putPerson(john, st)
	})
	_, err = retireJohn(a)
	require.Error(t, err)
	assert.False(t, a.retired(john))
	assert.Len(t, a.secretNames(), 4)

	// A Secret written meanwhile (its version is another one) is judged again.
	a = johnBlocked()
	a.hook("delete secrets "+exact, func() { a.putSecret(a.secrets[exact]) })
	_, err = retireJohn(a)
	require.NoError(t, err)
	assert.Empty(t, a.secretNames())

	// The legacy name is another username's by now: left alone.
	a = johnBlocked()
	a.hook("delete secrets johndoe-clientconfig", func() { a.putSecret(endedSession("johndoe-clientconfig", "johndoe")) })
	_, err = retireJohn(a)
	require.NoError(t, err)
	assert.Equal(t, []string{"johndoe-clientconfig"}, a.secretNames())
}

// The Person kind of an older version drops the field: no Secret goes.
func TestRetireNeedsTheFieldToBeStored(t *testing.T) {
	a := johnBlocked()
	a.dropRetired = true
	_, err := retireJohn(a)
	require.ErrorIs(t, err, ErrPartial)
	assert.Len(t, a.secretNames(), 4)
	assert.Zero(t, a.count("delete"))
}

// A Secret that turns up under a retired name is taken out by a repeat, and the
// other calls refuse the name or leave the object as it is.
func TestARetiredNameStaysRetired(t *testing.T) {
	a := johnBlocked()
	_, err := retireJohn(a)
	require.NoError(t, err)
	want := a.snapshot(t)[people.Name(john)]
	same := func(t *testing.T) {
		t.Helper()
		assert.Equal(t, want, a.snapshot(t)[people.Name(john)])
	}

	_, err = Unblock(t.Context(), a.options(), UnblockRequest{Username: john})
	require.ErrorIs(t, err, ErrRetired)
	same(t)
	_, err = End(t.Context(), a.options(), EndRequest{Username: john, Block: true})
	require.NoError(t, err)
	same(t)

	a.putSecret(endedSession("john.doe-clientconfig", john))
	secrets := a.snapshot(t)
	_, err = Unblock(t.Context(), a.options(), UnblockRequest{Username: john})
	require.ErrorIs(t, err, ErrRetired)
	assert.Equal(t, secrets, a.snapshot(t), "not the Secret either")
	delete(a.secrets["john.doe-clientconfig"].Annotations, storage.BlockedAnnotation)
	who := johnsRetire().Claimant
	_, err = Move(t.Context(), a.options(), MoveRequest{Username: john, From: who, To: Claimant{Strategy: "oidc", Issuer: "idp", Subject: "new"}})
	require.ErrorIs(t, err, ErrBlocked)
	_, err = End(t.Context(), a.options(), EndRequest{Username: john, Claimant: &who})
	require.NoError(t, err)
	same(t)

	res, err := retireJohn(a)
	require.NoError(t, err)
	assert.Equal(t, did(a, RetireResult{Changed: true, Claim: claim(john), SecretsRemoved: 1}), res)
	assert.Empty(t, a.secretNames())
	same(t)

	// An unblock that read the object before the retire wrote it.
	a = johnBlocked()
	a.hook("update secrets", func() {
		_, err := retireJohn(a)
		assert.NoError(t, err)
	})
	_, err = Unblock(t.Context(), a.options(), UnblockRequest{Username: john})
	require.Error(t, err)
	wantRetired(t, a)
}

// A retired name isn't in the list of blocked people.
func TestRetireTakesTheNameOffTheList(t *testing.T) {
	a := johnBlocked()
	api := &peopletest.ListAPI{}
	api.Set(map[string]string{john: stamp(blockedSince), "bob": stamp(blockedSince)})
	o := a.options()
	o.BlockedList = people.NewBlockedList(people.ListRefuse, api.Client(), "people", o.People, zerolog.Nop())

	api.Fail = map[string]error{"update": errors.New("boom")}
	_, err := Retire(t.Context(), o, johnsRetire())
	require.ErrorIs(t, err, ErrPartial)
	assert.Empty(t, a.secretNames(), "the rest is done all the same")
	assert.Contains(t, api.Entries(), john)

	api.Fail = nil
	_, err = Retire(t.Context(), o, johnsRetire())
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"bob": stamp(blockedSince)}, api.Entries())
	writes := api.Writes()
	_, err = Retire(t.Context(), o, johnsRetire())
	require.NoError(t, err)
	assert.Equal(t, writes, api.Writes())
}
