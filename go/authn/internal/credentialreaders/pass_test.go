package credentialreaders

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/credentialreaders/readerstest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// passes are the leader's, one after the other.
type passes struct {
	r    *Readers
	gone map[entry]bool
}

func (p *passes) next(t *testing.T) Result {
	t.Helper()
	res, gone, err := p.r.Pass(t.Context(), p.gone)
	require.NoError(t, err)
	p.gone = gone
	return res
}

// The first pass adds the names of the persons who are there, and of nobody
// else; the next ones write nothing, not even to look again at a name that stays:
// a Secret that is unclear, and a step-up that only its session's name speaks for.
func TestAPassAddsWhatIsMissingAndThenWritesNothing(t *testing.T) {
	a, r := one(t)
	delegated := readerstest.Delegated(t, "alice", "x")
	noOwner := readerstest.Session(t, legacy, "dave")
	noOwner.Data = nil
	for _, sec := range []*corev1.Secret{
		readerstest.Session(t, legacy, "alice"), delegated, readerstest.StepUp(t, exact, "carol"),
		readerstest.Credential(t, "authn-clientconfig", "authn", storage.StrategySelf, "authn"),
		readerstest.Credential(t, "svc-clientconfig", "svc", storage.StrategyServiceAccount, "devs"),
		{ObjectMeta: metav1.ObjectMeta{Name: "eve-clientconfig", Annotations: map[string]string{
			storage.UsernameAnnotation: "eve", storage.ClaimAnnotation: `["oidc","idp","e"]`}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "alice-password"}, Data: map[string][]byte{"password": []byte("p")}},
		noOwner,
	} {
		a.PutSecret(sec)
	}
	a.PutRole(withNames(a.Role("r"), map[string]bool{"dave-clientconfig": true}, nil))
	p := &passes{r: r}
	assert.Equal(t, Result{Credentials: 3, Unclear: 1, Added: 4}, p.next(t))
	want := rule("alice-clientconfig", "alice-clientconfig-stepup", "carol-clientconfig-stepup", "dave-clientconfig", delegated.Name)
	assert.Equal(t, want, a.Role("r").Rules)

	a.Calls()
	for range 3 { // a name that is gone goes at the second pass that finds it so
		assert.Equal(t, Result{Credentials: 3, Unclear: 1}, p.next(t))
		assert.Equal(t, []string{"get roles", "list secrets"}, a.Calls())
	}
	assert.Equal(t, want, a.Role("r").Rules)
}

// The Secrets come in pages, and every page counts.
func TestEveryPageIsRead(t *testing.T) {
	a, r := one(t)
	for i := range pageSize + 20 {
		// The username is in the annotation, as on a Secret whose credential was taken out.
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("u%04d-clientconfig", i), Annotations: map[string]string{
			storage.UsernameAnnotation: fmt.Sprintf("u%04d", i), storage.StrategyAnnotation: "oidc", storage.GroupsAnnotation: "krateo:principal:human"}}}
		a.PutSecret(sec)
	}
	p := &passes{r: r}
	assert.Equal(t, 2*(pageSize+20), p.next(t).Added)
	assert.Equal(t, []string{"get roles", "list secrets", "list secrets", "get roles", "update roles"}, a.Calls())
	p.next(t)
	assert.Zero(t, p.next(t).Removed, "a name of the second page isn't gone")
}

// A name goes at the second pass in a row without its Secret, not before. The
// step-up's stays as long as the session Secret is there.
func TestANameGoesAtTheSecondPass(t *testing.T) {
	a, r := one(t)
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	a.PutSecret(readerstest.StepUp(t, legacy, "alice"))
	a.PutSecret(readerstest.StepUp(t, legacy, "bob"))
	p := &passes{r: r}
	p.next(t)
	all := rule("alice-clientconfig", "alice-clientconfig-stepup", "bob-clientconfig-stepup")
	require.Equal(t, all, a.Role("r").Rules)

	a.DeleteSecret("alice-clientconfig-stepup")
	a.DeleteSecret("bob-clientconfig-stepup")
	a.Calls()
	assert.Zero(t, p.next(t).Removed)
	assert.Zero(t, readerstest.Writes(a.Calls()))
	assert.Equal(t, all, a.Role("r").Rules)
	assert.Equal(t, 1, p.next(t).Removed)
	assert.Equal(t, rule("alice-clientconfig", "alice-clientconfig-stepup"), a.Role("r").Rules)
	assert.Empty(t, a.Role("r").Annotations, "no mark is left")

	a.DeleteSecret("alice-clientconfig")
	p.next(t)
	assert.Equal(t, 2, p.next(t).Removed)
	assert.Empty(t, a.Role("r").Rules, "a rule without names would be every Secret")
	a.Calls()
	p.next(t)
	assert.Zero(t, readerstest.Writes(a.Calls()))
}

// A Secret that is back in between starts over, and a pass that failed isn't one.
func TestTwoPassesInARow(t *testing.T) {
	a, r := one(t)
	sec := readerstest.StepUp(t, legacy, "alice")
	a.PutSecret(sec)
	p := &passes{r: r}
	p.next(t)
	a.DeleteSecret(sec.Name)
	p.next(t)
	a.PutSecret(sec)
	p.next(t)
	a.DeleteSecret(sec.Name)
	assert.Zero(t, p.next(t).Removed)

	a.Fail["list secrets"] = errors.New("no")
	_, gone, err := r.Pass(t.Context(), p.gone)
	require.Error(t, err)
	assert.Equal(t, rule(sec.Name), a.Role("r").Rules)
	p.gone = gone
	delete(a.Fail, "list secrets")
	assert.Equal(t, 1, p.next(t).Removed, "the pass before the failed one still counts")
}

// A Secret that is no person's credential any more loses its name too; one that
// doesn't say whose it is keeps it.
func TestASecretThatChangedHands(t *testing.T) {
	a, r := one(t)
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	a.PutSecret(readerstest.Session(t, legacy, "bob"))
	p := &passes{r: r}
	p.next(t)
	a.PutSecret(readerstest.Credential(t, "alice-clientconfig", "alice", storage.StrategyServiceAccount, "devs"))
	a.PutSecret(readerstest.Credential(t, "bob-clientconfig", "bob", storage.StrategyUnknown, "devs"))
	p.next(t)
	p.next(t)
	p.next(t)
	assert.Equal(t, rule("bob-clientconfig", "bob-clientconfig-stepup"), a.Role("r").Rules)
}

// leaving is a cluster where the next pass takes alice's name out, and the
// Secret a sign-in stores again.
func leaving(t *testing.T) (*readerstest.API, *passes, *corev1.Secret) {
	t.Helper()
	a, r := one(t)
	sec := readerstest.Session(t, legacy, "alice")
	a.PutSecret(sec)
	p := &passes{r: r}
	p.next(t)
	a.DeleteSecret(sec.Name)
	p.next(t)
	require.Equal(t, rule("alice-clientconfig", "alice-clientconfig-stepup"), a.Role("r").Rules)
	return a, p, sec
}

// A sign-in while the leader takes its name out, in every order: once it is
// answered its name is there, and it stays.
func TestTheLeaderTakesNoNameOfASignInUnderWay(t *testing.T) {
	// The leader's calls while it takes names out: get roles (the pass), list
	// secrets, get roles, update roles (the mark), get secrets..., update roles.
	for name, at := range map[string]struct {
		call string
		n    int
	}{
		"before the list":                    {"list secrets", 1},
		"after the list, before the mark":    {"get roles", 2},
		"right before the mark is written":   {"update roles", 1},
		"after the mark, before the Secret":  {"get secrets", 1},
		"after the Secret, before the write": {"update roles", 2},
	} {
		t.Run(name, func(t *testing.T) {
			a, p, sec := leaving(t)
			other := replica(a)
			var mu sync.Mutex
			n, inside, signedIn := 0, false, false
			a.Before = func(call, _ string) {
				mu.Lock()
				if inside || signedIn || call != at.call {
					mu.Unlock()
					return
				}
				if n++; n != at.n {
					mu.Unlock()
					return
				}
				inside = true
				mu.Unlock()
				a.PutSecret(sec)
				assert.NoError(t, other.Grant(context.Background(), "alice", "alice-clientconfig", "alice-clientconfig-stepup"))
				assert.Subset(t, a.Names("r"), []string{"alice-clientconfig", "alice-clientconfig-stepup"}, "there when it is answered")
				mu.Lock()
				inside, signedIn = false, true
				mu.Unlock()
			}
			p.next(t)
			require.True(t, signedIn)
			assert.Equal(t, rule("alice-clientconfig", "alice-clientconfig-stepup"), a.Role("r").Rules)
			assert.Empty(t, a.Role("r").Annotations)
		})
	}

	t.Run("after the write", func(t *testing.T) {
		a, p, sec := leaving(t)
		assert.Equal(t, 2, p.next(t).Removed)
		a.PutSecret(sec)
		require.NoError(t, p.r.Grant(t.Context(), "alice", "alice-clientconfig", "alice-clientconfig-stepup"))
		assert.Equal(t, rule("alice-clientconfig", "alice-clientconfig-stepup"), a.Role("r").Rules)
	})
}

// A Secret that can't be read keeps its name, and a mark that a stopped leader
// left goes at the next pass.
func TestInDoubtTheNameStays(t *testing.T) {
	a, p, _ := leaving(t)
	a.Fail["get secrets"] = errors.New("no")
	assert.Equal(t, 1, p.next(t).Failed)
	assert.Equal(t, rule("alice-clientconfig", "alice-clientconfig-stepup"), a.Role("r").Rules)
	assert.Empty(t, a.Role("r").Annotations)
	delete(a.Fail, "get secrets")
	assert.Equal(t, 2, p.next(t).Removed, "tried again at the next pass")

	a, r := one(t)
	a.PutSecret(readerstest.Session(t, legacy, "alice"))
	role := withNames(a.Role("r"), map[string]bool{"alice-clientconfig": true, "alice-clientconfig-stepup": true}, map[string]bool{"alice-clientconfig": true})
	a.PutRole(role)
	(&passes{r: r}).next(t)
	assert.Empty(t, a.Role("r").Annotations)
	assert.Equal(t, rule("alice-clientconfig", "alice-clientconfig-stepup"), a.Role("r").Rules)
}

// More names than one write takes out go in several.
func TestManyNamesGoInSeveralWrites(t *testing.T) {
	a, r := one(t)
	names := map[string]bool{}
	for i := range leaveAtOnce + 5 {
		names[fmt.Sprintf("u%04d-clientconfig", i)] = true
	}
	a.PutRole(withNames(a.Role("r"), names, nil))
	p := &passes{r: r}
	p.next(t)
	a.Calls()
	assert.Equal(t, leaveAtOnce+5, p.next(t).Removed)
	assert.Equal(t, 4, readerstest.Writes(a.Calls()))
	assert.Empty(t, a.Role("r").Rules)
}

// One Role that can't be read stops none of the others.
func TestAMissingRoleIsCounted(t *testing.T) {
	a := readerstest.New("r-1")
	r := New(a.Client(), readerstest.Namespace, []string{"r-0", "r-1"}, "authn", zerolog.Nop())
	for _, u := range []string{"alice", "bob"} { // the Roles 1 and 0 of two
		a.PutSecret(readerstest.Session(t, legacy, u))
	}
	assert.Equal(t, Result{Credentials: 2, Added: 2, Failed: 1}, (&passes{r: r}).next(t))
	assert.Equal(t, []string{"alice-clientconfig", "alice-clientconfig-stepup"}, a.Names("r-1"))
}

// Run makes a pass at once and then again and again, and stops with its context.
// Its line has numbers only.
func TestRun(t *testing.T) {
	a := readerstest.New("r")
	var logs bytes.Buffer
	r := New(a.Client(), readerstest.Namespace, []string{"r"}, "authn", zerolog.New(&logs))
	a.PutSecret(readerstest.StepUp(t, legacy, "alice"))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx, 10*time.Millisecond) }()
	require.Eventually(t, func() bool { return len(a.Names("r")) == 1 }, 5*time.Second, time.Millisecond)
	a.DeleteSecret("alice-clientconfig-stepup")
	require.Eventually(t, func() bool { return len(a.Names("r")) == 0 }, 5*time.Second, time.Millisecond)
	a.Calls() // the line comes before the next pass
	require.Eventually(t, func() bool { return len(a.Calls()) > 0 }, 5*time.Second, time.Millisecond)
	cancel()
	<-done
	assert.Contains(t, logs.String(), `"added":1`)
	assert.Contains(t, logs.String(), `"removed":1`)
	assert.NotContains(t, logs.String(), "alice")
}

// What is in a Role besides authn's rule goes at the next pass, also when no
// name is missing.
func TestAPassDropsAForeignRule(t *testing.T) {
	a, r := one(t)
	a.PutSecret(readerstest.StepUp(t, legacy, "alice"))
	p := &passes{r: r}
	p.next(t)
	want := rule("alice-clientconfig-stepup")
	require.Equal(t, want, a.Role("r").Rules)
	for name, rules := range map[string][]rbacv1.PolicyRule{
		"another rule":   append(rule("alice-clientconfig-stepup"), rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}}),
		"another name":   rule("alice-clientconfig-stepup", "db-password"),
		"a name twice":   rule("alice-clientconfig-stepup", "alice-clientconfig-stepup"),
		"the same twice": append(rule("alice-clientconfig-stepup"), rule("alice-clientconfig-stepup")...),
	} {
		role := a.Role("r")
		role.Rules = rules
		a.PutRole(role)
		assert.Zero(t, p.next(t).Added, name)
		assert.Equal(t, want, a.Role("r").Rules, name)
	}
}

// touch changes the Role behind the caller's back, right before its n-th write.
func touch(a *readerstest.API, n int) {
	a.Before = func(call, _ string) {
		if call != "update roles" {
			return
		}
		if n--; n == 0 {
			role := a.Role("r")
			role.Labels["touched"] = "yes"
			a.PutRole(role)
		}
	}
}

// The leader's writes try again after a conflict in the same pass, and not for ever.
func TestTheLeaderTriesAgainAfterAConflict(t *testing.T) {
	always := apierrors.NewConflict(schema.GroupResource{Resource: "roles"}, "r", assert.AnError)

	a, r := one(t)
	a.PutSecret(readerstest.StepUp(t, legacy, "alice"))
	touch(a, 1)
	assert.Equal(t, Result{Credentials: 1, Added: 1}, (&passes{r: r}).next(t))
	assert.Equal(t, rule("alice-clientconfig-stepup"), a.Role("r").Rules)
	assert.Equal(t, "yes", a.Role("r").Labels["touched"])

	for name, n := range map[string]int{"the mark": 1, "the removal": 2} {
		a, p, _ := leaving(t)
		touch(a, n)
		assert.Equal(t, Result{Removed: 2}, p.next(t), name)
		assert.Empty(t, a.Role("r").Rules, name)
		assert.Empty(t, a.Role("r").Annotations, name)
		assert.Equal(t, "yes", a.Role("r").Labels["touched"], name)
	}

	a, r = one(t)
	a.PutSecret(readerstest.StepUp(t, legacy, "alice"))
	a.Fail["update roles"] = always
	assert.Equal(t, Result{Credentials: 1, Failed: 1}, (&passes{r: r}).next(t))
	assert.Equal(t, maxAttempts, readerstest.Writes(a.Calls()), "adding")

	a, p, _ := leaving(t)
	a.Calls()
	a.Fail["update roles"] = always
	assert.Equal(t, Result{Failed: 1}, p.next(t))
	assert.Equal(t, maxAttempts, readerstest.Writes(a.Calls()), "removing")
}
