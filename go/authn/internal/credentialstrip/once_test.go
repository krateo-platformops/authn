package credentialstrip

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func count(logs fmt.Stringer, msg string) int { return strings.Count(logs.String(), msg) }

func noClaim(t *testing.T, name string, uid types.UID) *corev1.Secret {
	s := session(t, name, "oidc", now.Add(-time.Hour))
	delete(s.Annotations, storage.ClaimAnnotation)
	s.UID = uid
	return s
}

// A Secret that stays kept is warned about once per process, not every pass; a
// newly kept one warns; the counts still cover the whole pass.
func TestAKeptSecretWarnsOnce(t *testing.T) {
	c := fake.NewSimpleClientset(noClaim(t, "alice-clientconfig", "uid-a"))
	logs, l := logtest.Capture()
	o := Options{Client: c, Namespaces: []string{ns}, Naming: exactNaming, Now: func() time.Time { return now }, Log: l, State: NewState()}
	for i := 0; i < 2; i++ {
		res, err := Strip(context.Background(), o)
		require.NoError(t, err)
		assert.Equal(t, Result{Scanned: 1, Kept: 1}, res, "the counts cover the whole pass")
	}
	assert.Equal(t, 1, count(logs, "left in place"))

	_, err := c.CoreV1().Secrets(ns).Create(context.Background(), noClaim(t, "bob-clientconfig", "uid-b"), metav1.CreateOptions{})
	require.NoError(t, err)
	o.State.fresh = false
	res, err := Strip(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, Result{Scanned: 2, Kept: 2}, res)
	assert.Equal(t, 2, count(logs, "left in place"), "only the newly kept Secret warned")
	assert.True(t, o.State.fresh)
}

func TestARefusalWarnsOnceAcrossPasses(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "oidc", now.Add(-time.Hour)))
	c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "x", errors.New("no"))
	})
	logs, l := logtest.Capture()
	o := Options{Client: c, Namespaces: []string{ns}, Naming: exactNaming, Now: func() time.Time { return now }, Log: l, State: NewState()}
	for i := 0; i < 3; i++ {
		res, err := Strip(context.Background(), o)
		require.NoError(t, err)
		assert.Equal(t, Result{Scanned: 1, Refused: 1}, res)
	}
	assert.Equal(t, 1, count(logs, "update refused"))
}

// The summary line is printed on the first pass, whenever something is
// stripped, and not when a pass only repeats kept outcomes.
func TestSummaryLine(t *testing.T) {
	c := fake.NewSimpleClientset(noClaim(t, "alice-clientconfig", "uid-a"))
	logs, l := logtest.Capture()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, Options{Client: c, Namespaces: []string{ns}, Naming: exactNaming, Interval: 10 * time.Millisecond,
			Now: func() time.Time { return now }, Log: l})
	}()
	wait := func(cond func() bool) {
		t.Helper()
		require.Eventually(t, cond, 5*time.Second, 5*time.Millisecond)
	}
	wait(func() bool { return count(logs, "credential strip done") == 1 })
	time.Sleep(100 * time.Millisecond) // many more passes, all repeating the kept Secret
	assert.Equal(t, 1, count(logs, "credential strip done"), "repeated kept outcomes print nothing")
	assert.Equal(t, 1, count(logs, "left in place"))

	_, err := c.CoreV1().Secrets(ns).Create(context.Background(), session(t, "bob-clientconfig", "oidc", now.Add(-time.Hour)), metav1.CreateOptions{})
	require.NoError(t, err)
	wait(func() bool { return count(logs, "credential strip done") == 2 })
	assert.Contains(t, logs.String(), `"stripped":1`)
	cancel()
	<-done
}
