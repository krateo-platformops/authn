package config

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/logintimes"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

type recorderFn func(ctx context.Context, username, claim string) error

func (f recorderFn) Record(ctx context.Context, username, claim string) error {
	return f(ctx, username, claim)
}

func withLoginTimes(t *testing.T, r LoginRecorder) *kubeconfigGenerator {
	t.Helper()
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	_, rc := newStoreAPI(t, nil)
	cli, _ := fakeSigner(t)
	gen := NewGenerator(rc, Naming(exact), CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
		Log(zerolog.Nop()), Lookup(&namesLookup{}), LoginTimes(r)).(*kubeconfigGenerator)
	gen.csrClient = cli
	return gen
}

func person(name string, strategy storage.Strategy) userinfo.Info {
	u := userinfo.NewDefaultUser(name, "random", []string{"devs"}, nil)
	u.Subject = userinfo.Subject{Issuer: "idp", ID: "sub-" + name + "-" + string(strategy)}
	return userinfo.NewHumanUser(u)
}

// Every person strategy's sign-in goes through Generate, so each one stamps:
// the first sign-in leaves previousLogin empty and the second rolls it.
func TestEverySignInStampsTheTimes(t *testing.T) {
	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC} {
		t.Run(string(strategy), func(t *testing.T) {
			k8s := fake.NewSimpleClientset()
			now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
			rec := &logintimes.Recorder{Client: k8s, Namespace: "logins", Now: func() time.Time { return now }}
			gen := withLoginTimes(t, rec)
			user := person("alice", strategy)

			issued, err := gen.Generate(strategy, user)
			require.NoError(t, err)
			issued.Record()
			cm, err := k8s.CoreV1().ConfigMaps("logins").Get(context.Background(), logintimes.Name("alice"), metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, map[string]string{"previousLogin": "", "lastLogin": "2026-12-14T10:00:00Z"}, cm.Data)

			now = now.Add(26 * time.Hour)
			issued, err = gen.Generate(strategy, person("alice", strategy))
			require.NoError(t, err)
			issued.Record()
			cm, _ = k8s.CoreV1().ConfigMaps("logins").Get(context.Background(), logintimes.Name("alice"), metav1.GetOptions{})
			assert.Equal(t, map[string]string{"previousLogin": "2026-12-14T10:00:00Z", "lastLogin": "2026-12-15T12:00:00Z"}, cm.Data)
		})
	}
}

// A write failure never fails the sign-in, and the line it logs names no one.
func TestFailedStampDoesNotFailTheSignIn(t *testing.T) {
	var asked []string
	gen := withLoginTimes(t, recorderFn(func(_ context.Context, u, _ string) error {
		asked = append(asked, u)
		return errors.New("recording the sign-in: Forbidden (403)")
	}))
	buf, log := logtest.Capture()
	gen.log = log

	issued, err := gen.Generate(storage.StrategyOIDC, person(logtest.User, storage.StrategyOIDC), Logger(log))
	require.NoError(t, err)
	assert.NotEmpty(t, issued.Kubeconfig)
	issued.Record()
	assert.Equal(t, []string{logtest.User}, asked)
	assert.Contains(t, buf.String(), "sign-in times not recorded")
	logtest.NoIdentity(t, buf)
}

// Only a person's sign-in is stamped: a service identity's credential, which
// carries no human marker, is not.
func TestOnlyPeopleAreStamped(t *testing.T) {
	called := false
	gen := withLoginTimes(t, recorderFn(func(context.Context, string, string) error { called = true; return nil }))
	svc := userinfo.NewDefaultUser("svc", "random", []string{"devs"}, nil)
	svc.Subject = userinfo.Subject{Issuer: "idp", ID: "svc-sub"}
	issued, err := gen.Generate(storage.StrategyServiceAccount, svc)
	require.NoError(t, err)
	issued.Record()
	assert.False(t, called)
}

// A refused or failed issuance stamps nothing, and a generator built without
// the option records nothing.
func TestNoStampWithoutASignIn(t *testing.T) {
	called := false
	gen := withLoginTimes(t, recorderFn(func(context.Context, string, string) error { called = true; return nil }))
	refuse := Admit(func(userinfo.Info) error { return errors.New("no") })
	issued, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC), refuse)
	require.Error(t, err)
	assert.Nil(t, issued.Record)
	assert.False(t, called)

	plain := withLoginTimes(t, nil)
	issued, err = plain.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
	require.NoError(t, err)
	issued.Record()
}
