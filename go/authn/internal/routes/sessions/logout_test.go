package sessions

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

type logoutCase struct {
	key    *rsa.PrivateKey
	c      *fake.Clientset
	waited []time.Duration
}

func newLogoutCase(t *testing.T, objs ...runtime.Object) *logoutCase {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return &logoutCase{key: key, c: fake.NewSimpleClientset(objs...)}
}

func (l *logoutCase) token(t *testing.T, change func(*jwtutil.CreateTokenOptions)) string {
	t.Helper()
	o := jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"devs", userinfo.HumanGroup}, Duration: time.Hour,
		KeyID: "k1", PrivateKey: l.key, Principal: jwtutil.PrincipalHuman}
	if change != nil {
		change(&o)
	}
	tok, err := jwtutil.CreateToken(o)
	require.NoError(t, err)
	return tok
}

func (l *logoutCase) call(t *testing.T, ctx context.Context, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	h := LogoutRoute(LogoutOptions{
		Options:   Options{Naming: storage.Naming{Exact: true}, Client: l.c, Namespace: "krateo-system"},
		PublicKey: &l.key.PublicKey, KeyID: "k1",
		wait: func(_ context.Context, d time.Duration) { l.waited = append(l.waited, d) },
	})
	assert.Equal(t, "POST /logout", h.Method()+" "+h.Pattern())
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, LogoutPath, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, req)
	return rec
}

func (l *logoutCase) signedIn(t *testing.T, name string) bool {
	t.Helper()
	s, err := l.c.CoreV1().Secrets("krateo-system").Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	return storage.HasCredential(s)
}

// okf-feature: sign-out
func TestLogoutEndsTheTokensOwnPerson(t *testing.T) {
	l := newLogoutCase(t, secret("alice-clientconfig", "alice"), secret("bob-clientconfig", "bob"))
	rec := l.call(t, t.Context(), l.token(t, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"ended":true}`, rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.False(t, l.signedIn(t, "alice-clientconfig"))
	assert.True(t, l.signedIn(t, "bob-clientconfig"))
	// The answer comes once valid-after has passed: one to two seconds.
	require.Len(t, l.waited, 1)
	assert.Greater(t, l.waited[0], 900*time.Millisecond)
	assert.LessOrEqual(t, l.waited[0], 2*time.Second)
}

// okf-feature: sign-out
func TestLogoutRefusals(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	l := newLogoutCase(t, secret("alice-clientconfig", "alice"))
	expired := func() string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "alice", "username": "alice", "iss": "krateo.io",
			"principal": "human", "iat": time.Now().Add(-2 * time.Hour).Unix(), "exp": time.Now().Add(-time.Hour).Unix()})
		tok.Header["kid"] = "k1"
		s, err := tok.SignedString(l.key)
		require.NoError(t, err)
		return s
	}()
	for name, tc := range map[string]struct {
		bearer, cause string
		code          int
	}{
		"no token":        {"", "MissingBearer", 401},
		"not a token":     {"x", "TokenInvalid", 401},
		"another's key":   {l.token(t, func(o *jwtutil.CreateTokenOptions) { o.PrivateKey = other }), "TokenInvalid", 401},
		"expired":         {expired, "TokenExpired", 401},
		"a service's":     {l.token(t, func(o *jwtutil.CreateTokenOptions) { o.Principal = jwtutil.PrincipalService }), "NotAPerson", 403},
		"a delegated one": {l.token(t, func(o *jwtutil.CreateTokenOptions) { o.Act = &jwtutil.Actor{Sub: "agent"} }), "NotAPerson", 403},
		"for an audience": {l.token(t, func(o *jwtutil.CreateTokenOptions) { o.Audience = []string{"replay"} }), "NotAPerson", 403},
	} {
		t.Run(name, func(t *testing.T) {
			rec := l.call(t, t.Context(), tc.bearer)
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, tc.cause, reason(t, rec))
			assert.True(t, l.signedIn(t, "alice-clientconfig"), "nothing was ended")
			assert.Equal(t, tc.code == 401, rec.Header().Get("WWW-Authenticate") != "")
		})
	}
	assert.Empty(t, l.waited)
}

// okf-feature: sign-out
func TestLogoutPartlyDoneAnswersAtOnceAndTheRepeatFinishes(t *testing.T) {
	d := secret(storage.DelegatedSecretName("alice", "agent", []string{"devs"}), "alice")
	l := newLogoutCase(t, secret("alice-clientconfig", "alice"), d)
	fail := true
	l.c.PrependReactor("delete", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return fail, nil, errors.New("away")
	})
	tok := l.token(t, nil)
	rec := l.call(t, t.Context(), tok)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, string(CauseSessionEndFailed), reason(t, rec))
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.Empty(t, l.waited, "a failure never waits")

	fail = false
	rec = l.call(t, t.Context(), tok) // its own token is older than the limit by now
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"ended":true}`, rec.Body.String())
	rec = l.call(t, t.Context(), tok)
	assert.JSONEq(t, `{"ended":false}`, rec.Body.String())
}

// A page that signs out is often closed right after: the work isn't.
func TestLogoutGoesOnWhenTheCallerIsGone(t *testing.T) {
	l := newLogoutCase(t, secret("alice-clientconfig", "alice"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// The fake client ignores contexts, so the work's own is looked at.
	r := LogoutRoute(LogoutOptions{Options: Options{Naming: storage.Naming{Exact: true}, Client: l.c, Namespace: "krateo-system"},
		PublicKey: &l.key.PublicKey, KeyID: "k1"}).(*logout)
	work, stop := r.workContext(ctx)
	defer stop()
	require.NoError(t, work.Err())
	deadline, ok := work.Deadline()
	require.True(t, ok)
	assert.LessOrEqual(t, time.Until(deadline), logoutWork)
	assert.Equal(t, http.StatusOK, l.call(t, ctx, l.token(t, nil)).Code)
	assert.False(t, l.signedIn(t, "alice-clientconfig"))
}

func TestLogoutNeverWaitsForALimitFarAhead(t *testing.T) {
	s := secret("alice-clientconfig", "alice")
	s.Annotations[endpoints.ValidAfterAnnotation] = endpoints.FormatValidAfter(time.Now().Add(50 * time.Second))
	l := newLogoutCase(t, s)
	require.Equal(t, http.StatusOK, l.call(t, t.Context(), l.token(t, nil)).Code)
	assert.Equal(t, []time.Duration{logoutWait}, l.waited)
}

// okf-feature: signing-key-rotation
func TestLogoutAcceptsATokenOfThePreviousKey(t *testing.T) {
	l := newLogoutCase(t, secret("alice-clientconfig", "alice"))
	next, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	r := LogoutRoute(LogoutOptions{PublicKey: &next.PublicKey, KeyID: "k2", PreviousKeys: []jwks.Key{{KID: "k1", Pub: &l.key.PublicKey}}}).(*logout)
	req := httptest.NewRequest(http.MethodPost, LogoutPath, nil)
	req.Header.Set("Authorization", "Bearer "+l.token(t, nil))
	who, _, err := r.owner.Person(req)
	require.NoError(t, err)
	assert.Equal(t, "alice", who.Username)
	assert.WithinDuration(t, time.Now(), who.IssuedAt, 2*time.Second)
}
