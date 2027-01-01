package usernames

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// Every name and identity carries the marker no log line may have.
const (
	moveNS     = "krateo-system"
	moveAdmin  = logtest.Marker + "-admin"
	movePerson = logtest.Marker + "-person"
	moveOld    = logtest.Marker + "-old"
	moveNew    = logtest.Marker + "-new"
	moveTicket = "OPS-" + logtest.Marker
)

var moveGroups = []string{userinfo.HumanGroup, "admins", userinfo.StepUpGroup(2)}

func moveClaim(sub string) string { return storage.EncodeClaim(storage.StrategyOIDC, "kc", sub) }

// moveCert is a client certificate issued to username, as authn stores it: a
// Secret whose certificate can't be read is nobody's.
func moveCert(username string) []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: username}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

func moveSecret(username, sub string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: username + "-clientconfig", Namespace: moveNS, ResourceVersion: "1",
		Annotations: map[string]string{storage.UsernameAnnotation: username, storage.StrategyAnnotation: "oidc", storage.ClaimAnnotation: moveClaim(sub)}},
		Data: map[string][]byte{storage.ClientKeyLabel: []byte("k"), storage.ClientCertLabel: moveCert(username)}}
}

type moveLookup struct {
	kubeconfig.NameLookup
	c *fake.Clientset
}

func (l moveLookup) Secret(ctx context.Context, name string) (*corev1.Secret, error) {
	s, err := l.c.CoreV1().Secrets(moveNS).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	return s, err
}

func (moveLookup) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (l moveLookup) SessionSecret(ctx context.Context, username string) (*corev1.Secret, error) {
	return l.Secret(ctx, storage.ClientConfigSecretName(username))
}

type moveBlocks map[string]bool

func (b moveBlocks) Blocked(_ context.Context, username string) (bool, error) {
	if b["unreadable"] {
		return false, errors.New("unreadable")
	}
	return b[username], nil
}

type moveFixture struct {
	t       *testing.T
	key     *rsa.PrivateKey
	c       *fake.Clientset
	opts    MoveOptions
	sars    []authorizationv1.SubjectAccessReviewSpec
	answer  func() (*authorizationv1.SubjectAccessReview, error)
	records []auditlog.MoveRecord
	// order is what the call asked the cluster, in order: "sar", or the verb and
	// the resource.
	order []string
}

func allowedAnswer(yes bool) func() (*authorizationv1.SubjectAccessReview, error) {
	return func() (*authorizationv1.SubjectAccessReview, error) {
		return &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: yes}}, nil
	}
}

func newMoveFixture(t *testing.T, objs ...runtime.Object) *moveFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f := &moveFixture{t: t, key: key, answer: allowedAnswer(true)}
	f.c = fake.NewClientset(append([]runtime.Object{moveSecret(moveAdmin, moveAdmin)}, objs...)...)
	f.c.PrependReactor("*", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetResource().Resource == "subjectaccessreviews" {
			f.order = append(f.order, "sar")
			f.sars = append(f.sars, a.(k8stesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview).Spec)
			sar, err := f.answer()
			if sar == nil {
				return true, nil, err
			}
			return true, sar, err
		}
		what := a.GetVerb() + " " + a.GetResource().Resource
		if g, ok := a.(k8stesting.GetAction); ok && a.GetVerb() == "get" {
			what += " " + g.GetName()
		}
		f.order = append(f.order, what)
		return false, nil, nil
	})
	f.opts = MoveOptions{
		PublicKey: &key.PublicKey, KeyID: "k", Client: f.c, Namespace: moveNS, Naming: storage.Naming{Exact: true},
		PeopleNamespace: "people", Lookup: moveLookup{c: f.c}, Blocks: moveBlocks{},
		Configured: func(_ context.Context, s storage.Strategy, issuer string) (bool, error) { return issuer == "kc", nil },
		Record:     func(_ *http.Request, r auditlog.MoveRecord) { f.records = append(f.records, r) },
	}
	return f
}

// token is the administrator's fresh step-up token, changed by change.
func (f *moveFixture) token(change func(*jwtutil.CreateTokenOptions)) string {
	f.t.Helper()
	o := jwtutil.CreateTokenOptions{Username: moveAdmin, Groups: moveGroups, Duration: 10 * time.Minute, KeyID: "k", PrivateKey: f.key,
		Principal: jwtutil.PrincipalHuman, AuthTime: time.Now().Add(-time.Minute), AuthenticationMethods: []string{"password", "otp"}}
	if change != nil {
		change(&o)
	}
	tok, err := jwtutil.CreateToken(o)
	require.NoError(f.t, err)
	return tok
}

type moveResult struct {
	code   int
	cause  string
	header http.Header
	body   string
	logs   *logtest.Buffer
	// record is the one record of the call; nil for none.
	record *auditlog.MoveRecord
}

func (f *moveFixture) do(bearer, body string) moveResult {
	f.t.Helper()
	r, err := MoveRoute(f.opts)
	require.NoError(f.t, err)
	req := httptest.NewRequest(http.MethodPost, MovePath, strings.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req, logs := logtest.Request(req)
	f.records, f.order, f.sars = nil, nil, nil
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, req)
	out := moveResult{code: rec.Code, header: rec.Header(), body: rec.Body.String(), logs: logs}
	var st struct {
		Details struct {
			Causes []struct {
				Reason string `json:"reason"`
			} `json:"causes"`
		} `json:"details"`
	}
	require.NoError(f.t, json.Unmarshal(rec.Body.Bytes(), &st), out.body)
	if len(st.Details.Causes) > 0 {
		out.cause = st.Details.Causes[0].Reason
	}
	require.LessOrEqual(f.t, len(f.records), 1, "one record for a call")
	if len(f.records) == 1 {
		out.record = &f.records[0]
	}
	logtest.NoIdentity(f.t, logs)
	return out
}

func (f *moveFixture) wrote() bool {
	for _, a := range f.order {
		if verb, _, _ := strings.Cut(a, " "); verb == "update" || verb == "create" || verb == "delete" || verb == "patch" {
			return true
		}
	}
	return false
}

func (f *moveFixture) claimOf(name string) string {
	f.t.Helper()
	s, err := f.c.CoreV1().Secrets(moveNS).Get(f.t.Context(), name, metav1.GetOptions{})
	require.NoError(f.t, err)
	return s.Annotations[storage.ClaimAnnotation]
}

// moveBodyWith is a good body with some fields replaced; nil removes one.
func moveBodyWith(change map[string]any) string {
	who := func(sub string) map[string]any {
		return map[string]any{"strategy": "oidc", "issuer": "kc", "subject": sub}
	}
	b := map[string]any{"username": movePerson, "from": who(moveOld), "to": who(moveNew), "reason": "account_recreated", "reference": moveTicket}
	for k, v := range change {
		if v == nil {
			delete(b, k)
		} else {
			b[k] = v
		}
	}
	out, _ := json.Marshal(b)
	return string(out)
}

func TestMoveRouteMovesAndRepeats(t *testing.T) {
	f := newMoveFixture(t, moveSecret(movePerson, moveOld))
	got := f.do(f.token(nil), moveBodyWith(nil))
	require.Equal(t, http.StatusOK, got.code, got.body)
	assert.JSONEq(t, `{"moved":true}`, got.body)
	assert.Equal(t, "no-store", got.header.Get("Cache-Control"))
	assert.Equal(t, moveClaim(moveNew), f.claimOf(movePerson+"-clientconfig"))

	require.NotNil(t, got.record)
	r := *got.record
	assert.WithinDuration(t, time.Now().Add(-time.Minute), r.AuthTime, 5*time.Second)
	r.AuthTime = time.Time{}
	assert.Equal(t, auditlog.MoveRecord{Caller: moveAdmin, Roles: moveGroups, Principal: jwtutil.PrincipalHuman, Methods: []string{"password", "otp"},
		Outcome: audit.OutcomeSuccess, StatusCode: http.StatusOK, Username: movePerson, HeldClaim: moveClaim(moveOld), NewClaim: moveClaim(moveNew),
		Reason: "account_recreated", Reference: moveTicket, Counted: true, Removed: 1}, r)

	got = f.do(f.token(nil), moveBodyWith(nil))
	require.Equal(t, http.StatusOK, got.code, got.body)
	assert.JSONEq(t, `{"moved":false}`, got.body)
	assert.True(t, got.record.NoChange)
	assert.Empty(t, got.record.HeldClaim, "who held it isn't known any more, and what was typed is no evidence")
}

// The right is asked for the caller as Kubernetes would see them, on the object
// of the person named in the request.
func TestMoveRouteAsksForTheRight(t *testing.T) {
	f := newMoveFixture(t, moveSecret(movePerson, moveOld))
	require.Equal(t, http.StatusOK, f.do(f.token(nil), moveBodyWith(nil)).code)
	require.Len(t, f.sars, 1)
	assert.Equal(t, authorizationv1.SubjectAccessReviewSpec{User: moveAdmin, Groups: append(append([]string{}, moveGroups...), "system:authenticated"),
		ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: "people", Verb: "move", Group: "person.authn.krateo.io", Version: "v1alpha1",
			Resource: "people", Name: people.Name(movePerson)}}, f.sars[0])
}

// Without the right a caller learns nothing: the answer is the same whether the
// name exists or not, and nothing about it was looked up. A dry run too.
func TestMoveRouteWithoutTheRightLooksNothingUp(t *testing.T) {
	for name, tc := range map[string]struct {
		answer func() (*authorizationv1.SubjectAccessReview, error)
		code   int
		cause  string
		why    auditlog.MoveDenial
	}{
		"no": {allowedAnswer(false), http.StatusForbidden, "MoveNotAllowed", auditlog.MoveNotAllowed},
		"no, and an evaluation error": {func() (*authorizationv1.SubjectAccessReview, error) {
			return &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{EvaluationError: "role not found"}}, nil
		}, http.StatusForbidden, "MoveNotAllowed", auditlog.MoveNotAllowed},
		"denied": {func() (*authorizationv1.SubjectAccessReview, error) {
			return &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: true, Denied: true}}, nil
		}, http.StatusForbidden, "MoveNotAllowed", auditlog.MoveNotAllowed},
		"an error": {func() (*authorizationv1.SubjectAccessReview, error) { return nil, errors.New("down") }, http.StatusServiceUnavailable, "UsernameMoveFailed", ""},
	} {
		for _, dryRun := range []bool{false, true} {
			t.Run(fmt.Sprint(name, dryRun), func(t *testing.T) {
				var answers []string
				for _, objs := range [][]runtime.Object{nil, {moveSecret(movePerson, moveOld)}} {
					f := newMoveFixture(t, objs...)
					f.answer = tc.answer
					got := f.do(f.token(nil), moveBodyWith(map[string]any{"dryRun": dryRun}))
					assert.Equal(t, tc.code, got.code)
					assert.Equal(t, tc.cause, got.cause)
					assert.Equal(t, tc.why, got.record.Why)
					assert.Empty(t, got.record.HeldClaim)
					assert.Equal(t, dryRun, got.record.DryRun)
					assert.False(t, got.record.DryRunUnknown)
					assert.False(t, f.wrote())
					for _, a := range f.order {
						assert.True(t, a == "sar" || strings.Contains(a, moveAdmin), "looked up: %s", a)
					}
					answers = append(answers, got.body)
				}
				assert.Equal(t, answers[0], answers[1])
			})
		}
	}
}

// Only a person's own fresh step-up token, checked before anything is asked.
func TestMoveRouteCaller(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	type change = func(*jwtutil.CreateTokenOptions)
	for name, tc := range map[string]struct {
		change change
		code   int
		cause  string
		why    auditlog.MoveDenial
	}{
		"an ordinary sign-in": {func(o *jwtutil.CreateTokenOptions) { o.Groups = []string{userinfo.HumanGroup, "admins"} }, 403, "stepup_missing", auditlog.MoveStepUpMissing},
		"no auth_time": {func(o *jwtutil.CreateTokenOptions) { o.AuthTime, o.AuthenticationMethods = time.Time{}, nil }, 403, "stepup_missing",
			auditlog.MoveStepUpMissing},
		"too old":              {func(o *jwtutil.CreateTokenOptions) { o.AuthTime = time.Now().Add(-6 * time.Minute) }, 403, "stepup_stale", auditlog.MoveStepUpStale},
		"a service":            {func(o *jwtutil.CreateTokenOptions) { o.Principal = jwtutil.PrincipalService }, 403, "stepup_missing", auditlog.MoveStepUpMissing},
		"delegated":            {func(o *jwtutil.CreateTokenOptions) { o.Act = &jwtutil.Actor{Sub: "agent"} }, 403, "stepup_missing", auditlog.MoveStepUpMissing},
		"for an audience":      {func(o *jwtutil.CreateTokenOptions) { o.Audience = []string{"other"} }, 403, "stepup_missing", auditlog.MoveStepUpMissing},
		"signed by a stranger": {func(o *jwtutil.CreateTokenOptions) { o.PrivateKey = other }, 401, "token_invalid", auditlog.MoveTokenInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			f := newMoveFixture(t, moveSecret(movePerson, moveOld))
			got := f.do(f.token(tc.change), moveBodyWith(map[string]any{"dryRun": true}))
			assert.Equal(t, tc.code, got.code)
			assert.Equal(t, tc.cause, got.cause)
			assert.Empty(t, f.order, "nothing was asked")
			require.NotNil(t, got.record)
			if tc.code == http.StatusUnauthorized {
				assert.Equal(t, auditlog.MoveRecord{Outcome: audit.OutcomeDenied, Why: tc.why}, *got.record, "nobody is known, and nothing they say is on the record")
				assert.NotEmpty(t, got.header.Get("WWW-Authenticate"))
				return
			}
			assert.Equal(t, tc.why, got.record.Why)
			assert.Equal(t, audit.OutcomeDenied, got.record.Outcome)
			assert.Equal(t, movePerson, got.record.Username)
			assert.True(t, got.record.DryRun)
			assert.False(t, got.record.DryRunUnknown)
		})
	}
	f := newMoveFixture(t)
	expired := jwt.NewWithClaims(jwt.SigningMethodRS256, jwtutil.KrateoClaims{UserInfo: jwtutil.UserInfo{Username: moveAdmin, Groups: moveGroups, Principal: jwtutil.PrincipalHuman},
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour)), IssuedAt: jwt.NewNumericDate(time.Now().Add(-2 * time.Hour))}})
	expired.Header["kid"] = "k"
	old, err := expired.SignedString(f.key)
	require.NoError(t, err)
	got := f.do(old, moveBodyWith(nil))
	assert.Equal(t, "token_invalid", got.cause)
	assert.Equal(t, auditlog.MoveRecord{Outcome: audit.OutcomeDenied, Why: auditlog.MoveTokenExpired}, *got.record)

	got = f.do("", moveBodyWith(nil))
	assert.Equal(t, "token_missing", got.cause)
	assert.Nil(t, got.record)
	// What is wrong with the body is said only to somebody with a fresh step-up.
	got = f.do(f.token(func(o *jwtutil.CreateTokenOptions) { o.Groups = []string{userinfo.HumanGroup} }), "x")
	assert.Equal(t, "stepup_missing", got.cause)
	assert.True(t, got.record.DryRunUnknown)

	// A step-up later than now proves no age.
	f = newMoveFixture(t, moveSecret(movePerson, moveOld))
	f.opts.Now = func() time.Time { return time.Now().Add(-5 * time.Minute) }
	got = f.do(f.token(nil), moveBodyWith(nil))
	assert.Equal(t, "stepup_missing", got.cause)
	assert.Empty(t, f.order)
}

// An administrator whose sign-in was ended, or who is blocked, moves nobody.
func TestMoveRouteCallerWhoseSignInEnded(t *testing.T) {
	ended := newMoveFixture(t, moveSecret(movePerson, moveOld))
	admin := moveSecret(moveAdmin, moveAdmin)
	admin.Annotations[endpoints.ValidAfterAnnotation] = endpoints.FormatValidAfter(time.Now().Add(time.Minute))
	require.NoError(t, ended.c.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), admin, moveNS))
	dry := moveBodyWith(map[string]any{"dryRun": true})
	got := ended.do(ended.token(nil), dry)
	assert.True(t, got.record.DryRun)
	assert.Equal(t, http.StatusUnauthorized, got.code)
	assert.Equal(t, "SessionEnded", got.cause)
	assert.Equal(t, auditlog.MoveCallerEnded, got.record.Why)
	assert.Empty(t, ended.sars)

	blocked := newMoveFixture(t, moveSecret(movePerson, moveOld))
	blocked.opts.Blocks = moveBlocks{moveAdmin: true}
	got = blocked.do(blocked.token(nil), dry)
	assert.True(t, got.record.DryRun)
	assert.Equal(t, http.StatusForbidden, got.code)
	assert.Equal(t, "AccountBlocked", got.cause)
	assert.Equal(t, auditlog.MoveCallerBlocked, got.record.Why)
	assert.Empty(t, blocked.sars)

	unreadable := newMoveFixture(t, moveSecret(movePerson, moveOld))
	unreadable.opts.Blocks = moveBlocks{"unreadable": true}
	got = unreadable.do(unreadable.token(nil), moveBodyWith(nil))
	assert.Equal(t, http.StatusServiceUnavailable, got.code)
	assert.Equal(t, "UsernameMoveFailed", got.cause)
	assert.NotEmpty(t, got.header.Get("Retry-After"))
	assert.Equal(t, audit.OutcomeFailure, got.record.Outcome)
}

func TestMoveRouteRequest(t *testing.T) {
	who := func(strategy, issuer, sub string) map[string]any {
		return map[string]any{"strategy": strategy, "issuer": issuer, "subject": sub}
	}
	long := strings.Repeat("x", 1025)
	for name, body := range map[string]string{
		"not JSON":                "x" + logtest.Marker,
		"no body":                 "",
		"two objects":             moveBodyWith(nil) + "{}",
		"a field it doesn't know": moveBodyWith(map[string]any{"note": "a sentence about " + logtest.Marker}),
		"too large":               moveBodyWith(nil) + strings.Repeat(" ", 9<<10),
		"dryRun null":             strings.Replace(moveBodyWith(map[string]any{"dryRun": true}), `"dryRun":true`, `"dryRun":null`, 1),
		"dryRun as a text":        moveBodyWith(map[string]any{"dryRun": "true"}),
		"a zero width username":   moveBodyWith(map[string]any{"username": "jane\u200bdoe"}),
		"a turned username":       moveBodyWith(map[string]any{"username": "jane\u202edoe"}),
		"a zero width subject":    moveBodyWith(map[string]any{"to": who("oidc", "kc", "x\u200b")}),
		"a turned issuer":         moveBodyWith(map[string]any{"from": who("oidc", "\u2066kc", "x")}),
		"a blank after a subject": moveBodyWith(map[string]any{"to": who("oidc", "kc", "x ")}),
		"a blank before one":      moveBodyWith(map[string]any{"from": who("oidc", "kc", " x")}),
		"no username":             moveBodyWith(map[string]any{"username": nil}),
		"an empty username":       moveBodyWith(map[string]any{"username": ""}),
		"a username with a blank": moveBodyWith(map[string]any{"username": "a b"}),
		"a username of two lines": moveBodyWith(map[string]any{"username": "a\nb"}),
		"a long username":         moveBodyWith(map[string]any{"username": strings.Repeat("a", 254)}),
		"no reason":               moveBodyWith(map[string]any{"reason": nil}),
		"an empty reason":         moveBodyWith(map[string]any{"reason": ""}),
		"a sentence for a reason": moveBodyWith(map[string]any{"reason": "the account of " + logtest.Marker + " was deleted"}),
		"a reason in capitals":    moveBodyWith(map[string]any{"reason": "Other"}),
		"an empty reference":      moveBodyWith(map[string]any{"reference": ""}),
		"a reference with blanks": moveBodyWith(map[string]any{"reference": "OPS 1"}),
		"an address for one":      moveBodyWith(map[string]any{"reference": logtest.Email}),
		"a reference of lines":    moveBodyWith(map[string]any{"reference": "OPS-1\n"}),
		"a long reference":        moveBodyWith(map[string]any{"reference": strings.Repeat("a", 65)}),
		"no from":                 moveBodyWith(map[string]any{"from": nil}),
		"no to":                   moveBodyWith(map[string]any{"to": nil}),
		"half an identity":        moveBodyWith(map[string]any{"to": map[string]any{"strategy": "oidc", "issuer": "kc"}}),
		"a long subject":          moveBodyWith(map[string]any{"to": who("oidc", "kc", long)}),
		"to a local account":      moveBodyWith(map[string]any{"to": who("basic", "kc", "x")}),
		"to a service":            moveBodyWith(map[string]any{"to": who("serviceaccount", "kc", "x")}),
		"from a service":          moveBodyWith(map[string]any{"from": who("serviceaccount", "kc", "x")}),
		"from and to the same":    moveBodyWith(map[string]any{"from": who("oidc", "kc", moveNew)}),
	} {
		t.Run(name, func(t *testing.T) {
			f := newMoveFixture(t, moveSecret(movePerson, moveOld))
			got := f.do(f.token(nil), body)
			assert.Equal(t, http.StatusBadRequest, got.code)
			assert.Equal(t, "invalid_request", got.cause)
			assert.NotContains(t, got.body, logtest.Marker, "the answer doesn't repeat the body")
			assert.Empty(t, f.order, "nothing was asked")
			require.NotNil(t, got.record)
			assert.Equal(t, auditlog.MoveInvalidRequest, got.record.Why)
			assert.Contains(t, []string{"", "account_recreated"}, got.record.Reason, "never what was typed")
			assert.Contains(t, []string{"", moveTicket}, got.record.Reference)
			assert.Contains(t, []string{"", movePerson}, got.record.Username)
			assert.Empty(t, got.record.NewClaim)
			assert.Empty(t, got.record.HeldClaim)
		})
	}
	for _, reason := range []string{"account_recreated", "provider_changed", "other"} {
		f := newMoveFixture(t, moveSecret(movePerson, moveOld))
		got := f.do(f.token(nil), moveBodyWith(map[string]any{"reason": reason, "reference": nil}))
		assert.Equal(t, http.StatusOK, got.code, reason)
		assert.Equal(t, reason, got.record.Reason)
		assert.Empty(t, got.record.Reference)
	}
}

func TestMoveRouteRefusals(t *testing.T) {
	who := func(issuer, sub string) map[string]any {
		return map[string]any{"strategy": "oidc", "issuer": issuer, "subject": sub}
	}
	blocked := moveSecret(movePerson, moveOld)
	blocked.Annotations[storage.BlockedAnnotation] = "2026-12-31T10:00:00Z"
	unassigned := moveSecret("somebody", "x")
	delete(unassigned.Annotations, storage.ClaimAnnotation)
	person := moveSecret(movePerson, moveOld)
	unknown := moveSecret(movePerson, moveOld)
	delete(unknown.Annotations, storage.ClaimAnnotation)

	for name, tc := range map[string]struct {
		body  map[string]any
		objs  []runtime.Object
		code  int
		cause string
		why   auditlog.MoveDenial
		held  string // the identity on the record: what authn holds
		to    bool   // the new identity is on the record
	}{
		"the caller's own name":                             {map[string]any{"username": moveAdmin, "from": who("kc", moveAdmin)}, []runtime.Object{person}, 403, "MoveOwnAccount", auditlog.MoveOwnAccount, "", false},
		"the caller's own name, between two other accounts": {map[string]any{"username": moveAdmin}, []runtime.Object{person}, 403, "MoveOwnAccount", auditlog.MoveOwnAccount, "", false},
		"to the caller":                                     {map[string]any{"to": who("kc", moveAdmin)}, []runtime.Object{person}, 403, "MoveOwnAccount", auditlog.MoveOwnAccount, "", false},
		"an issuer nobody signs in from": {map[string]any{"to": who("gone", moveNew)}, []runtime.Object{person}, 409, "MoveToNotConfigured",
			auditlog.MoveToNotConfigured, "", false},
		"the new account has a name": {nil, []runtime.Object{person, moveSecret("second-username", moveNew)}, 409, "MoveToHasName", auditlog.MoveToHasName, moveClaim(moveOld), true},
		"that can't be told":         {nil, []runtime.Object{person, unassigned}, 409, "MoveLookupIncomplete", auditlog.MoveLookupIncomplete, moveClaim(moveOld), true},
		"another holder":             {nil, []runtime.Object{moveSecret(movePerson, "x-third")}, 409, "MoveFromMismatch", auditlog.MoveFromMismatch, moveClaim("x-third"), true},
		"nobody holds it":            {nil, nil, 409, "MoveNotHeld", auditlog.MoveNotHeld, "", true},
		"no identity on the Secret":  {nil, []runtime.Object{unknown}, 409, "MoveFromMismatch", auditlog.MoveFromMismatch, "", true},
		"blocked":                    {nil, []runtime.Object{blocked}, 409, "MoveUserBlocked", auditlog.MoveUserBlocked, moveClaim(moveOld), true},
		"a system name":              {map[string]any{"username": "system:masters"}, nil, 409, "NotAPerson", auditlog.MoveNotAPerson, "", true},
		"a reserved name":            {map[string]any{"username": "admin"}, nil, 409, "NameReserved", auditlog.MoveNameReserved, "", true},
		"a name in another form":     {map[string]any{"username": "Some_One"}, nil, 422, "NameInvalid", auditlog.MoveNameNotIssued, "", true},
	} {
		for _, dryRun := range []bool{false, true} {
			t.Run(fmt.Sprint(name, dryRun), func(t *testing.T) {
				f := newMoveFixture(t, tc.objs...)
				body := map[string]any{"dryRun": dryRun}
				for k, v := range tc.body {
					body[k] = v
				}
				got := f.do(f.token(nil), moveBodyWith(body))
				assert.Equal(t, tc.code, got.code, got.body)
				assert.Equal(t, tc.cause, got.cause)
				assert.False(t, f.wrote(), "%v", f.order)
				assert.NotContains(t, got.body, logtest.Marker)
				require.NotNil(t, got.record)
				assert.Equal(t, audit.OutcomeDenied, got.record.Outcome)
				assert.Equal(t, tc.why, got.record.Why)
				assert.Equal(t, dryRun, got.record.DryRun)
				assert.False(t, got.record.DryRunUnknown)
				assert.Equal(t, tc.held, got.record.HeldClaim)
				assert.Equal(t, tc.to, got.record.NewClaim != "")
			})
		}
	}
}

// What can't be read or written is 503 and says to repeat.
func TestMoveRouteFailures(t *testing.T) {
	for name, tune := range map[string]func(*moveFixture){
		"the issuers can't be read": func(f *moveFixture) {
			f.opts.Configured = func(context.Context, storage.Strategy, string) (bool, error) { return true, errors.New("down") }
		},
		"the names can't be read": func(f *moveFixture) {
			f.c.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("down") })
		},
		"the write fails": func(f *moveFixture) {
			f.c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("down") })
		},
		"the caller's identity isn't recorded": func(f *moveFixture) {
			require.NoError(f.t, f.c.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("secrets"), moveNS, moveAdmin+"-clientconfig"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newMoveFixture(t, moveSecret(movePerson, moveOld))
			tune(f)
			got := f.do(f.token(nil), moveBodyWith(nil))
			assert.Equal(t, http.StatusServiceUnavailable, got.code)
			assert.Equal(t, "UsernameMoveFailed", got.cause)
			assert.NotEmpty(t, got.header.Get("Retry-After"))
			assert.Equal(t, audit.OutcomeFailure, got.record.Outcome)
			assert.Empty(t, got.record.Why)
			assert.Equal(t, moveClaim(moveOld), f.claimOf(movePerson+"-clientconfig"))
		})
	}
}

// The caller who goes away doesn't stop a move half-way: the work has a context
// of its own.
func TestMoveRouteGoesOnWithoutTheCaller(t *testing.T) {
	f := newMoveFixture(t, moveSecret(movePerson, moveOld))
	ctx, gone := context.WithCancel(t.Context())
	defer gone()
	f.answer = func() (*authorizationv1.SubjectAccessReview, error) {
		gone()
		return allowedAnswer(true)()
	}
	asked := false
	f.opts.Configured = func(work context.Context, _ storage.Strategy, _ string) (bool, error) {
		asked = true
		_, bounded := work.Deadline()
		assert.True(t, bounded, "and an end")
		return true, work.Err()
	}
	r, err := MoveRoute(f.opts)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, MovePath, strings.NewReader(moveBodyWith(nil))).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+f.token(nil))
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, req)
	require.Error(t, ctx.Err(), "control: the caller is gone")
	assert.True(t, asked)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, moveClaim(moveNew), f.claimOf(movePerson+"-clientconfig"))
	assert.Len(t, f.records, 1)
}

func TestMoveRouteDryRun(t *testing.T) {
	objs := []runtime.Object{moveSecret(movePerson, moveOld)}
	for i := range 120 {
		objs = append(objs, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: fmt.Sprintf("b-%03d", i)},
			Subjects: []rbacv1.Subject{{Kind: "User", Name: movePerson}}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}})
	}
	f := newMoveFixture(t, objs...)
	got := f.do(f.token(nil), moveBodyWith(map[string]any{"dryRun": true}))
	require.Equal(t, http.StatusOK, got.code, got.body)
	var p MovePreview
	require.NoError(t, json.Unmarshal([]byte(got.body), &p))
	assert.False(t, p.Moved)
	assert.True(t, p.DryRun)
	assert.True(t, p.SignInOpen)
	assert.False(t, p.Blocked)
	assert.Equal(t, 120, p.Bindings.Count)
	assert.Len(t, p.Bindings.Items, 100)
	assert.Equal(t, kubeconfig.Binding{Kind: "RoleBinding", Namespace: "team", Name: "b-000", Role: "ClusterRole/edit"}, p.Bindings.Items[0])
	for _, want := range []string{"the same person", "sign in with this same username", "until it expires"} {
		assert.Contains(t, strings.Join(p.Notes, " "), want)
	}
	assert.False(t, f.wrote(), "%v", f.order)
	assert.Equal(t, moveClaim(moveOld), f.claimOf(movePerson+"-clientconfig"))
	assert.Equal(t, audit.OutcomeSuccess, got.record.Outcome)
	assert.True(t, got.record.DryRun)
	assert.Empty(t, got.record.Why)
	assert.False(t, got.record.NoChange)
	assert.Equal(t, moveClaim(moveOld), got.record.HeldClaim)
	assert.Equal(t, moveClaim(moveNew), got.record.NewClaim)

	f.c.PrependReactor("list", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("down") })
	got = f.do(f.token(nil), moveBodyWith(map[string]any{"dryRun": true}))
	assert.Equal(t, http.StatusServiceUnavailable, got.code, "never a list that looks empty")
}

func TestMoveRouteNeedsItsParts(t *testing.T) {
	for name, change := range map[string]func(*MoveOptions){
		"no key":        func(o *MoveOptions) { o.PublicKey = nil },
		"no client":     func(o *MoveOptions) { o.Client = nil },
		"no record":     func(o *MoveOptions) { o.Record = nil },
		"no issuers":    func(o *MoveOptions) { o.Configured = nil },
		"no lookup":     func(o *MoveOptions) { o.Lookup = nil },
		"a long maxAge": func(o *MoveOptions) { o.StepUpMaxAge = 2 * time.Hour },
		"a negative":    func(o *MoveOptions) { o.StepUpMaxAge = -time.Second },
	} {
		f := newMoveFixture(t)
		change(&f.opts)
		_, err := MoveRoute(f.opts)
		assert.Error(t, err, name)
	}
}

// Once the body says whether it is a dry run, the record does too, whatever else
// is wrong with the body. Only where nothing says it, it is unknown.
func TestMoveRouteRecordsWhetherABadRequestWasADryRun(t *testing.T) {
	for body, want := range map[string]struct{ dryRun, unknown bool }{
		`{"dryRun":true}`:                      {dryRun: true},
		`{"dryRun":false}`:                     {},
		`{"username":"a"}`:                     {},
		`{"DryRun":true}`:                      {dryRun: true},
		`{"dryRun":true,"note":"x"}`:           {dryRun: true},
		`{"dryRun":true,"reason":5}`:           {dryRun: true},
		`{"dryRun":false,"from":"x"}`:          {},
		`{"dryRun":null}`:                      {unknown: true},
		`{"dryRun":"true"}`:                    {unknown: true},
		`{"dryRun":true,"DRYRUN":false,"x":1}`: {unknown: true},
		`null`:                                 {unknown: true},
		`[]`:                                   {unknown: true},
		`{"dryRun":true`:                       {unknown: true},
		``:                                     {unknown: true},
	} {
		f := newMoveFixture(t, moveSecret(movePerson, moveOld))
		got := f.do(f.token(nil), body)
		assert.Equal(t, "invalid_request", got.cause, body)
		assert.Equal(t, want.dryRun, got.record.DryRun, body)
		assert.Equal(t, want.unknown, got.record.DryRunUnknown, body)
	}
}

// Another username of the new account that appears while the move writes, as from
// a second move at the same time: the answer says it, and the record that the move
// was made.
func TestMoveRouteSaysWhenTheNewAccountGotTwoNames(t *testing.T) {
	arrive := func(f *moveFixture, sec *corev1.Secret) {
		done := false
		f.c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
			if !done {
				done = true
				require.NoError(f.t, f.c.Tracker().Add(sec))
			}
			return false, nil, nil
		})
	}
	f := newMoveFixture(t, moveSecret(movePerson, moveOld))
	arrive(f, moveSecret("second-username", moveNew))
	got := f.do(f.token(nil), moveBodyWith(nil))
	require.Equal(t, http.StatusOK, got.code, got.body)
	var a MoveResponse
	require.NoError(t, json.Unmarshal([]byte(got.body), &a))
	assert.Equal(t, MoveResponse{Moved: true, OtherName: true, Note: noteOtherName}, a)
	assert.NotContains(t, got.body, "second-username", "which one isn't said: the right is on one username")
	assert.Equal(t, audit.OutcomeSuccess, got.record.Outcome)
	assert.Equal(t, 1, got.record.Removed)
	assert.Contains(t, got.logs.String(), "has another username too")
	assert.Equal(t, "MoveToHasName", f.do(f.token(nil), moveBodyWith(nil)).cause, "and so does a repeat")

	f = newMoveFixture(t, moveSecret(movePerson, moveOld))
	unassigned := moveSecret("second-username", "x")
	delete(unassigned.Annotations, storage.ClaimAnnotation)
	arrive(f, unassigned)
	got = f.do(f.token(nil), moveBodyWith(nil))
	a = MoveResponse{}
	require.NoError(t, json.Unmarshal([]byte(got.body), &a))
	assert.Equal(t, MoveResponse{Moved: true, Note: noteNamesUnknown}, a)

	// The names can't be read after the writes: a failure to repeat, and the
	// repeat finds nothing left to do.
	f = newMoveFixture(t, moveSecret(movePerson, moveOld))
	wrote, down := false, true
	f.c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { wrote = true; return false, nil, nil })
	lists := 0
	f.c.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if !wrote || !down {
			return false, nil, nil
		}
		lists++
		return lists > 1, nil, errors.New("down") // the first is the delegated ones'
	})
	got = f.do(f.token(nil), moveBodyWith(nil))
	assert.Equal(t, http.StatusServiceUnavailable, got.code)
	assert.Equal(t, audit.OutcomeFailure, got.record.Outcome)
	assert.True(t, got.record.Counted)
	assert.Equal(t, 1, got.record.Removed)
	down = false
	got = f.do(f.token(nil), moveBodyWith(nil))
	assert.JSONEq(t, `{"moved":false}`, got.body)
}

// One line before the first write: with no line after it, the call never got to its
// record. A dry run and a refusal have none.
func TestMoveRouteLogsThatItStarts(t *testing.T) {
	const starts = "username move starts"
	f := newMoveFixture(t, moveSecret(movePerson, moveOld))
	assert.NotContains(t, f.do(f.token(nil), moveBodyWith(map[string]any{"dryRun": true})).logs.String(), starts)
	var before string
	req := httptest.NewRequest(http.MethodPost, MovePath, strings.NewReader(moveBodyWith(nil)))
	req.Header.Set("Authorization", "Bearer "+f.token(nil))
	req, logs := logtest.Request(req)
	f.c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		before = logs.String()
		return false, nil, nil
	})
	r, err := MoveRoute(f.opts)
	require.NoError(t, err)
	r.Handler().ServeHTTP(httptest.NewRecorder(), req)
	assert.Contains(t, before, starts, "before the first write")
	logtest.NoIdentity(t, logs)
}

// From every way a person signs in, to every one with an identity source, with
// either naming and without a namespace for the people.
func TestMoveRouteStrategiesAndNaming(t *testing.T) {
	const dotted = logtest.Marker + ".person"
	who := func(strategy, sub string) map[string]any {
		return map[string]any{"strategy": strategy, "issuer": "kc", "subject": sub}
	}
	for _, tc := range []struct{ from, to string }{{"basic", "oidc"}, {"ldap", "oidc"}, {"oauth", "oidc"}, {"oidc", "ldap"}, {"oidc", "oauth"}, {"ldap", "oauth"}} {
		for _, exact := range []bool{true, false} {
			t.Run(fmt.Sprint(tc.from, " to ", tc.to, " exact ", exact), func(t *testing.T) {
				naming := storage.Naming{Exact: exact}
				held := moveSecret(dotted, moveOld)
				held.Name = storage.ClientConfigSecretName(dotted)
				require.NotEqual(t, dotted+"-clientconfig", held.Name, "control: the legacy name is another one")
				held.Annotations[storage.StrategyAnnotation] = tc.from
				held.Annotations[storage.ClaimAnnotation] = storage.EncodeClaim(storage.Strategy(tc.from), "kc", moveOld)
				if !exact {
					delete(held.Annotations, storage.UsernameAnnotation) // only the certificate says whose it is
				}
				f := newMoveFixture(t, held)
				f.opts.Naming, f.opts.People, f.opts.PeopleNamespace = naming, nil, ""
				got := f.do(f.token(nil), moveBodyWith(map[string]any{"username": dotted, "from": who(tc.from, moveOld), "to": who(tc.to, moveNew)}))
				require.Equal(t, http.StatusOK, got.code, got.body)
				assert.JSONEq(t, `{"moved":true}`, got.body)
				assert.Equal(t, storage.EncodeClaim(storage.Strategy(tc.to), "kc", moveNew), f.claimOf(held.Name))
				require.Len(t, f.sars, 1)
				assert.Empty(t, f.sars[0].ResourceAttributes.Namespace, "asked for every namespace")
				assert.Equal(t, people.Name(dotted), f.sars[0].ResourceAttributes.Name)
			})
		}
	}
}
