package sessions

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/people/peopletest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

const caller = "system:serviceaccount:krateo-system:identity-lifecycle-controller"

var t0 = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func mapping(spec string) string {
	return `{"apiVersion":"serviceaccount.authn.krateo.io/v1alpha1","kind":"ServiceAccountList","items":[` +
		`{"metadata":{"name":"identity-lifecycle-controller","namespace":"krateo-system"},"spec":{` +
		`"serviceAccountRef":{"namespace":"krateo-system","name":"identity-lifecycle-controller"}` + spec + `}}]}`
}

func apiserver(t *testing.T, spec string) *rest.Config {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	review := `{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","status":{"authenticated":true,"audiences":["authn"],"user":{"username":"` + caller + `"}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/apis/authentication.k8s.io/v1/tokenreviews":
			_, _ = w.Write([]byte(review))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/serviceaccount.authn.krateo.io/v1alpha1/namespaces/krateo-system/serviceaccounts"):
			_, _ = w.Write([]byte(mapping(spec)))
		default:
			t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}}
}

func secret(name, user string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "krateo-system", ResourceVersion: "1",
		Annotations: map[string]string{
			storage.UsernameAnnotation: user, storage.StrategyAnnotation: "oidc",
			storage.ClaimAnnotation: storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-"+user),
		}},
		Data: map[string][]byte{storage.ClientKeyLabel: []byte("k")}}
}

type memStore struct{ objs map[string]*people.Person }

func (m *memStore) Get(_ context.Context, u string) (*people.Person, error) { return m.objs[u], nil }
func (m *memStore) Upsert(_ context.Context, u string, apply func(*people.Person) *people.Person) error {
	if n := apply(m.objs[u]); n != nil {
		n.Username = u
		m.objs[u] = n
	}
	return nil
}
func (m *memStore) DeleteReserved(context.Context, string, string) (bool, error) { return false, nil }
func (m *memStore) List(context.Context) ([]people.Person, error)                { return nil, nil }

func call(t *testing.T, spec string, c *fake.Clientset, st people.Store, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return callWith(t, spec, c, st, nil, path, body)
}

func callWith(t *testing.T, spec string, c *fake.Clientset, st people.Store, list *people.BlockedList, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	opts := Options{Audience: "authn", Naming: storage.Naming{Exact: true}, Client: c, Namespace: "krateo-system", Now: func() time.Time { return t0 }, BlockedList: list}
	if st != nil {
		opts.People = st
	}
	rc := apiserver(t, spec)
	var h http.HandlerFunc
	if path == EndPath {
		h = EndRoute(rc, opts).Handler()
	} else {
		h = UnblockRoute(rc, opts).Handler()
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer sa-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func reason(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var b map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &b), rec.Body.String())
	d, _ := b["details"].(map[string]any)
	cs, _ := d["causes"].([]any)
	require.NotEmpty(t, cs, rec.Body.String())
	r, _ := cs[0].(map[string]any)["reason"].(string)
	return r
}

const optedIn = `,"sessionEnd":{"allowed":true}`

// okf-feature: end-and-block
func TestOnlyAMappedCallerThatOptedInMayEnd(t *testing.T) {
	c := fake.NewSimpleClientset(secret("alice-clientconfig", "alice"))
	rec := call(t, "", c, nil, EndPath, `{"username":"alice","block":false}`)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, string(CauseSessionEndNotAllowed), reason(t, rec))
	rec = call(t, `,"sessionEnd":{"allowed":false}`, c, nil, UnblockPath, `{"username":"alice"}`)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	got, _ := c.CoreV1().Secrets("krateo-system").Get(context.Background(), "alice-clientconfig", metav1.GetOptions{})
	assert.True(t, storage.HasCredential(got), "nothing written")
}

// okf-feature: end-and-block
func TestEndAnswersEndedBlockedHeld(t *testing.T) {
	c := fake.NewSimpleClientset(secret("alice-clientconfig", "alice"))
	st := &memStore{objs: map[string]*people.Person{}}
	rec := call(t, optedIn, c, st, EndPath, `{"username":"alice","block":true,"cause":{"group":"identity.krateo.io","version":"v1alpha1","resource":"userlifecycles","name":"alice","uid":"u-1","generation":3}}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.JSONEq(t, `{"ended":true,"blocked":true,"held":false,"alreadyBlocked":false}`, rec.Body.String())
	assert.Equal(t, people.Blocked, st.objs["alice"].State)
	rec = call(t, optedIn, c, st, EndPath, `{"username":"alice","block":true}`)
	assert.JSONEq(t, `{"ended":true,"blocked":true,"held":false,"alreadyBlocked":true}`, rec.Body.String())

	rec = call(t, optedIn, c, st, UnblockPath, `{"username":"alice"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"changed":true}`, rec.Body.String())
	assert.Equal(t, people.Active, st.objs["alice"].State)
}

// With "refuse", a list that can't be written is 503 (repeat), and a full one
// is 507 (a repeat doesn't help). Either way the person is blocked.
func TestAFailedListIsAnswered(t *testing.T) {
	for name, tc := range map[string]struct {
		api   *peopletest.ListAPI
		code  int
		cause string
	}{
		"not written": {&peopletest.ListAPI{Fail: map[string]error{"create": errors.New("boom")}}, http.StatusServiceUnavailable, string(CauseSessionEndFailed)},
		"full":        {fullList(), http.StatusInsufficientStorage, string(CauseBlockedListFull)},
	} {
		t.Run(name, func(t *testing.T) {
			c := fake.NewSimpleClientset(secret("alice-clientconfig", "alice"))
			st := &memStore{objs: map[string]*people.Person{}}
			list := people.NewBlockedList(people.ListRefuse, tc.api.Client(), "people", st, zerolog.Nop())
			rec := callWith(t, optedIn, c, st, list, EndPath, `{"username":"alice","block":true}`)
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, tc.cause, reason(t, rec))
			assert.NotContains(t, rec.Body.String(), "alice")
			assert.Equal(t, people.Blocked, st.objs["alice"].State)
			got, _ := c.CoreV1().Secrets("krateo-system").Get(context.Background(), "alice-clientconfig", metav1.GetOptions{})
			assert.False(t, storage.HasCredential(got), "the sign-in is ended all the same")
		})
	}
}

func fullList() *peopletest.ListAPI {
	api := &peopletest.ListAPI{}
	api.Set(map[string]string{strings.Repeat("x", 1<<20): "2026-12-23T10:00:00Z"})
	return api
}

func TestRequestRefusals(t *testing.T) {
	c := fake.NewSimpleClientset(secret("alice-clientconfig", "alice"))
	for name, tc := range map[string]struct {
		path, body, cause string
		code              int
	}{
		"no body fields":         {EndPath, `{}`, string(CauseMissingUsername), 400},
		"block required":         {EndPath, `{"username":"alice"}`, string(CauseMissingBlock), 400},
		"unknown field":          {EndPath, `{"username":"alice","block":false,"x":1}`, "InvalidRequestBody", 400},
		"before not a time":      {EndPath, `{"username":"alice","block":false,"before":"yesterday"}`, "InvalidRequestBody", 400},
		"before too far":         {EndPath, `{"username":"alice","block":false,"claimant":{"strategy":"oidc","issuer":"idp","subject":"sub-alice"},"before":"2026-12-23T10:05:00Z"}`, string(CauseBeforeTooFar), 400},
		"claimant incomplete":    {EndPath, `{"username":"alice","block":false,"claimant":{"strategy":"oidc"}}`, "InvalidRequestBody", 400},
		"claimant mismatch":      {EndPath, `{"username":"alice","block":true,"claimant":{"strategy":"oidc","issuer":"idp","subject":"other"}}`, string(CauseNameClaimed), 409},
		"not a person":           {EndPath, `{"username":"krateo:pam:user:x","block":true}`, string(CauseNotAPerson), 409},
		"block with no place":    {EndPath, `{"username":"nobody","block":true}`, string(CausePeopleNamespaceNotSet), 409},
		"no claimant, no block":  {EndPath, `{"username":"alice","block":false}`, "InvalidRequestBody", 400},
		"cause is a text":        {EndPath, `{"username":"alice","block":true,"cause":"left"}`, "InvalidRequestBody", 400},
		"cause names nothing":    {EndPath, `{"username":"alice","block":true,"cause":{"group":"x"}}`, "InvalidRequestBody", 400},
		"username too long":      {EndPath, `{"username":"` + strings.Repeat("a", 254) + `","block":true}`, "InvalidRequestBody", 400},
		"unblock takes no block": {UnblockPath, `{"username":"alice","block":true}`, "InvalidRequestBody", 400},
	} {
		t.Run(name, func(t *testing.T) {
			rec := call(t, optedIn, c, nil, tc.path, tc.body)
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, tc.cause, reason(t, rec))
			got, _ := c.CoreV1().Secrets("krateo-system").Get(context.Background(), "alice-clientconfig", metav1.GetOptions{})
			assert.True(t, storage.HasCredential(got), "nothing written")
		})
	}
}
