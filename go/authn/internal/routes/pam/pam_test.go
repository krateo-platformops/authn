package pam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	credNS    = "krateo-pam-credentials"
	kid       = "test-key"
	grantName = logtest.Marker + "-grant" // a sentinel: no log line may carry it
	grantUID  = "uid-live-1"
	approver  = "someone-else"
)

var requester = logtest.User // a sentinel: no log line may carry it

// fixture is one exchange's world: a Grant, a fake apiserver (CSR signer,
// Secrets), and the route, with every write recorded.
type fixture struct {
	t      *testing.T
	key    *rsa.PrivateKey
	kube   *fake.Clientset
	csrs   *[]string
	dyn    *dynfake.FakeDynamicClient
	route  http.HandlerFunc
	audits *audittest.Recorder
	rec    interface{ Wait() }

	mu      sync.Mutex
	updates []string // every update or patch of a Secret
}

// store is the credentials namespace over the fake clientset.
type store struct{ kube *fake.Clientset }

func (s store) Annotations(ctx context.Context, name string) (map[string]string, error) {
	sec, err := s.kube.CoreV1().Secrets(credNS).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return sec.Annotations, nil
}

func (s store) Create(ctx context.Context, sec *corev1.Secret) (*corev1.Secret, error) {
	return s.kube.CoreV1().Secrets(credNS).Create(ctx, sec, metav1.CreateOptions{})
}

// grantObj is an approved, active Grant of requester's, expiring in an hour:
// the setup every refusal's control passes. A test changes one thing.
func grantObj(mut func(o map[string]any)) *unstructured.Unstructured {
	o := map[string]any{
		"apiVersion": "breakglass.krateo.io/v1alpha1", "kind": "Grant",
		"metadata": map[string]any{"name": grantName, "uid": grantUID},
		"spec":     map[string]any{"requester": requester},
		"status": map[string]any{
			"phase":      PhaseActive,
			"approvedBy": approver,
			"revokedBy":  "",
			"expiresAt":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
	}
	if mut != nil {
		mut(o)
	}
	return &unstructured.Unstructured{Object: o}
}

func setStatus(k string, v any) func(map[string]any) {
	return func(o map[string]any) { o["status"].(map[string]any)[k] = v }
}

func newFixture(t *testing.T, grant *unstructured.Unstructured, secrets ...*corev1.Secret) *fixture {
	return newFixtureWith(t, grant, nil, secrets...)
}

func newFixtureWith(t *testing.T, grant *unstructured.Unstructured, tune func(*Options), secrets ...*corev1.Secret) *fixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	kube, csrs := configtest.FakeSigner(t)
	f := &fixture{t: t, key: key, kube: kube, csrs: csrs}
	for _, s := range secrets {
		_, err := kube.CoreV1().Secrets(credNS).Create(context.Background(), s, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	kube.PrependReactor("*", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if v := a.GetVerb(); v == "update" || v == "patch" || v == "delete" {
			f.mu.Lock()
			f.updates = append(f.updates, v)
			f.mu.Unlock()
		}
		return false, nil, nil
	})
	scheme := runtime.NewScheme()
	var objs []runtime.Object
	if grant != nil {
		objs = append(objs, grant)
	}
	f.dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme,
		map[schema.GroupVersionResource]string{GrantGVR: "GrantList"}, objs...)

	rec, audits := auditlogtest.New(t)
	f.audits = audits
	f.rec = rec
	opts := Options{
		Grants: GrantsOn(f.dyn), Store: store{kube}, Issuer: CSRIssuer{Client: kube},
		PrivateKey: key, KeyID: kid, Audit: rec,
	}
	if tune != nil {
		tune(&opts)
	}
	r, err := Route(opts)
	require.NoError(t, err)
	f.route = r.Handler()
	return f
}

// stepUp signs a step-up token as authn issues one, authenticated authAgo ago.
type tokenOpts struct {
	user    string
	groups  []string
	authAgo time.Duration
	noAuth  bool
	act     *jwtutil.Actor
}

func (f *fixture) token(o tokenOpts) string {
	f.t.Helper()
	if o.user == "" {
		o.user = requester
	}
	opts := jwtutil.CreateTokenOptions{
		Username: o.user, Groups: o.groups, Duration: 10 * time.Minute,
		KeyID: kid, PrivateKey: f.key, Principal: jwtutil.PrincipalHuman, Act: o.act,
	}
	if !o.noAuth {
		opts.AuthTime = time.Now().Add(-o.authAgo)
	}
	tok, err := jwtutil.CreateToken(opts)
	require.NoError(f.t, err)
	return tok
}

func (f *fixture) fresh() string {
	return f.token(tokenOpts{groups: []string{userinfo.HumanGroup, userinfo.StepUpGroup(2)}, authAgo: time.Minute})
}

type result struct {
	code  int
	cause string
	body  map[string]any
	logs  *logtest.Buffer
}

func (f *fixture) exchange(bearer, grant string) result {
	f.t.Helper()
	form := url.Values{"grant": {grant}}
	req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req, logs := logtest.Request(req)
	rec := httptest.NewRecorder()
	auditlog.Middleware(f.route).ServeHTTP(rec, req)
	f.rec.Wait()
	res := result{code: rec.Code, logs: logs}
	require.NoError(f.t, json.Unmarshal(rec.Body.Bytes(), &res.body), rec.Body.String())
	if d, ok := res.body["details"].(map[string]any); ok {
		res.cause, _ = d["causes"].([]any)[0].(map[string]any)["reason"].(string)
	}
	return res
}

// assertNoIdentity: no line carries the requester or the grant's name, and no
// line carries a token or key material.
func (r result) assertClean(t *testing.T) {
	t.Helper()
	logtest.NoIdentity(t, r.logs)
	for _, bad := range []string{"eyJ", "PRIVATE KEY", "BEGIN CERTIFICATE"} {
		assert.NotContains(t, r.logs.String(), bad)
	}
}

func claimsOf(t *testing.T, tok string) map[string]any {
	t.Helper()
	var m jwt.MapClaims
	_, _, err := jwt.NewParser().ParseUnverified(tok, &m)
	require.NoError(t, err)
	return m
}

// The base setup exchanges, and what it issues is as documented.
func TestExchangeIssues(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	start := time.Now()
	res := f.exchange(f.fresh(), grantName)
	require.Equal(t, http.StatusOK, res.code, res.body)
	res.assertClean(t)

	// The token: reserved subject, the exchange's audience, the Grant, no
	// groups claim, no act, life <= 10m.
	tok := res.body["access_token"].(string)
	c := claimsOf(t, tok)
	assert.Equal(t, "krateo:pam:user:"+requester, c["sub"])
	assert.Equal(t, c["sub"], c["username"], "no username that differs from sub")
	assert.Equal(t, []any{"krateo-pam"}, c["aud"])
	assert.Equal(t, grantName, c["pam_grant"])
	assert.NotContains(t, c, "groups")
	assert.NotContains(t, c, "act")
	exp := time.Unix(int64(c["exp"].(float64)), 0)
	assert.LessOrEqual(t, exp.Sub(start), 10*time.Minute+5*time.Second)
	assert.Greater(t, exp.Sub(start), 9*time.Minute)
	// It verifies as authn's own token, so the hop's JWKS check holds.
	_, err := jwtutil.ValidateWithKeySource(keySet{kid: &f.key.PublicKey}, tok)
	require.NoError(t, err)

	// The Secret: kubernetes.io/tls, the live UID and the requester, a
	// certificate for the prefixed person and exactly the Grant's group,
	// never past the Grant's expiry.
	sec, err := f.kube.CoreV1().Secrets(credNS).Get(context.Background(), "pam-"+grantName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, corev1.SecretTypeTLS, sec.Type)
	assert.Equal(t, grantUID, sec.Annotations[AnnotationGrantUID])
	assert.Equal(t, requester, sec.Annotations[AnnotationRequester])
	block, _ := pem.Decode(sec.Data[corev1.TLSCertKey])
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "krateo:pam:user:"+requester, cert.Subject.CommonName)
	assert.Equal(t, []string{"krateo:pam:" + grantName + ":" + grantUID}, cert.Subject.Organization)
	g, _ := f.dyn.Resource(GrantGVR).Get(context.Background(), grantName, metav1.GetOptions{})
	assert.False(t, cert.NotAfter.After(grantFrom(g).ExpiresAt), "notAfter %s past the grant's %s", cert.NotAfter, grantFrom(g).ExpiresAt)
	assert.Contains(t, string(sec.Data[corev1.TLSPrivateKeyKey]), "PRIVATE KEY")

	// One audit record, success, naming the grant (and its UID).
	rec := auditlogtest.OnlyAction(t, f.audits, auditlog.ActionPAMExchange)
	assert.Equal(t, audit.OutcomeSuccess, auditlogtest.String(rec, "krateo.audit.outcome"))
	assert.Equal(t, requester, auditlogtest.String(rec, "user.name"))
	assert.Equal(t, grantName, auditlogtest.String(rec, "krateo.audit.object_ref.name"))
	assert.Equal(t, grantUID, auditlogtest.String(rec, "krateo.audit.object_ref.uid"))
	// The approver is the Grant's status.approvedBy.
	assert.Equal(t, approver, auditlogtest.String(rec, audit.KeyApproverUserName))
}

// attrKeys is the record's attribute keys.
func attrKeys(r sdklog.Record) []string {
	var ks []string
	for _, kv := range audittest.Attributes(r) {
		ks = append(ks, string(kv.Key))
	}
	sort.Strings(ks)
	return ks
}

// Every refusal cause, as the machine-readable enum, each with its positive
// control: the same setup minus the defect passes. A refusal issues nothing.
func TestRefusalCauses(t *testing.T) {
	stepUpGroups := []string{userinfo.HumanGroup, userinfo.StepUpGroup(2)}
	cases := []struct {
		name     string
		grant    func() *unstructured.Unstructured
		token    func(f *fixture) string
		want     string
		code     int
		denial   string // the audit denial reason
		control  func() *unstructured.Unstructured
		ctlToken func(f *fixture) string
	}{
		{name: "stepup_missing: no step-up group",
			token: func(f *fixture) string {
				return f.token(tokenOpts{groups: []string{userinfo.HumanGroup}, authAgo: time.Minute})
			},
			want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_missing: no auth_time (a token from before it existed)",
			token: func(f *fixture) string { return f.token(tokenOpts{groups: stepUpGroups, noAuth: true}) },
			want:  "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_missing: a delegated token",
			token: func(f *fixture) string {
				return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, act: &jwtutil.Actor{Sub: "svc", Principal: jwtutil.PrincipalService}})
			},
			want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_stale: auth_time older than 5m",
			token: func(f *fixture) string { return f.token(tokenOpts{groups: stepUpGroups, authAgo: 6 * time.Minute}) },
			want:  "stepup_stale", code: 403, denial: audit.DenialReasonStaleAuthentication},
		{name: "grant_not_found",
			grant: func() *unstructured.Unstructured {
				return grantObj(func(o map[string]any) { o["metadata"].(map[string]any)["name"] = "other" })
			},
			want: "grant_not_found", code: 404, denial: audit.DenialReasonGrantNotFound},
		{name: "grant_not_active: Requested",
			grant: func() *unstructured.Unstructured { return grantObj(setStatus("phase", "Requested")) },
			want:  "grant_not_active", code: 403, denial: audit.DenialReasonGrantNotActive},
		{name: "grant_not_active: Denied",
			grant: func() *unstructured.Unstructured { return grantObj(setStatus("phase", "Denied")) },
			want:  "grant_not_active", code: 403, denial: audit.DenialReasonGrantNotActive},
		{name: "grant_expired: expiresAt in the past",
			grant: func() *unstructured.Unstructured {
				return grantObj(setStatus("expiresAt", time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)))
			},
			want: "grant_expired", code: 403, denial: audit.DenialReasonGrantExpired},
		{name: "grant_expired: phase Expired",
			grant: func() *unstructured.Unstructured { return grantObj(setStatus("phase", PhaseExpired)) },
			want:  "grant_expired", code: 403, denial: audit.DenialReasonGrantExpired},
		{name: "grant_expired: too little time left for a certificate",
			grant: func() *unstructured.Unstructured {
				return grantObj(setStatus("expiresAt", time.Now().Add(5*time.Minute).UTC().Format(time.RFC3339)))
			},
			want: "grant_expired", code: 403, denial: audit.DenialReasonGrantExpired},
		{name: "grant_revoked: revokedBy set on an Active grant (controller paused)",
			grant: func() *unstructured.Unstructured { return grantObj(setStatus("revokedBy", "admin-2")) },
			want:  "grant_revoked", code: 403, denial: audit.DenialReasonGrantRevoked},
		{name: "grant_revoked: phase Revoked",
			grant: func() *unstructured.Unstructured { return grantObj(setStatus("phase", PhaseRevoked)) },
			want:  "grant_revoked", code: 403, denial: audit.DenialReasonGrantRevoked},
		{name: "requester_mismatch",
			grant: func() *unstructured.Unstructured {
				return grantObj(func(o map[string]any) { o["spec"].(map[string]any)["requester"] = "someone-who-asked" })
			},
			want: "requester_mismatch", code: 403, denial: audit.DenialReasonRequesterMismatch},
		{name: "grant_not_approved: approvedBy empty",
			grant: func() *unstructured.Unstructured { return grantObj(setStatus("approvedBy", "")) },
			want:  "grant_not_approved", code: 403, denial: audit.DenialReasonGrantNotApproved},
		{name: "grant_not_approved: self-approved",
			grant: func() *unstructured.Unstructured { return grantObj(setStatus("approvedBy", requester)) },
			want:  "grant_not_approved", code: 403, denial: audit.DenialReasonGrantNotApproved},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			// The refusal.
			g := grantObj(nil)
			if tc.grant != nil {
				g = tc.grant()
			}
			f := newFixture(t, g)
			bearer := f.fresh()
			if tc.token != nil {
				bearer = tc.token(f)
			}
			res := f.exchange(bearer, grantName)
			assert.Equal(t, tc.code, res.code, res.body)
			assert.Equal(t, tc.want, res.cause)
			res.assertClean(t)
			assert.NotContains(t, res.body, "access_token", "a refusal issues no token")
			assert.Empty(t, *f.csrs, "a refusal issues no certificate")
			secrets, err := f.kube.CoreV1().Secrets(credNS).List(context.Background(), metav1.ListOptions{})
			require.NoError(t, err)
			assert.Empty(t, secrets.Items, "a refusal stores no credential")
			// Audit: one denied record whose body carries the exact cause.
			rec := auditlogtest.OnlyAction(t, f.audits, auditlog.ActionPAMExchange)
			assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(rec, "krateo.audit.outcome"))
			assert.Equal(t, tc.denial, auditlogtest.String(rec, audit.KeyDenialReason))
			assert.Contains(t, rec.Body().AsString(), tc.want)
			assert.NotEqual(t, audit.DenialReasonInvalidRequest, auditlogtest.String(rec, audit.KeyDenialReason), "no cause falls back to invalid_request")
			// The approver: only a self-approval's, on grant_not_approved.
			if tc.name == "grant_not_approved: self-approved" {
				assert.Equal(t, requester, auditlogtest.String(rec, audit.KeyApproverUserName))
			} else {
				assert.NotContains(t, attrKeys(rec), audit.KeyApproverUserName)
			}

			// The control: the same setup minus the defect passes.
			ctl := newFixture(t, grantObj(nil))
			ok := ctl.exchange(ctl.fresh(), grantName)
			assert.Equal(t, http.StatusOK, ok.code, "control: %v", ok.body)
			t.Logf("%s: %s", tc.name, time.Since(start))
		})
	}
}

func secretFor(uid string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "pam-" + grantName, Namespace: credNS,
			Annotations: map[string]string{AnnotationGrantUID: uid, AnnotationRequester: requester}},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: []byte("existing-cert"), corev1.TLSPrivateKeyKey: []byte("existing-key")},
	}
}

// Section 5: a Secret that survives from this very Grant (same UID) is
// reused: no new certificate, the Secret untouched, never updated, however
// many times the person exchanges.
func TestRepeatExchangeReusesSecretOfTheSameGrant(t *testing.T) {
	start := time.Now()
	f := newFixture(t, grantObj(nil))
	first := f.exchange(f.fresh(), grantName)
	require.Equal(t, http.StatusOK, first.code, first.body)
	before, err := f.kube.CoreV1().Secrets(credNS).Get(context.Background(), "pam-"+grantName, metav1.GetOptions{})
	require.NoError(t, err)
	csrsAfterFirst := len(*f.csrs)
	require.Equal(t, 1, csrsAfterFirst)

	second := f.exchange(f.fresh(), grantName)
	require.Equal(t, http.StatusOK, second.code, second.body)
	assert.Len(t, *f.csrs, csrsAfterFirst, "a repeat exchange issues no second certificate")
	assert.NotEqual(t, first.body["access_token"], second.body["access_token"], "every exchange mints a fresh token")
	after, err := f.kube.CoreV1().Secrets(credNS).Get(context.Background(), "pam-"+grantName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, before, after, "the Secret is untouched")
	assert.Empty(t, f.updates, "the Secret is never updated, patched or deleted")
	t.Logf("reuse: %s", time.Since(start))
}

// A Secret over a re-created Grant (the same name, a new UID: the controller
// was paused and never cleaned up) is refused credential_grant_mismatch, and
// is neither reused nor overwritten. The control: the same Secret under the
// matching UID is reused.
func TestSecretOfAnotherGrantUIDIsRefused(t *testing.T) {
	start := time.Now()
	f := newFixture(t, grantObj(nil), secretFor("uid-of-a-deleted-grant"))
	res := f.exchange(f.fresh(), grantName)
	assert.Equal(t, http.StatusConflict, res.code, res.body)
	assert.Equal(t, "credential_grant_mismatch", res.cause)
	assert.NotContains(t, res.body, "access_token")
	res.assertClean(t)
	assert.Empty(t, *f.csrs, "no certificate is issued over it")
	assert.Empty(t, f.updates, "and it is not updated, patched or deleted: the controller cleans up")
	sec, err := f.kube.CoreV1().Secrets(credNS).Get(context.Background(), "pam-"+grantName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "existing-cert", string(sec.Data[corev1.TLSCertKey]))
	rec := auditlogtest.OnlyAction(t, f.audits, auditlog.ActionPAMExchange)
	assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(rec, "krateo.audit.outcome"))
	assert.Equal(t, audit.DenialReasonCredentialGrantMismatch, auditlogtest.String(rec, audit.KeyDenialReason))
	assert.NotContains(t, attrKeys(rec), audit.KeyApproverUserName)

	ctl := newFixture(t, grantObj(nil), secretFor(grantUID))
	ok := ctl.exchange(ctl.fresh(), grantName)
	assert.Equal(t, http.StatusOK, ok.code, "control: %v", ok.body)
	assert.Empty(t, *ctl.csrs)
	t.Logf("uid mismatch: %s", time.Since(start))
}

// A create that loses a race (AlreadyExists) reads the winner and decides the
// same way: its UID is the live Grant's (reuse), or not (refuse).
func TestCreateRaceDecidesOnTheWinnersUID(t *testing.T) {
	for _, tc := range []struct {
		name, uid string
		want      int
		cause     string
	}{
		{"winner is for this grant", grantUID, http.StatusOK, ""},
		{"winner is for another grant", "uid-other", http.StatusConflict, "credential_grant_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, grantObj(nil))
			// The first read finds nothing; by the create, a concurrent
			// exchange has stored its Secret.
			var once sync.Once
			f.kube.PrependReactor("create", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
				once.Do(func() {
					_ = f.kube.Tracker().Create(corev1.SchemeGroupVersion.WithResource("secrets"), secretFor(tc.uid), credNS)
				})
				return false, nil, nil
			})
			res := f.exchange(f.fresh(), grantName)
			assert.Equal(t, tc.want, res.code, res.body)
			assert.Equal(t, tc.cause, res.cause)
			assert.Empty(t, f.updates)
		})
	}
}

// The request itself: no or bad token is 401 with a cause, a bad body 400.
func TestRequestRefusals(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	for _, tc := range []struct {
		name   string
		bearer string
		grant  string
		code   int
		cause  string
	}{
		{"no token", "", grantName, 401, "token_missing"},
		{"junk token", "not-a-token", grantName, 401, "token_invalid"},
		{"a token signed by another key", func() string {
			other := newFixture(t, nil)
			return other.fresh()
		}(), grantName, 401, "token_invalid"},
		{"not a grant name", f.fresh(), "Not_A_Name!", 400, "invalid_request"},
		{"an empty grant", f.fresh(), "", 400, "invalid_request"},
		{"control", f.fresh(), grantName, 200, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := f.exchange(tc.bearer, tc.grant)
			assert.Equal(t, tc.code, res.code, res.body)
			assert.Equal(t, tc.cause, res.cause)
		})
	}
	// A PAM token itself is no step-up: it carries no groups.
	pamTok := claimsOf(t, f.exchange(f.fresh(), grantName).body["access_token"].(string))
	require.Equal(t, "krateo-pam", pamTok["aud"].([]any)[0])
}

// A PAM token can't be exchanged again.
func TestAPamTokenIsNotAStepUp(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	tok := f.exchange(f.fresh(), grantName).body["access_token"].(string)
	res := f.exchange(tok, grantName)
	assert.Equal(t, "stepup_missing", res.cause)
	assert.Equal(t, 403, res.code)
}

// Only a JSON body is the other accepted shape.
func TestJSONBody(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(`{"grant":"`+grantName+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.fresh())
	req, _ = logtest.Request(req)
	rec := httptest.NewRecorder()
	auditlog.Middleware(f.route).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// The token never outlives the Grant, nor the configured ttl.
func TestTokenLifeIsBoundedByTheGrant(t *testing.T) {
	g := grantObj(setStatus("expiresAt", time.Now().Add(11*time.Minute).UTC().Format(time.RFC3339)))
	f := newFixtureWith(t, g, func(o *Options) { o.TokenTTL = time.Hour })
	res := f.exchange(f.fresh(), grantName)
	require.Equal(t, http.StatusOK, res.code, res.body)
	exp := time.Unix(int64(claimsOf(t, res.body["access_token"].(string))["exp"].(float64)), 0)
	assert.False(t, exp.After(time.Now().Add(11*time.Minute)), "exp %s", exp)
}

// A certificate the signer makes that outlives the Grant is never stored.
func TestACertificateOutlivingTheGrantIsNotStored(t *testing.T) {
	f := newFixtureWith(t, grantObj(nil), func(o *Options) {
		inner := o.Issuer
		o.Issuer = issuerFunc(func(ctx context.Context, l zerolog.Logger, uid, u string, g []string, d time.Duration) ([]byte, []byte, time.Time, error) {
			c, k, na, err := inner.Issue(ctx, l, uid, u, g, d)
			return c, k, na.Add(2 * time.Hour), err
		})
	})
	res := f.exchange(f.fresh(), grantName)
	assert.Equal(t, 500, res.code, res.body)
	assert.Equal(t, "exchange_failed", res.cause)
	secrets, _ := f.kube.CoreV1().Secrets(credNS).List(context.Background(), metav1.ListOptions{})
	assert.Empty(t, secrets.Items)
	rec := auditlogtest.OnlyAction(t, f.audits, auditlog.ActionPAMExchange)
	assert.Equal(t, audit.OutcomeFailure, auditlogtest.String(rec, "krateo.audit.outcome"))
	assert.NotContains(t, attrKeys(rec), audit.KeyApproverUserName)
	res.assertClean(t)
}

// A verified requester's malformed request names no Grant: it is recorded
// denied, invalid_request, aimed at the endpoint's path, with no object_ref
// and no k8s.* key, and no approver.
func TestMalformedBodyIsRecorded(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	res := f.exchange(f.fresh(), "Not_A_Name!")
	assert.Equal(t, 400, res.code, res.body)
	assert.Equal(t, "invalid_request", res.cause)
	rec := auditlogtest.OnlyAction(t, f.audits, auditlog.ActionPAMExchange)
	assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(rec, "krateo.audit.outcome"))
	assert.Equal(t, audit.DenialReasonInvalidRequest, auditlogtest.String(rec, audit.KeyDenialReason))
	assert.Equal(t, requester, auditlogtest.String(rec, "user.name"))
	assert.Equal(t, Path, auditlogtest.String(rec, "url.path"))
	for _, k := range attrKeys(rec) {
		assert.False(t, strings.HasPrefix(k, "krateo.audit.object_ref.") || strings.HasPrefix(k, "k8s."), "unexpected key %s", k)
	}
	assert.NotContains(t, attrKeys(rec), audit.KeyApproverUserName)
	// No token, no record: only a verified requester is recorded.
	g := newFixture(t, grantObj(nil))
	g.exchange("", "Not_A_Name!")
	assert.Empty(t, g.audits.Records())
}

// An apiserver failure reading the Grant is a logged 500, never a bare one,
// and never a pass.
func TestGrantReadFailureIsRefusedNotPassed(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	f.dyn.PrependReactor("get", "grants", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, assert.AnError
	})
	res := f.exchange(f.fresh(), grantName)
	assert.Equal(t, 500, res.code, res.body)
	assert.Equal(t, "exchange_failed", res.cause)
	assert.Empty(t, *f.csrs)
	res.assertClean(t)
	rec := auditlogtest.OnlyAction(t, f.audits, auditlog.ActionPAMExchange)
	assert.Equal(t, audit.OutcomeFailure, auditlogtest.String(rec, "krateo.audit.outcome"))
	assert.NotContains(t, attrKeys(rec), audit.KeyApproverUserName)
}

// A credentials namespace that isn't there, or authn's missing right to it, is
// a logged and recorded 500 on the exchange, never a token.
func TestAMissingCredentialsNamespaceIsRefused(t *testing.T) {
	for name, err := range map[string]error{
		"no namespace": apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, credNS),
		"no right":     apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", assert.AnError),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, grantObj(nil))
			f.kube.PrependReactor("*", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, err })
			res := f.exchange(f.fresh(), grantName)
			assert.Equal(t, 500, res.code, res.body)
			assert.Equal(t, "exchange_failed", res.cause)
			res.assertClean(t)
			rec := auditlogtest.OnlyAction(t, f.audits, auditlog.ActionPAMExchange)
			assert.Equal(t, audit.OutcomeFailure, auditlogtest.String(rec, "krateo.audit.outcome"))
		})
	}
}

// The configuration's prefixes can't leave the reserved one.
func TestPrefixesStayReserved(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	kube, _ := configtest.FakeSigner(t)
	base := Options{Grants: GrantsOn(dynfake.NewSimpleDynamicClient(runtime.NewScheme())), Store: store{kube},
		Issuer: CSRIssuer{Client: kube}, PrivateKey: key, KeyID: kid}
	_, err = Route(base)
	require.NoError(t, err, "control: the defaults are accepted")
	o := base
	o.CertSubjectPrefix = "admin:"
	_, err = Route(o)
	assert.Error(t, err, "a certificate subject outside krateo:pam:")
	o = base
	o.CertGroupPrefix = "system:masters"
	_, err = Route(o)
	assert.Error(t, err, "a certificate group outside krateo:pam:")
	o = base
	o.CertSubjectPrefix, o.CertGroupPrefix = "krateo:pam:u:", "krateo:pam:g:"
	_, err = Route(o)
	assert.NoError(t, err, "control: a prefix inside the reserved one")
}

type issuerFunc func(ctx context.Context, l zerolog.Logger, uid, u string, g []string, d time.Duration) ([]byte, []byte, time.Time, error)

func (f issuerFunc) Issue(ctx context.Context, l zerolog.Logger, uid, u string, g []string, d time.Duration) ([]byte, []byte, time.Time, error) {
	return f(ctx, l, uid, u, g, d)
}

// The minimum certificate life applies to ISSUING one: with the Grant's
// Secret already there, a repeat exchange in the last minutes still gets a
// token (never past the Grant) and no certificate; with no Secret it is
// grant_expired.
func TestRepeatExchangeInTheLastMinutesStillGetsAToken(t *testing.T) {
	soon := time.Now().Add(3 * time.Minute)
	g := func() *unstructured.Unstructured {
		return grantObj(setStatus("expiresAt", soon.UTC().Format(time.RFC3339)))
	}
	f := newFixture(t, g(), secretFor(grantUID))
	res := f.exchange(f.fresh(), grantName)
	require.Equal(t, http.StatusOK, res.code, res.body)
	exp := time.Unix(int64(claimsOf(t, res.body["access_token"].(string))["exp"].(float64)), 0)
	assert.False(t, exp.After(soon.Add(time.Second)), "exp %s past the grant's %s", exp, soon)
	assert.Empty(t, *f.csrs, "no certificate is issued")
	assert.Empty(t, f.updates)

	ctl := newFixture(t, g())
	res = ctl.exchange(ctl.fresh(), grantName)
	assert.Equal(t, 403, res.code)
	assert.Equal(t, "grant_expired", res.cause)
	assert.Empty(t, *ctl.csrs)
}

// A token with an audience (a delegated or scoped one) is no step-up.
func TestATokenWithAnAudienceIsNotAStepUp(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{Username: requester,
		Groups: []string{userinfo.HumanGroup, userinfo.StepUpGroup(2)}, Duration: 10 * time.Minute, KeyID: kid,
		PrivateKey: f.key, Principal: jwtutil.PrincipalHuman, AuthTime: time.Now().Add(-time.Minute), Audience: []string{"x"}})
	require.NoError(t, err)
	assert.Equal(t, "stepup_missing", f.exchange(tok, grantName).cause)
	assert.Equal(t, 200, f.exchange(f.fresh(), grantName).code, "control")
}

// Contract v1.4: O is exactly one value, prefix + grant name + ":" + the live
// Grant's UID. The same name under a different UID is a different group, so a
// copied certificate of a deleted Grant matches no binding of the new one.
func TestCertificateGroupCarriesTheGrantUID(t *testing.T) {
	groupOf := func(uid string) []string {
		f := newFixture(t, grantObj(func(o map[string]any) {
			o["metadata"].(map[string]any)["uid"] = uid
		}))
		res := f.exchange(f.fresh(), grantName)
		require.Equal(t, http.StatusOK, res.code, res.body)
		sec, err := f.kube.CoreV1().Secrets(credNS).Get(context.Background(), "pam-"+grantName, metav1.GetOptions{})
		require.NoError(t, err)
		block, _ := pem.Decode(sec.Data[corev1.TLSCertKey])
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		return cert.Subject.Organization
	}
	a, b := groupOf(grantUID), groupOf("uid-of-a-recreated-grant")
	assert.Equal(t, []string{"krateo:pam:" + grantName + ":" + grantUID}, a)
	assert.Equal(t, []string{"krateo:pam:" + grantName + ":uid-of-a-recreated-grant"}, b)
	assert.NotEqual(t, a, b)
	assert.Equal(t, "p:g:u", CertGroup("p:", "g", "u"))
}

type limitLookup struct {
	sec *corev1.Secret
	err error
}

func (limitLookup) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (l limitLookup) SessionSecret(context.Context, string) (*corev1.Secret, error) {
	return l.sec, l.err
}
func (l limitLookup) Secret(context.Context, string) (*corev1.Secret, error) { return l.sec, l.err }
func (l limitLookup) Provisioned(context.Context, string) (bool, error)      { return false, nil }
func (l limitLookup) BoundAsUser(context.Context, string) (bool, error)      { return false, nil }

// authn#260: a step-up token issued before the person's valid-after is
// refused 401 SessionEnded and nothing is created; an unreadable Secret is a 503.
func TestAnEndedSessionsTokenIsNotExchangedForBreakGlass(t *testing.T) {
	secret := func(limit time.Time) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "x", Annotations: map[string]string{
			storage.UsernameAnnotation:     requester,
			storage.ClaimAnnotation:        storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub"),
			endpoints.ValidAfterAnnotation: limit.UTC().Format(time.RFC3339),
		}}}
	}
	f := newFixtureWith(t, grantObj(nil), func(o *Options) { o.Lookup = limitLookup{sec: secret(time.Now().Add(time.Hour))} })
	res := f.exchange(f.fresh(), grantName)
	assert.Equal(t, http.StatusUnauthorized, res.code)
	assert.Equal(t, string(status.CauseSessionEnded), res.cause)
	assert.Empty(t, *f.csrs, "no certificate was asked for")

	f = newFixtureWith(t, grantObj(nil), func(o *Options) { o.Lookup = limitLookup{sec: secret(time.Now().Add(-time.Hour))} })
	assert.Equal(t, http.StatusOK, f.exchange(f.fresh(), grantName).code)

	f = newFixtureWith(t, grantObj(nil), func(o *Options) { o.Lookup = limitLookup{err: assert.AnError} })
	assert.Equal(t, http.StatusServiceUnavailable, f.exchange(f.fresh(), grantName).code)
}

// countingLookup answers the first reads with one Secret and the later ones
// with another: the person's sign-in is ended while the certificate is issued.
type countingLookup struct {
	limitLookup
	reads *int
	after int
	later *corev1.Secret
}

func (countingLookup) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (l countingLookup) SessionSecret(ctx context.Context, u string) (*corev1.Secret, error) {
	*l.reads++
	if *l.reads > l.after {
		return l.later, nil
	}
	return l.limitLookup.SessionSecret(ctx, u)
}

// authn#260: a sign-in ended while the certificate is being issued gets no
// token, though its token was good when it was checked.
func TestASignInEndedDuringTheExchangeGetsNoBreakGlassToken(t *testing.T) {
	secret := func(limit time.Time) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "x", Annotations: map[string]string{
			storage.UsernameAnnotation:     requester,
			endpoints.ValidAfterAnnotation: limit.UTC().Format(time.RFC3339),
		}}}
	}
	reads := 0
	f := newFixtureWith(t, grantObj(nil), func(o *Options) {
		o.Lookup = countingLookup{limitLookup: limitLookup{sec: secret(time.Now().Add(-time.Hour))}, reads: &reads, after: 1,
			later: secret(time.Now().Add(time.Hour))}
	})
	res := f.exchange(f.fresh(), grantName)
	assert.Equal(t, 2, reads, "before and after issuing")
	assert.Len(t, *f.csrs, 1, "the certificate was issued")
	assert.Equal(t, http.StatusUnauthorized, res.code)
	assert.Equal(t, string(status.CauseSessionEnded), res.cause)
}
