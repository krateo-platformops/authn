package exchange

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	kid = "test-key"
	aud = "krateo-replay"
)

// A username with mixed case and dots, and a sentinel no log line may carry.
var person = "Zed.Mixed." + logtest.User

var stepUpGroups = []string{userinfo.HumanGroup, "devs", userinfo.StepUpGroup(2), "Admins.Team"}

type fixture struct {
	t      *testing.T
	key    *rsa.PrivateKey
	route  http.HandlerFunc
	audits interface{ Records() []sdklog.Record }
	rec    func() sdklog.Record
	count  func() int
	wait   func()
}

func newFixture(t *testing.T, tune func(*Options)) *fixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rec, audits := auditlogtest.New(t)
	opts := Options{
		Config:     &Config{Audiences: []Audience{{Audience: aud, TTL: 5 * time.Minute, StepUpMaxAge: 5 * time.Minute}, {Audience: "other", TTL: time.Minute, StepUpMaxAge: 10 * time.Minute}}},
		PrivateKey: key, KeyID: kid, Audit: rec,
	}
	if tune != nil {
		tune(&opts)
	}
	r, err := Route(opts)
	require.NoError(t, err)
	return &fixture{t: t, key: key, route: r.Handler(), audits: audits,
		rec:   func() sdklog.Record { return auditlogtest.OnlyAction(t, audits, auditlog.ActionTokenExchange) },
		count: func() int { return len(audits.Records()) }, wait: rec.Wait}
}

type tokenOpts struct {
	user      string
	groups    []string
	authAgo   time.Duration
	noAuth    bool
	act       *jwtutil.Actor
	audience  []string
	principal jwtutil.Principal
	duration  time.Duration
	key       *rsa.PrivateKey
}

func (f *fixture) token(o tokenOpts) string {
	f.t.Helper()
	if o.user == "" {
		o.user = person
	}
	if o.principal == "" {
		o.principal = jwtutil.PrincipalHuman
	}
	if o.duration == 0 {
		o.duration = 10 * time.Minute
	}
	if o.key == nil {
		o.key = f.key
	}
	opts := jwtutil.CreateTokenOptions{
		Username: o.user, Groups: o.groups, Duration: o.duration, KeyID: kid, PrivateKey: o.key,
		Principal: o.principal, Act: o.act, Audience: o.audience,
	}
	if !o.noAuth {
		opts.AuthTime = time.Now().Add(-o.authAgo)
		opts.AuthenticationMethods = []string{"password", "otp"}
	}
	tok, err := jwtutil.CreateToken(opts)
	require.NoError(f.t, err)
	return tok
}

func (f *fixture) fresh() string {
	return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute})
}

type result struct {
	code    int
	cause   string
	body    map[string]any
	logs    *logtest.Buffer
	headers http.Header
}

func (f *fixture) do(bearer, contentType, body string) result {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req, logs := logtest.Request(req)
	rec := httptest.NewRecorder()
	auditlog.Middleware(f.route).ServeHTTP(rec, req)
	f.wait()
	res := result{code: rec.Code, logs: logs, headers: rec.Header()}
	require.NoError(f.t, json.Unmarshal(rec.Body.Bytes(), &res.body), rec.Body.String())
	if d, ok := res.body["details"].(map[string]any); ok {
		res.cause, _ = d["causes"].([]any)[0].(map[string]any)["reason"].(string)
	}
	return res
}

func (f *fixture) exchange(bearer, audience string) result {
	return f.do(bearer, "application/x-www-form-urlencoded", url.Values{"audience": {audience}}.Encode())
}

func (r result) assertClean(t *testing.T) {
	t.Helper()
	logtest.NoIdentity(t, r.logs)
	for _, bad := range []string{"eyJ", "PRIVATE KEY"} {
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

func (f *fixture) keys() keySet { return keySet{kid: &f.key.PublicKey} }

// The base setup exchanges; the output is exactly the contract's.
func TestExchangeIssues(t *testing.T) {
	f := newFixture(t, nil)
	in := f.token(tokenOpts{groups: stepUpGroups, authAgo: 4 * time.Minute, duration: 3 * time.Minute})
	inClaims := claimsOf(t, in)
	start := time.Now()
	res := f.exchange(in, aud)
	require.Equal(t, http.StatusOK, res.code, res.body)
	res.assertClean(t)
	assert.Equal(t, "no-store", res.headers.Get("Cache-Control"))
	assert.Equal(t, "urn:ietf:params:oauth:token-type:jwt", res.body["issued_token_type"])
	assert.Equal(t, "Bearer", res.body["token_type"])

	tok := res.body["access_token"].(string)
	c := claimsOf(t, tok)
	assert.Equal(t, []any{aud}, c["aud"])
	assert.Equal(t, person, c["sub"], "sub is the input's username, byte for byte")
	assert.Equal(t, person, c["username"], "username is the input's, byte for byte")
	assert.Equal(t, inClaims["username"], c["username"])
	assert.Equal(t, []any{userinfo.HumanGroup, "devs", userinfo.StepUpGroup(2), "Admins.Team"}, c["groups"], "groups unchanged, same order")
	assert.Equal(t, "human", c["principal"])
	assert.Equal(t, inClaims["auth_time"], c["auth_time"])
	assert.Equal(t, []any{"password", "otp"}, c["authentication_methods"], "how the person signed in is the input's")
	assert.NotContains(t, c, "act")
	assert.NotContains(t, c, "pam_grant")
	exp := time.Unix(int64(c["exp"].(float64)), 0)
	inExp := time.Unix(int64(inClaims["exp"].(float64)), 0)
	assert.False(t, exp.After(start.Add(5*time.Minute+time.Second)), "exp within the audience's ttl")
	assert.False(t, exp.After(inExp.Add(time.Second)), "exp never past the input's")
	assert.Equal(t, inClaims["exp"].(float64) >= c["exp"].(float64)-1, true)
	assert.LessOrEqual(t, int64(res.body["expires_in"].(float64)), int64(180))

	got, err := jwtutil.ValidateWithKeySource(f.keys(), tok)
	require.NoError(t, err)
	assert.Equal(t, person, got.Username)

	rec := f.rec()
	assert.Equal(t, audit.OutcomeSuccess, auditlogtest.String(rec, "krateo.audit.outcome"))
	assert.Equal(t, person, auditlogtest.String(rec, "user.name"))
	assert.Equal(t, aud, auditlogtest.String(rec, "krateo.audit.token.audience"))
}

// The twin of TestExchangeIssues for the contract's byte-for-byte rule, over
// names that normalisation or case-folding would change.
func TestSubAndUsernameAreTheInputsByteForByte(t *testing.T) {
	for _, name := range []string{"Alice.O'Neil@Example.COM", "bob", "ÀLÍ.Çelik", "x y", "a/b:c"} {
		f := newFixture(t, nil)
		res := f.exchange(f.token(tokenOpts{user: name, groups: stepUpGroups, authAgo: time.Minute}), aud)
		require.Equal(t, http.StatusOK, res.code, name)
		c := claimsOf(t, res.body["access_token"].(string))
		assert.Equal(t, name, c["sub"])
		assert.Equal(t, name, c["username"])
	}
}

// The ttl is the entry's; a shorter input wins.
func TestTokenLifeIsTheSmallerOfTTLAndInput(t *testing.T) {
	f := newFixture(t, nil)
	res := f.exchange(f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, duration: time.Hour}), "other")
	require.Equal(t, http.StatusOK, res.code)
	assert.InDelta(t, 60, res.body["expires_in"].(float64), 1, "other's ttl is 1m")

	// A token's exp is in whole seconds and expires_in is rounded down, so the
	// answer depends on when in a second the exchange ran: the bounds are what
	// was left of the input before and after the call.
	in := f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, duration: 30 * time.Second})
	inExp := time.Unix(int64(claimsOf(t, in)["exp"].(float64)), 0)
	most := int64(time.Until(inExp) / time.Second)
	res = f.exchange(in, aud)
	least := int64(time.Until(inExp) / time.Second)
	require.Equal(t, http.StatusOK, res.code)
	got := int64(res.body["expires_in"].(float64))
	assert.LessOrEqual(t, got, most, "the input's remaining life is shorter than the 5m ttl")
	assert.GreaterOrEqual(t, got, least, "the input's whole remaining life")
}

// A JSON body works as a form does.
func TestJSONBody(t *testing.T) {
	f := newFixture(t, nil)
	res := f.do(f.fresh(), "application/json", `{"audience":"`+aud+`"}`)
	require.Equal(t, http.StatusOK, res.code, res.body)
}

// Every refusal, each with a passing control (the same request minus the defect).
func TestRefusalCauses(t *testing.T) {
	type tc struct {
		name        string
		bearer      func(f *fixture) string
		contentType string
		body        string // "" is the form with audience
		want        string
		code        int
		denial      string // the audit denial reason; "" for no record
		controlTok  func(f *fixture) string
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	cases := []tc{
		{name: "token_missing", bearer: func(*fixture) string { return "" }, want: "token_missing", code: 401},
		{name: "token_invalid: junk", bearer: func(*fixture) string { return "not-a-token" }, want: "token_invalid", code: 401},
		{name: "token_invalid: another key's", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, key: other})
		}, want: "token_invalid", code: 401},
		{name: "invalid_request: no audience", bearer: (*fixture).fresh, contentType: "application/x-www-form-urlencoded", body: "x=1",
			want: "invalid_request", code: 400, denial: audit.DenialReasonInvalidRequest},
		{name: "invalid_request: empty audience", bearer: (*fixture).fresh, contentType: "application/x-www-form-urlencoded", body: "audience=",
			want: "invalid_request", code: 400, denial: audit.DenialReasonInvalidRequest},
		{name: "invalid_request: two audiences", bearer: (*fixture).fresh, contentType: "application/x-www-form-urlencoded", body: "audience=a&audience=b",
			want: "invalid_request", code: 400, denial: audit.DenialReasonInvalidRequest},
		{name: "invalid_request: an extra form parameter", bearer: (*fixture).fresh, contentType: "application/x-www-form-urlencoded", body: "audience=" + aud + "&x=1",
			want: "invalid_request", code: 400, denial: audit.DenialReasonInvalidRequest},
		{name: "invalid_request: JSON unknown field", bearer: (*fixture).fresh, contentType: "application/json", body: `{"audience":"` + aud + `","x":1}`,
			want: "invalid_request", code: 400, denial: audit.DenialReasonInvalidRequest},
		{name: "stepup_missing: no step-up group", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: []string{userinfo.HumanGroup}, authAgo: time.Minute})
		}, want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_missing: no auth_time", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, noAuth: true})
		}, want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_missing: not human", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, principal: jwtutil.PrincipalService})
		}, want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_missing: a delegated token (act)", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, act: &jwtutil.Actor{Sub: "svc", Principal: jwtutil.PrincipalService}})
		}, want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_missing: a break-glass style token (aud krateo-pam)", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, audience: []string{"krateo-pam"}})
		}, want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_missing: a scoped/delegated style token (aud and act)", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, audience: []string{"krateo-x"},
				act: &jwtutil.Actor{Sub: "svc", Principal: jwtutil.PrincipalService}})
		}, want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_missing: any other aud", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, audience: []string{aud}})
		}, want: "stepup_missing", code: 403, denial: audit.DenialReasonStepUpRequired},
		{name: "stepup_stale: older than the audience's 5m", bearer: func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, authAgo: 6 * time.Minute})
		}, want: "stepup_stale", code: 403, denial: audit.DenialReasonStaleAuthentication},
		{name: "audience_not_allowed: not listed", bearer: (*fixture).fresh, contentType: "application/x-www-form-urlencoded", body: "audience=nope",
			want: "audience_not_allowed", code: 403, denial: audit.DenialReasonAudienceNotAllowed},
		{name: "audience_not_allowed: krateo-pam", bearer: (*fixture).fresh, contentType: "application/x-www-form-urlencoded", body: "audience=krateo-pam",
			want: "audience_not_allowed", code: 403, denial: audit.DenialReasonAudienceNotAllowed},
		{name: "audience_not_allowed: a case variant", bearer: (*fixture).fresh, contentType: "application/x-www-form-urlencoded", body: "audience=" + strings.ToUpper(aud),
			want: "audience_not_allowed", code: 403, denial: audit.DenialReasonAudienceNotAllowed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, nil)
			ct, body := c.contentType, c.body
			if body == "" {
				ct, body = "application/x-www-form-urlencoded", url.Values{"audience": {aud}}.Encode()
			}
			res := f.do(c.bearer(f), ct, body)
			require.Equal(t, c.code, res.code, res.body)
			assert.Equal(t, c.want, res.cause)
			assert.NotContains(t, res.body, "access_token")
			res.assertClean(t)
			if c.want == "token_missing" {
				assert.Equal(t, `Bearer realm="krateo"`, res.headers.Get("WWW-Authenticate"))
			}
			if c.want == "token_invalid" {
				// No one is established: a refused sign-in, with the token's
				// verdict and nothing of the token (authn#254).
				recs := f.audits.Records()
				require.Len(t, recs, 1)
				audittest.AssertConformant(t, audit.WriterRequest, recs[0])
				assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(recs[0], "krateo.audit.outcome"))
				assert.Equal(t, audit.DenialReasonSubjectTokenInvalid, auditlogtest.String(recs[0], "krateo.audit.denial_reason"))
				assert.Empty(t, auditlogtest.String(recs[0], "user.name"))
			} else if c.denial == "" {
				assert.Zero(t, f.count(), "no verified requester, no record")
			} else {
				rec := f.rec()
				assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(rec, "krateo.audit.outcome"))
				assert.Equal(t, c.denial, auditlogtest.String(rec, "krateo.audit.denial_reason"))
				assert.Equal(t, person, auditlogtest.String(rec, "user.name"))
			}

			// The control: the same exchange, minus the defect, passes.
			g := newFixture(t, nil)
			ok := g.exchange(g.fresh(), aud)
			require.Equal(t, http.StatusOK, ok.code, ok.body)
		})
	}
}

// A refusal is never an issued token, and 404 for a wrong method is not ours.
func TestExchangeFailedWhenTheTokenCannotBeSigned(t *testing.T) {
	f := newFixture(t, func(o *Options) {
		o.createToken = func(jwtutil.CreateTokenOptions) (string, error) { return "", errors.New("signer broke") }
	})
	res := f.exchange(f.fresh(), aud)
	require.Equal(t, http.StatusInternalServerError, res.code, res.body)
	assert.Equal(t, "exchange_failed", res.cause)
	assert.NotContains(t, res.body["message"], "signer broke", "the private reason never reaches the answer")
	assert.Contains(t, res.logs.String(), "signer broke", "it is logged: plumbing's signing errors carry no identity")
	res.assertClean(t)
	rec := f.rec()
	assert.Equal(t, audit.OutcomeFailure, auditlogtest.String(rec, "krateo.audit.outcome"))
}

// The previous keys verify an input token too.
//
// okf-feature: signing-key-rotation
func TestPreviousKeyVerifies(t *testing.T) {
	old, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f := newFixture(t, func(o *Options) { o.PreviousKeys = []jwks.Key{{KID: "old", Pub: &old.PublicKey}} })
	tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{Username: person, Groups: stepUpGroups, Duration: 10 * time.Minute,
		KeyID: "old", PrivateKey: old, Principal: jwtutil.PrincipalHuman, AuthTime: time.Now().Add(-time.Minute)})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, f.exchange(tok, aud).code)
}

// The window is the entry's own, and its bounds are inclusive of the age limit.
func TestStepUpMaxAgeIsPerAudience(t *testing.T) {
	f := newFixture(t, nil)
	tok := f.token(tokenOpts{groups: stepUpGroups, authAgo: 7 * time.Minute})
	assert.Equal(t, "stepup_stale", f.exchange(tok, aud).cause, "5m audience")
	assert.Equal(t, http.StatusOK, f.exchange(tok, "other").code, "10m audience, the same token")
}

func TestFutureAuthTimeIsRefused(t *testing.T) {
	// The check clock runs 2 minutes behind the signer, so the token's
	// auth_time (1 minute ago on the signer) is 1 minute in its future.
	f := newFixture(t, func(o *Options) { o.Now = func() time.Time { return time.Now().Add(-2 * time.Minute) } })
	res := f.exchange(f.fresh(), aud)
	assert.Equal(t, http.StatusForbidden, res.code)
	assert.Equal(t, "stepup_missing", res.cause)
	assert.Equal(t, audit.DenialReasonStepUpRequired, auditlogtest.String(f.rec(), "krateo.audit.denial_reason"))

	// Control: on the signer's own clock the same kind of token is exchanged.
	ok := newFixture(t, nil)
	assert.Equal(t, http.StatusOK, ok.exchange(ok.fresh(), aud).code)
}

func TestRouteNeedsAnAllowList(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, err := Route(Options{Config: &Config{}, PrivateKey: key, KeyID: kid})
	assert.Error(t, err)
	_, err = Route(Options{PrivateKey: key, KeyID: kid})
	assert.Error(t, err)
	_, err = Route(Options{Config: &Config{Audiences: []Audience{{Audience: "krateo-pam", TTL: time.Minute, StepUpMaxAge: time.Minute}}}, PrivateKey: key, KeyID: kid})
	assert.Error(t, err, "a reserved audience is refused in code too")
}

// The exchange's record and /delegate's are told apart, and the exchange's
// names no object.
func TestExchangeRecordIsNotDelegates(t *testing.T) {
	f := newFixture(t, nil)
	require.Equal(t, http.StatusOK, f.exchange(f.fresh(), aud).code)
	rec := f.rec()
	assert.Equal(t, "token.exchange", auditlogtest.String(rec, "krateo.action"))
	assert.NotEqual(t, auditlog.ActionDelegate, auditlog.ActionTokenExchange)
	assert.Equal(t, Path, auditlogtest.String(rec, "url.path"))
	for _, kv := range auditlogtest.Keys(rec) {
		assert.False(t, strings.HasPrefix(kv, "krateo.audit.object_ref"), "object_ref key %s", kv)
	}
}

// secretLookup is a NameLookup over one Secret under any name.
type secretLookup struct {
	sec *corev1.Secret
	err error
}

func (secretLookup) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (l secretLookup) SessionSecret(context.Context, string) (*corev1.Secret, error) {
	return l.sec, l.err
}
func (l secretLookup) Secret(context.Context, string) (*corev1.Secret, error) { return l.sec, l.err }
func (l secretLookup) Provisioned(context.Context, string) (bool, error)      { return false, nil }
func (l secretLookup) BoundAsUser(context.Context, string) (bool, error)      { return false, nil }

// authn#260: a token issued before the person's valid-after is refused 401
// SessionEnded, audited as denied; one issued after passes; an unreadable
// Secret is a 503 and no token.
//
// okf-feature: end-and-block
func TestAnEndedSessionsTokenIsNotExchanged(t *testing.T) {
	sec := func(limit time.Time) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "x", Annotations: map[string]string{
			storage.UsernameAnnotation:     person,
			endpoints.ValidAfterAnnotation: limit.UTC().Format(time.RFC3339),
		}}}
	}
	// Legacy naming: the Secret is read by name and counts when claimed.
	claimed := func(s *corev1.Secret) *corev1.Secret {
		s.Annotations[storage.ClaimAnnotation] = storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub")
		return s
	}
	f := newFixture(t, func(o *Options) {
		o.Lookup = secretLookup{sec: claimed(sec(time.Now().Add(time.Hour)))}
	})
	res := f.exchange(f.fresh(), aud)
	assert.Equal(t, http.StatusUnauthorized, res.code)
	assert.Equal(t, string(status.CauseSessionEnded), res.cause)
	assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(f.rec(), "krateo.audit.outcome"))

	f = newFixture(t, func(o *Options) {
		o.Lookup = secretLookup{sec: claimed(sec(time.Now().Add(-time.Hour)))}
	})
	assert.Equal(t, http.StatusOK, f.exchange(f.fresh(), aud).code)

	f = newFixture(t, func(o *Options) { o.Lookup = secretLookup{err: errors.New("down")} })
	res = f.exchange(f.fresh(), aud)
	assert.Equal(t, http.StatusServiceUnavailable, res.code)
	assert.NotContains(t, res.body, "access_token")
}
