package delegate

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

const reviewOK = `{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview",
	"status":{"authenticated":true,"audiences":["authn"],
	"user":{"username":"system:serviceaccount:krateo-system:agent"}}}`

// mapping is the agent's ServiceAccount mapping, with delegation as given
// (empty: none).
func mapping(delegation string) string { return mappingAs(delegation, "") }

// mappingAs is mapping with spec.principal set (empty: unset).
func mappingAs(delegation, principal string) string {
	spec := `"serviceAccountRef":{"namespace":"krateo-system","name":"agent"},"groups":["krateo:agents"]`
	if delegation != "" {
		spec += `,"delegation":` + delegation
	}
	if principal != "" {
		spec += `,"principal":"` + principal + `"`
	}
	return `{"apiVersion":"serviceaccount.authn.krateo.io/v1alpha1","kind":"ServiceAccountList","items":[` +
		`{"metadata":{"name":"kagent","namespace":"krateo-system"},"spec":{` + spec + `}}]}`
}

// apiserver answers the TokenReview and the mapping list, and counts calls.
func apiserver(t *testing.T, mappings string) (*rest.Config, *atomic.Int32) {
	return apiserverWith(t, reviewOK, http.StatusOK, mappings)
}

// apiserverWith is apiserver with the TokenReview's answer, and the mapping
// list's status code, as given. A non-200 list answers with a Status of that code.
func apiserverWith(t *testing.T, review string, mappingsCode int, mappings string) (*rest.Config, *atomic.Int32) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/apis/authentication.k8s.io/v1/tokenreviews":
			_, _ = w.Write([]byte(review))
		case r.Method == http.MethodGet && r.URL.Path == "/apis/serviceaccount.authn.krateo.io/v1alpha1/namespaces/krateo-system/serviceaccounts":
			if mappingsCode != http.StatusOK {
				w.WriteHeader(mappingsCode)
				_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"boom","code":%d}`, mappingsCode)
				return
			}
			_, _ = w.Write([]byte(mappings))
		default:
			t.Errorf("unexpected apiserver call: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL}, &calls
}

type keys struct{ current, previous, stranger *rsa.PrivateKey }

func newKeys(t *testing.T) keys {
	t.Helper()
	gen := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return k
	}
	return keys{gen(), gen(), gen()}
}

func (k keys) route(rc *rest.Config) http.Handler {
	return Route(rc, Options{
		PrivateKey:   k.current,
		KeyID:        "current",
		PreviousKeys: []jwks.Key{{KID: "previous", Pub: &k.previous.PublicKey}},
		Lookup:       everyoneSignedIn{},
		Generator:    &fakeGenerator{},
	}).Handler()
}

// recorded is route with an audit Recorder, served as main serves it.
func (k keys) recorded(t *testing.T, rc *rest.Config) (http.Handler, *audittest.Recorder) {
	audit, records := auditlogtest.New(t)
	return auditlog.Middleware(Route(rc, Options{
		PrivateKey:   k.current,
		KeyID:        "current",
		PreviousKeys: []jwks.Key{{KID: "previous", Pub: &k.previous.PublicKey}},
		Audit:        audit,
		Lookup:       everyoneSignedIn{},
		Generator:    &fakeGenerator{},
	}).Handler()), records
}

// token is alice's authn token, as a person's sign-in issues it.
func token(t *testing.T, key *rsa.PrivateKey, kid string, ttl time.Duration, act *jwtutil.Actor) string {
	return tokenAs(t, key, kid, ttl, act, jwtutil.PrincipalHuman)
}

// tokenAs is token with the given principal claim (empty: none, as authn
// before 0.39 issued it).
func tokenAs(t *testing.T, key *rsa.PrivateKey, kid string, ttl time.Duration, act *jwtutil.Actor, p jwtutil.Principal) string {
	t.Helper()
	return mint(t, "alice", []string{"devs", userinfo.HumanGroup, "krateo:loa:2"}, key, kid, ttl, act, p)
}

// mint signs an authn token expiring ttl from now. plumbing's CreateToken
// refuses a duration that isn't positive (v1.143.0), so a token that has
// already expired, which only a test needs, is signed directly with the same
// claims and an exp in the past.
func mint(t *testing.T, user string, groups []string, key *rsa.PrivateKey, kid string, ttl time.Duration, act *jwtutil.Actor, p jwtutil.Principal) string {
	t.Helper()
	if ttl > 0 {
		tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{
			Username: user, Groups: groups, Duration: ttl,
			KeyID: kid, PrivateKey: key, Act: act, Principal: p,
		})
		require.NoError(t, err)
		return tok
	}
	now := time.Now()
	tk := jwt.NewWithClaims(jwt.SigningMethodRS256, jwtutil.KrateoClaims{
		UserInfo: jwtutil.UserInfo{Username: user, Groups: groups, Act: act, Principal: p},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "krateo.io", ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), Subject: user,
		},
	})
	tk.Header["kid"] = kid
	tok, err := tk.SignedString(key)
	require.NoError(t, err)
	return tok
}

func exchange(h http.Handler, bearer string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func form(subject string) url.Values {
	return url.Values{"grant_type": {GrantType}, "subject_token_type": {TokenTypeJWT}, "subject_token": {subject}}
}

func cause(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var st struct {
		Details struct {
			Causes []struct {
				Reason string `json:"reason"`
			} `json:"causes"`
		} `json:"details"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st), rec.Body.String())
	require.NotEmpty(t, st.Details.Causes, rec.Body.String())
	return st.Details.Causes[0].Reason
}

type exchanged struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
}

func issued(t *testing.T, k keys, rec *httptest.ResponseRecorder) (exchanged, jwtutil.UserInfo) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out exchanged
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	nfo, err := jwtutil.Validate(&k.current.PublicKey, out.AccessToken)
	require.NoError(t, err)
	return out, nfo
}

// A service that opted in gets a token naming the person as subject and
// itself as actor, without the person's step-up group, as RFC 8693 answers it.
//
// okf-feature: delegation
func TestDelegationIssuesActorToken(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	h, records := k.recorded(t, rc)
	rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))

	// One conformant record: the actor, acting for alice, through its mapping (AUDIT-4).
	r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
	assert.Equal(t, "authn.delegate", auditlogtest.String(r, "krateo.action"))
	assert.Equal(t, "success", auditlogtest.String(r, "krateo.audit.outcome"))
	assert.Equal(t, "kagent", auditlogtest.String(r, "user.name"))
	assert.Equal(t, "alice", auditlogtest.String(r, "krateo.audit.on_behalf_of.user.name"))
	assert.Equal(t, "serviceaccounts", auditlogtest.String(r, "krateo.audit.object_ref.resource"))

	out, nfo := issued(t, k, rec)
	assert.Equal(t, TokenTypeJWT, out.IssuedTokenType)
	assert.Equal(t, "Bearer", out.TokenType)
	assert.InDelta(t, DefaultTTL.Seconds(), out.ExpiresIn, 2)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	assert.Equal(t, "alice", nfo.Username)
	assert.Equal(t, []string{"devs", userinfo.DelegatedGroup}, nfo.Groups, "a step-up group never passes through delegation; the delegated marker is added")
	assert.Equal(t, &jwtutil.Actor{Sub: "kagent", Principal: jwtutil.PrincipalService}, nfo.Act,
		"a mapping that declares no principal acts as a service")
	assert.Equal(t, []string{"kagent", "alice"}, nfo.DelegationChain())
	assert.Equal(t, jwtutil.PrincipalHuman, nfo.Principal, "the subject keeps its own kind")
}

// A person's token carries krateo:principal:human (and, after a step-up,
// krateo:loa:2). Delegation of an ordinary person still works: both are
// stripped, so neither the delegated certificate's groups (what the generator
// is asked to mint) nor the delegated token's carry either.
//
// okf-feature: delegation
func TestDelegationStripsThePersonsMarkers(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	gen := &fakeGenerator{}
	h := Route(rc, Options{PrivateKey: k.current, KeyID: "current", Lookup: everyoneSignedIn{}, Generator: gen}).Handler()

	// The person's token, as a sign-in issues it: the marker, and no step-up.
	signIn, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{
		Username: "alice", Groups: []string{"devs", userinfo.HumanGroup}, Duration: time.Hour,
		KeyID: "current", PrivateKey: k.current, Principal: jwtutil.PrincipalHuman,
		AuthTime: time.Now().Add(-time.Minute), AuthenticationMethods: []string{"password", "otp"},
	})
	require.NoError(t, err)

	for name, subject := range map[string]string{
		"a sign-in token":        signIn,
		"a step-up token (both)": token(t, k.current, "current", time.Hour, nil),
	} {
		t.Run(name, func(t *testing.T) {
			before := len(gen.calls)
			rec := exchange(h, "projected-sa-token", form(subject))
			out, nfo := issued(t, k, rec)

			assert.Equal(t, []string{"devs", userinfo.DelegatedGroup}, nfo.Groups, "the delegated token's groups")
			claims, err := jwtutil.ValidateClaimsWithKeySource(jwtutil.NewStaticKeySource(&k.current.PublicKey), out.AccessToken)
			require.NoError(t, err)
			assert.True(t, claims.AuthenticationMethods.IsZero(), "how the person signed in is theirs, not the actor's")
			assert.Nil(t, claims.AuthTime)
			require.Len(t, gen.calls, before+1)
			assert.Equal(t, []string{"devs", userinfo.DelegatedGroup}, gen.calls[before].groups, "the delegated certificate's groups")
		})
	}
}

// The actor's link carries the kind its mapping declares; the subject's
// kind is copied from its verified token, and a subject token without one
// (from authn before 0.39) yields a delegated token without one.
func TestDelegationCarriesPrincipals(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mappingAs(`{"allowed":true}`, "agent"))

	_, nfo := issued(t, k, exchange(k.route(rc), "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil))))
	assert.Equal(t, jwtutil.PrincipalHuman, nfo.Principal)
	assert.Equal(t, &jwtutil.Actor{Sub: "kagent", Principal: jwtutil.PrincipalAgent}, nfo.Act)
	assert.Equal(t, jwtutil.PrincipalAgent, nfo.ActorPrincipal())

	_, nfo = issued(t, k, exchange(k.route(rc), "projected-sa-token", form(tokenAs(t, k.current, "current", time.Hour, nil, ""))))
	assert.Equal(t, jwtutil.Principal(""), nfo.Principal, "never guessed")
	assert.Equal(t, jwtutil.PrincipalAgent, nfo.ActorPrincipal())
}

// A delegated token never outlives the person's own token.
//
// okf-feature: delegation
func TestDelegationNeverOutlivesTheSubject(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	rec := exchange(k.route(rc), "projected-sa-token", form(token(t, k.current, "current", 5*time.Minute, nil)))

	out, _ := issued(t, k, rec)
	assert.LessOrEqual(t, out.ExpiresIn, int64(300))
	assert.Greater(t, out.ExpiresIn, int64(290))
}

// Exchanging a delegated token again nests the chain, current actor first.
//
// okf-feature: delegation
func TestDelegationNestsAChain(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	subject := token(t, k.current, "current", time.Hour, &jwtutil.Actor{Sub: "portal-agent", Principal: jwtutil.PrincipalAgent})
	_, nfo := issued(t, k, exchange(k.route(rc), "projected-sa-token", form(subject)))

	assert.Equal(t, &jwtutil.Actor{Sub: "kagent", Principal: jwtutil.PrincipalService,
		Act: &jwtutil.Actor{Sub: "portal-agent", Principal: jwtutil.PrincipalAgent}}, nfo.Act,
		"the earlier links keep their kinds")
	assert.Equal(t, []string{"kagent", "portal-agent", "alice"}, nfo.DelegationChain())
}

// A token signed before a key rotation is still accepted as the subject.
//
// okf-feature: signing-key-rotation
func TestDelegationAcceptsAPreviousKey(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	_, nfo := issued(t, k, exchange(k.route(rc), "projected-sa-token", form(token(t, k.previous, "previous", time.Hour, nil))))
	assert.Equal(t, "alice", nfo.Username)
}

// Refusals: each carries its cause, and none issues a token.
// A signing failure after every check passed is a failure record of the
// issuance, with no status code: authn itself failed.
func TestDelegationSigningFailureIsRecorded(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	audit, records := auditlogtest.New(t)
	// A key far too small to sign a JWT: every signature with it fails. The
	// subject token verifies through the previous key, so only the signing fails.
	tiny := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: big.NewInt(3233), E: 17},
		D:         big.NewInt(2753),
		Primes:    []*big.Int{big.NewInt(61), big.NewInt(53)},
	}
	h := auditlog.Middleware(Route(rc, Options{
		PrivateKey:   tiny,
		KeyID:        "current",
		PreviousKeys: []jwks.Key{{KID: "previous", Pub: &k.previous.PublicKey}},
		Audit:        audit,
		Lookup:       everyoneSignedIn{},
		Generator:    &fakeGenerator{},
	}).Handler())
	rec := exchange(h, "projected-sa-token", form(token(t, k.previous, "previous", time.Hour, nil)))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
	assert.Equal(t, "failure", auditlogtest.String(r, "krateo.audit.outcome"))
	assert.Equal(t, "alice", auditlogtest.String(r, "krateo.audit.on_behalf_of.user.name"))
	for _, kv := range audittest.Attributes(r) {
		assert.NotEqual(t, "http.response.status_code", string(kv.Key), "no authority answered")
	}
}

// An authenticated actor whose mapping doesn't allow delegation is a denied
// record of that mapping; a caller with no bearer at all is not recorded.
func TestDelegationRefusalsAreRecorded(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":false}`))
	h, records := k.recorded(t, rc)
	rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
	assert.Equal(t, "denied", auditlogtest.String(r, "krateo.audit.outcome"))
	assert.Equal(t, "kagent", auditlogtest.String(r, "krateo.audit.object_ref.name"))

	h, records = k.recorded(t, rc)
	rec = exchange(h, "", form(token(t, k.current, "current", time.Hour, nil)))
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Empty(t, records.Records(), "no actor was verified, so there is no record")
}

// okf-feature: delegation
func TestDelegationRefusals(t *testing.T) {
	k := newKeys(t)
	valid := func(t *testing.T) string { return token(t, k.current, "current", time.Hour, nil) }
	for _, tc := range []struct {
		name     string
		mappings string
		bearer   string
		form     func(t *testing.T) url.Values
		code     int
		cause    string
		apiCalls bool
		reason   string // the record's denial_reason, when the actor was verified
	}{
		{name: "no bearer", mappings: mapping(`{"allowed":true}`), form: func(t *testing.T) url.Values { return form(valid(t)) },
			code: http.StatusUnauthorized, cause: "MissingBearer"},
		{name: "wrong grant type", mappings: mapping(`{"allowed":true}`), bearer: "sa",
			form: func(t *testing.T) url.Values {
				f := form(valid(t))
				f.Set("grant_type", "client_credentials")
				return f
			},
			code: http.StatusBadRequest, cause: "UnsupportedGrantType"},
		{name: "unsupported subject token type", mappings: mapping(`{"allowed":true}`), bearer: "sa",
			form: func(t *testing.T) url.Values {
				f := form(valid(t))
				f.Set("subject_token_type", "urn:ietf:params:oauth:token-type:id_token")
				return f
			},
			code: http.StatusBadRequest, cause: "UnsupportedSubjectToken"},
		{name: "an access token, but the mapping lists no identity provider (authn#155)", mappings: mapping(`{"allowed":true}`), bearer: "sa",
			form: func(t *testing.T) url.Values {
				f := form(valid(t))
				f.Set("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")
				return f
			},
			code: http.StatusForbidden, cause: "DelegationNotAllowed", apiCalls: true, reason: "delegation_not_allowed"},
		{name: "no subject token", mappings: mapping(`{"allowed":true}`), bearer: "sa",
			form: func(*testing.T) url.Values { return form("") },
			code: http.StatusBadRequest, cause: "MissingSubjectToken"},
		{name: "service not opted in", mappings: mapping(""), bearer: "sa",
			form: func(t *testing.T) url.Values { return form(valid(t)) },
			code: http.StatusForbidden, cause: "DelegationNotAllowed", apiCalls: true, reason: "delegation_not_allowed"},
		{name: "opt-in set to false", mappings: mapping(`{"allowed":false}`), bearer: "sa",
			form: func(t *testing.T) url.Values { return form(valid(t)) },
			code: http.StatusForbidden, cause: "DelegationNotAllowed", apiCalls: true, reason: "delegation_not_allowed"},
		{name: "subject signed by another key", mappings: mapping(`{"allowed":true}`), bearer: "sa",
			form: func(t *testing.T) url.Values { return form(token(t, k.stranger, "current", time.Hour, nil)) },
			code: http.StatusUnauthorized, cause: "SubjectTokenInvalid", apiCalls: true, reason: "subject_token_invalid"},
		{name: "subject signed with a kid authn has no key for (a retired one)", mappings: mapping(`{"allowed":true}`), bearer: "sa",
			form: func(t *testing.T) url.Values { return form(token(t, k.current, "retired", time.Hour, nil)) },
			code: http.StatusUnauthorized, cause: "SubjectTokenInvalid", apiCalls: true, reason: "subject_token_invalid"},
		{name: "subject expired", mappings: mapping(`{"allowed":true}`), bearer: "sa",
			form: func(t *testing.T) url.Values { return form(token(t, k.current, "current", -time.Minute, nil)) },
			code: http.StatusUnauthorized, cause: "SubjectTokenInvalid", apiCalls: true, reason: "subject_token_expired"},
		{name: "subject about to expire", mappings: mapping(`{"allowed":true}`), bearer: "sa",
			form: func(t *testing.T) url.Values { return form(token(t, k.current, "current", 500*time.Millisecond, nil)) },
			code: http.StatusUnauthorized, cause: "SubjectTokenInvalid", apiCalls: true, reason: "subject_token_expired"},
		{name: "chain deeper than the mapping allows", mappings: mapping(`{"allowed":true,"maxDepth":1}`), bearer: "sa",
			form: func(t *testing.T) url.Values {
				return form(token(t, k.current, "current", time.Hour, &jwtutil.Actor{Sub: "portal-agent"}))
			},
			code: http.StatusForbidden, cause: "DelegationTooDeep", apiCalls: true, reason: "delegation_too_deep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, calls := apiserver(t, tc.mappings)
			h, records := k.recorded(t, rc)
			rec := exchange(h, tc.bearer, tc.form(t))
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, tc.cause, cause(t, rec))
			assert.NotContains(t, rec.Body.String(), `"access_token":`, "no token is issued")
			if !tc.apiCalls {
				assert.Zero(t, calls.Load(), "a malformed request is refused before the apiserver is asked")
				assert.Empty(t, records.Records(), "no actor was verified, so there is no record")
				return
			}
			// The actor is verified: every refusal of it is one denied record of
			// the issuance (AUDIT-4), whichever check refused it.
			r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
			assert.Equal(t, "denied", auditlogtest.String(r, "krateo.audit.outcome"))
			assert.Equal(t, "create", auditlogtest.String(r, "krateo.audit.verb"))
			assert.Equal(t, "token", auditlogtest.String(r, "krateo.audit.object_ref.subresource"))
			assert.Equal(t, "kagent", auditlogtest.String(r, "krateo.audit.object_ref.name"))
			// Every refusal of a verified actor names the schema's reason.
			require.NotEmpty(t, tc.reason, "a recorded refusal needs its expected reason")
			assert.Equal(t, tc.reason, auditlogtest.String(r, "krateo.audit.denial_reason"))
		})
	}
}

// An actor the TokenReview verified is a record under authn.delegate however
// authn refused or failed it at its mapping (authn#132), with the same shape
// as on /serviceaccount/login; one refused before that, the wrong audience
// included, is no record.
func TestActorRefusalsAfterVerificationAreRecorded(t *testing.T) {
	const agent = "system:serviceaccount:krateo-system:agent"
	k := newKeys(t)
	empty := `{"apiVersion":"serviceaccount.authn.krateo.io/v1alpha1","kind":"ServiceAccountList","items":[]}`
	two := strings.Replace(mapping(`{"allowed":true}`), `}}]}`,
		`}},{"metadata":{"name":"kagent-2","namespace":"krateo-system"},"spec":{"serviceAccountRef":{"namespace":"krateo-system","name":"agent"}}}]}`, 1)
	for _, tc := range []struct {
		name                  string
		review                string
		mappingsCode          int
		mappings              string
		user, outcome, reason string
		status                string
	}{
		{name: "wrong audience: not verified for authn", review: `{"kind":"TokenReview","status":{"authenticated":true,
			"audiences":["kube-apiserver"],"user":{"username":"` + agent + `"}}}`, mappingsCode: http.StatusOK, mappings: empty},
		{name: "not a service account", review: `{"kind":"TokenReview","status":{"authenticated":true,"audiences":["authn"],"user":{"username":"alice"}}}`,
			mappingsCode: http.StatusOK, mappings: empty, user: "alice", outcome: "denied", reason: "not_a_service_account"},
		{name: "no mapping", review: reviewOK, mappingsCode: http.StatusOK, mappings: empty,
			user: agent, outcome: "denied", reason: "no_mapping"},
		{name: "ambiguous mapping", review: reviewOK, mappingsCode: http.StatusOK, mappings: two,
			user: agent, outcome: "denied", reason: "ambiguous_mapping"},
		{name: "the lookup is refused by the apiserver", review: reviewOK, mappingsCode: http.StatusForbidden,
			user: agent, outcome: "failure", status: "403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _ := apiserverWith(t, tc.review, tc.mappingsCode, tc.mappings)
			h, records := k.recorded(t, rc)
			rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))
			require.NotEqual(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), `"access_token":`)
			if tc.user == "" {
				assert.Empty(t, records.Records(), "an actor refused before verification is no record")
				return
			}
			// Incomplete by design, each gap marked: with no mapping, neither the
			// actor's class (a mapping declares it) nor a verb is known.
			r := records.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, r,
				audittest.AllowIncomplete("krateo.audit.actor_class", audit.KeyVerb, "http.request.method", "krateo.audit.preview"))
			assert.Equal(t, "authn.delegate", auditlogtest.String(r, "krateo.action"))
			assert.Equal(t, tc.user, auditlogtest.String(r, "user.name"))
			assert.Equal(t, tc.outcome, auditlogtest.String(r, "krateo.audit.outcome"))
			assert.Equal(t, tc.reason, auditlogtest.String(r, "krateo.audit.denial_reason"))
			assert.Equal(t, "serviceaccounts", auditlogtest.String(r, "krateo.audit.object_ref.resource"))
			assert.Empty(t, auditlogtest.String(r, "krateo.audit.object_ref.name"), "no mapping can be named")
			var status string
			for _, kv := range audittest.Attributes(r) {
				if string(kv.Key) == "http.response.status_code" {
					status = kv.Value.String()
				}
			}
			assert.Equal(t, tc.status, status, "the apiserver's answer to the lookup, never authn's own")
		})
	}
}
