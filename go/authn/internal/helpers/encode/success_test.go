package encode

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// okf-feature: client-certificate
func TestTokenDuration(t *testing.T) {
	now := time.Now()

	tests := []struct {
		name      string
		requested time.Duration
		notAfter  time.Time
		want      time.Duration
	}{
		{
			name:      "no certificate leaves the request untouched",
			requested: time.Hour * 24,
			want:      time.Hour * 24,
		},
		{
			name:      "no request falls back to the default",
			requested: 0,
			want:      DefaultJwtDuration,
		},
		{
			// The signer honoured the request: nothing to clamp.
			name:      "certificate outlives the request",
			requested: time.Hour * 24,
			notAfter:  now.Add(time.Hour * 720),
			want:      time.Hour * 24,
		},
		{
			// The case that motivates the clamp: the signer's CA had two hours
			// left, so the 24h session would have outlived its credential.
			name:      "truncated certificate bounds the session",
			requested: time.Hour * 24,
			notAfter:  now.Add(time.Hour * 2),
			want:      time.Hour * 2,
		},
		{
			name:      "an unset request is clamped too",
			requested: 0,
			notAfter:  now.Add(time.Minute * 30),
			want:      time.Minute * 30,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tokenDuration(tc.requested, tc.notAfter)
			// time.Until moves between the table and the call.
			assert.InDelta(t, tc.want, got, float64(time.Second))
		})
	}
}

// A session must never outlive the credential it was issued with — assert it on
// the token that actually goes over the wire, not just on the helper.
//
// okf-feature: client-certificate
func TestSuccessClampsTokenToCertificate(t *testing.T) {
	notAfter := time.Now().Add(time.Hour * 2)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	require.NoError(t, Success(rec, []byte(`{"kind":"Config"}`), &Extras{
		UserInfo:      userinfo.NewDefaultUser("alice", "1", []string{"devs"}, userinfo.Extensions{}),
		JwtDuration:   time.Hour * 24,
		JwtPrivateKey: key,
		JwtKeyID:      "test-key",
		CertNotAfter:  notAfter,
		Principal:     jwtutil.PrincipalHuman,
	}))
	require.Equal(t, http.StatusOK, rec.Code)

	var out struct {
		AccessToken string `json:"accessToken"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotEmpty(t, out.AccessToken)

	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(out.AccessToken, claims)
	require.NoError(t, err)

	exp, err := claims.GetExpirationTime()
	require.NoError(t, err)
	assert.WithinDuration(t, notAfter, exp.Time, time.Second*2,
		"the token must expire with the certificate, not 24h later")
}

// A token that cannot be signed must never produce an empty 200 (#48):
// Success answers the request itself with a 500 Status whose cause is
// IssuanceFailed, and returns the error so the caller can log it.
//
// okf-feature: jwt-jwks
func TestSuccessAnswersIssuanceFailedWhenSigningFails(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	err = Success(rec, []byte(`{"kind":"Config"}`), &Extras{
		UserInfo:      userinfo.NewDefaultUser("cdc", "1", []string{"g"}, userinfo.Extensions{}),
		JwtDuration:   time.Hour,
		JwtPrivateKey: key,
		JwtKeyID:      "", // the signer refuses an empty key ID
		Principal:     jwtutil.PrincipalService,
	})
	require.Error(t, err)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var out struct {
		Kind    string `json:"kind"`
		Reason  string `json:"reason"`
		Details struct {
			Causes []struct {
				Reason  string `json:"reason"`
				Message string `json:"message"`
			} `json:"causes"`
		} `json:"details"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	assert.Equal(t, "Status", out.Kind)
	assert.Equal(t, "InternalError", out.Reason)
	require.Len(t, out.Details.Causes, 1)
	assert.Equal(t, "IssuanceFailed", out.Details.Causes[0].Reason)
	assert.Contains(t, out.Details.Causes[0].Message, "issuing access token")
	assert.NotContains(t, rec.Body.String(), "Config", "no kubeconfig in a failure")
}

// Every token carries the kind of identity its login set, as "principal",
// and a login that set none, or an unknown one, gets IssuanceFailed rather
// than a token without it.
//
// okf-feature: jwt-jwks
func TestSuccessSignsThePrincipal(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	extras := func(p jwtutil.Principal) *Extras {
		return &Extras{
			UserInfo:      userinfo.NewDefaultUser("alice", "1", []string{"devs"}, userinfo.Extensions{}),
			JwtDuration:   time.Hour,
			JwtPrivateKey: key,
			JwtKeyID:      "k",
			Principal:     p,
		}
	}

	for _, p := range []jwtutil.Principal{jwtutil.PrincipalHuman, jwtutil.PrincipalAgent, jwtutil.PrincipalController, jwtutil.PrincipalService} {
		rec := httptest.NewRecorder()
		require.NoError(t, Success(rec, nil, extras(p)))
		var out struct {
			AccessToken string `json:"accessToken"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		nfo, err := jwtutil.Validate(&key.PublicKey, out.AccessToken)
		require.NoError(t, err)
		assert.Equal(t, p, nfo.Principal)
	}

	for _, p := range []jwtutil.Principal{"", "robot"} {
		rec := httptest.NewRecorder()
		err := Success(rec, nil, extras(p))
		require.Error(t, err)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "IssuanceFailed")
		assert.Contains(t, rec.Body.String(), "principal")
		assert.NotContains(t, rec.Body.String(), "accessToken")
	}
}

// The strategy is what a login says about itself. Without one (a step-up) the
// key is absent, not empty, so a client can't mistake it for a session's.
func TestSuccessBodyStrategy(t *testing.T) {
	body, err := successBody(nil, &Extras{Strategy: &Strategy{Kind: "oidc", Name: "kc"}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"strategy":{"kind":"oidc","name":"kc"}}`, string(body))

	body, err = successBody(nil, &Extras{Strategy: &Strategy{Kind: "basic"}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"strategy":{"kind":"basic"}}`, string(body))

	body, err = successBody(nil, &Extras{})
	require.NoError(t, err)
	assert.JSONEq(t, `{}`, string(body))
}

// A certificate that has already expired leaves no life for the token: Success
// answers IssuanceFailed from its own check, and signs nothing (authn#215). A
// certificate with life left is the control.
//
// okf-feature: client-certificate
func TestSuccessRefusesACertificateThatHasExpired(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	extras := func(notAfter time.Time) *Extras {
		return &Extras{
			UserInfo:      userinfo.NewDefaultUser("alice", "1", []string{"devs"}, userinfo.Extensions{}),
			JwtDuration:   time.Hour,
			JwtPrivateKey: key,
			JwtKeyID:      "test-key",
			CertNotAfter:  notAfter,
			Principal:     jwtutil.PrincipalHuman,
		}
	}

	rec := httptest.NewRecorder()
	err = Success(rec, []byte(`{"kind":"Config"}`), extras(time.Now().Add(-time.Minute)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already expired")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "IssuanceFailed")
	assert.NotContains(t, rec.Body.String(), "accessToken")

	rec = httptest.NewRecorder()
	require.NoError(t, Success(rec, []byte(`{"kind":"Config"}`), extras(time.Now().Add(time.Hour))))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "accessToken")
}

// An AuthTime is signed as the token's auth_time claim, exactly as given in
// whole seconds; the zero time leaves it out. One more than the leeway after
// the token's issue time is refused by CreateToken, and Success answers that
// as an explicit IssuanceFailed (500) with a body, never an empty one.
// Each case reads the clock inside its own subtest.
func TestSuccessCarriesAuthTime(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		at      func(now time.Time) time.Time
		want    bool // the claim is signed
		refused bool
	}{
		"control: none":             {func(time.Time) time.Time { return time.Time{} }, false, false},
		"a minute ago":              {func(n time.Time) time.Time { return n.Add(-time.Minute) }, true, false},
		"3s ahead (skew) is signed": {func(n time.Time) time.Time { return n.Add(3 * time.Second) }, true, false},
		"a minute ahead is refused": {func(n time.Time) time.Time { return n.Add(time.Minute) }, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			at := tc.at(now)
			rec := httptest.NewRecorder()
			err := Success(rec, nil, &Extras{
				UserInfo:      userinfo.NewDefaultUser("alice", "1", []string{"devs"}, nil),
				JwtDuration:   time.Minute,
				JwtPrivateKey: key,
				JwtKeyID:      "k",
				Principal:     jwtutil.PrincipalHuman,
				AuthTime:      at,
			})
			if tc.refused {
				require.Error(t, err)
				assert.Equal(t, http.StatusInternalServerError, rec.Code)
				assert.Contains(t, rec.Body.String(), "IssuanceFailed", "an explicit refusal with a cause")
				assert.NotContains(t, rec.Body.String(), "accessToken")
				return
			}
			require.NoError(t, err)
			var out struct {
				AccessToken string `json:"accessToken"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
			claims := jwt.MapClaims{}
			_, _, err = jwt.NewParser().ParseUnverified(out.AccessToken, claims)
			require.NoError(t, err)
			if !tc.want {
				assert.NotContains(t, claims, "auth_time")
				return
			}
			assert.EqualValues(t, at.Unix(), claims["auth_time"])
		})
	}
}

// The previous sign-in is answered to the person and never signed into the token.
func TestSuccessBodyPreviousLogin(t *testing.T) {
	at := time.Date(2026, 12, 23, 11, 0, 0, 0, time.FixedZone("x", 3600))
	body, err := successBody(nil, &Extras{PreviousLogin: at})
	require.NoError(t, err)
	assert.JSONEq(t, `{"previousLogin":"2026-12-23T10:00:00Z"}`, string(body))

	body, err = successBody(nil, &Extras{})
	require.NoError(t, err)
	assert.JSONEq(t, `{}`, string(body))
}

// The token is signed before the sign-in is recorded, however long that takes:
// a sign-in ended while it is recorded has a token older than its valid-after.
func TestSuccessSignsBeforeItRecords(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	session := &corev1.Secret{}
	recorded, audited := 0, 0
	extras := &Extras{
		UserInfo:      userinfo.NewDefaultUser("alice", "1", []string{"devs"}, userinfo.Extensions{}),
		JwtDuration:   time.Hour,
		JwtPrivateKey: key,
		JwtKeyID:      "k",
		Principal:     jwtutil.PrincipalHuman,
	}
	rec := httptest.NewRecorder()
	extras.Audit = func() { audited++ }
	extras.Record = func() {
		recorded++
		assert.Equal(t, 1, audited, "the audit record goes first")
		assert.Zero(t, rec.Body.Len(), "nothing is answered yet")
		raw := endpoints.FormatValidAfter(time.Now().Add(time.Second))
		session.ObjectMeta = metav1.ObjectMeta{Annotations: map[string]string{endpoints.ValidAfterAnnotation: raw}}
		limit, err := time.Parse(time.RFC3339, raw)
		require.NoError(t, err)
		time.Sleep(time.Until(limit) + 50*time.Millisecond)
	}
	require.NoError(t, Success(rec, nil, extras))
	assert.Equal(t, 1, recorded)

	var out struct {
		AccessToken string `json:"accessToken"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(out.AccessToken, claims)
	require.NoError(t, err)
	iat, err := claims.GetIssuedAt()
	require.NoError(t, err)
	assert.Equal(t, endpoints.ValidAfterEnded, endpoints.CheckValidAfter(session, iat.Time))

	// No token, no sign-in to record; the credential's audit record is owed.
	extras.JwtKeyID = ""
	require.Error(t, Success(httptest.NewRecorder(), nil, extras))
	assert.Equal(t, 1, recorded)
	assert.Equal(t, 2, audited)
}
