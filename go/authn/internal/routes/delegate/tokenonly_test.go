package delegate

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tokenOnly lists two audiences, one of them without a credential.
const tokenOnly = `{"allowed":true,"audiences":["events.krateo-system","tools.krateo-system"],"tokenOnlyAudiences":["events.krateo-system"]}`

func formFor(subject, audience string) url.Values {
	f := form(subject)
	if audience != "" {
		f.Set("audience", audience)
	}
	return f
}

// A token for one of tokenOnlyAudiences is the same token, issued without a
// credential: the checks run on the same identity, nothing is minted, and only
// the delegation is recorded. Any other token still gets its credential.
func TestATokenOnlyAudienceGetsNoCredential(t *testing.T) {
	for name, tc := range map[string]struct {
		mapping, audience string
		credential        bool
	}{
		"token only":               {tokenOnly, "events.krateo-system", false},
		"another audience":         {tokenOnly, "tools.krateo-system", true},
		"no audience":              {tokenOnly, "", true},
		"none listed as such":      {`{"allowed":true,"audiences":["events.krateo-system"]}`, "events.krateo-system", true},
		"an empty tokenOnly entry": {`{"allowed":true,"tokenOnlyAudiences":[""]}`, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			k := newKeys(t)
			rc, _ := apiserver(t, mapping(tc.mapping))
			gen := &fakeGenerator{}
			h, records := k.withGenerator(t, rc, everyoneSignedIn{}, gen)

			out, nfo := issued(t, k, exchange(h, "projected-sa-token", formFor(token(t, k.current, "current", time.Hour, nil), tc.audience)))
			assert.Equal(t, "alice", nfo.Username)
			assert.Equal(t, []string{"devs", userinfo.DelegatedGroup}, nfo.Groups)
			assert.Equal(t, []string{"kagent", "alice"}, nfo.DelegationChain())
			assert.InDelta(t, DefaultTTL.Seconds(), out.ExpiresIn, 2)
			claims := jwt.MapClaims{}
			_, _, err := jwt.NewParser().ParseUnverified(out.AccessToken, claims)
			require.NoError(t, err)
			aud, err := claims.GetAudience()
			require.NoError(t, err)
			if tc.audience == "" {
				assert.Empty(t, aud)
			} else {
				assert.Equal(t, jwt.ClaimStrings{tc.audience}, aud)
			}

			r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
			assert.Equal(t, audit.OutcomeSuccess, auditlogtest.String(r, "krateo.audit.outcome"))
			if tc.credential {
				auditlogtest.OnlyAction(t, records, auditlog.ActionDelegateCredential)
				assert.Len(t, gen.calls, 1)
				assert.Empty(t, gen.checks)
				return
			}
			assert.Len(t, records.Records(), 1, "no credential was written, so none is recorded")
			assert.Empty(t, gen.calls)
			require.Len(t, gen.checks, 1)
			assert.Equal(t, nfo.Groups, gen.checks[0].groups, "what is checked is what the token carries")
			assert.Equal(t, "alice", gen.checks[0].username)
			assert.Equal(t, "kagent", gen.checks[0].actor)
			assert.Equal(t, storage.StrategyOIDC, gen.checks[0].strategy)
		})
	}
}

// tokenOnlyAudiences allows nothing by itself: an audience must be in audiences.
func TestATokenOnlyAudienceMustBeAnAudience(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true,"audiences":["tools.krateo-system"],"tokenOnlyAudiences":["events.krateo-system"]}`))
	gen := &fakeGenerator{}
	h, _ := k.withGenerator(t, rc, everyoneSignedIn{}, gen)
	rec := exchange(h, "projected-sa-token", formFor(token(t, k.current, "current", time.Hour, nil), "events.krateo-system"))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "InvalidTarget", cause(t, rec))
	assert.Empty(t, gen.checks)
}

// The refusals of the credential's checks refuse a token without one alike.
func TestATokenOnlyExchangeIsRefusedAsAnyOther(t *testing.T) {
	refused := kubeconfig.Refused(kubeconfig.RefusalHeldLegacy,
		status.Refused(status.CauseUsernameUnavailable, errors.New("held")))
	for name, tc := range map[string]struct {
		lookup  kubeconfig.NameLookup
		gen     kubeconfig.Generator
		code    int
		outcome string
	}{
		"a refused identity": {everyoneSignedIn{}, &fakeGenerator{err: refused}, http.StatusForbidden, audit.OutcomeDenied},
		"a failed check":     {everyoneSignedIn{}, &fakeGenerator{err: errors.New("down")}, http.StatusInternalServerError, audit.OutcomeFailure},
		"no generator":       {everyoneSignedIn{}, nil, http.StatusInternalServerError, audit.OutcomeFailure},
		"no session Secret":  {secrets{}, &fakeGenerator{}, http.StatusForbidden, audit.OutcomeDenied},
	} {
		t.Run(name, func(t *testing.T) {
			k := newKeys(t)
			rc, _ := apiserver(t, mapping(tokenOnly))
			h, records := k.withGenerator(t, rc, tc.lookup, tc.gen)
			rec := exchange(h, "projected-sa-token", formFor(token(t, k.current, "current", time.Hour, nil), "events.krateo-system"))
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "access_token")
			assert.Equal(t, tc.outcome, auditlogtest.String(auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate), "krateo.audit.outcome"))
		})
	}
}

// An ended sign-in and a blocked person get no token, and there is no
// credential to delete (authn#260).
func TestATokenOnlyExchangeOfAnEndedSignIn(t *testing.T) {
	later := func() string { return time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339) }
	for name, tc := range map[string]struct {
		alice *aliceState
		code  int
		cause status.CauseType
	}{
		"ended":      {&aliceState{validAfter: later()}, http.StatusUnauthorized, status.CauseSessionEnded},
		"blocked":    {&aliceState{blocked: true}, http.StatusForbidden, status.CauseAccountBlocked},
		"unreadable": {&aliceState{readErr: errors.New("down")}, http.StatusInternalServerError, status.CauseIssuanceFailed},
	} {
		t.Run(name, func(t *testing.T) {
			k := newKeys(t)
			rc, _ := apiserver(t, mapping(tokenOnly))
			h := Route(rc, Options{PrivateKey: k.current, KeyID: "current", Lookup: tc.alice, Blocks: tc.alice, Generator: &fakeGenerator{},
				Discard: func(context.Context, storage.Written) error {
					t.Error("there is no credential to delete")
					return nil
				}}).Handler()
			rec := exchange(h, "projected-sa-token", formFor(token(t, k.current, "current", time.Hour, nil), "events.krateo-system"))
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, string(tc.cause), cause(t, rec))
			assert.NotContains(t, rec.Body.String(), "access_token")
		})
	}
}

// The end between the first check and the token, as a credential's wait has it.
type checkingGenerator struct {
	fakeGenerator
	meanwhile func()
}

func (g *checkingGenerator) CheckDelegated(s storage.Strategy, u userinfo.Info, actor string, opts ...kubeconfig.IssueOption) error {
	g.meanwhile()
	return g.fakeGenerator.CheckDelegated(s, u, actor, opts...)
}

func TestATokenOnlyExchangeEndedMeanwhile(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(tokenOnly))
	alice := &aliceState{}
	gen := &checkingGenerator{meanwhile: func() { alice.blocked = true }}
	h := Route(rc, Options{PrivateKey: k.current, KeyID: "current", Lookup: alice, Blocks: alice, Generator: gen,
		Discard: func(context.Context, storage.Written) error {
			t.Error("there is no credential to delete")
			return nil
		}}).Handler()
	rec := exchange(h, "projected-sa-token", formFor(token(t, k.current, "current", time.Hour, nil), "events.krateo-system"))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, string(status.CauseAccountBlocked), cause(t, rec))
}
