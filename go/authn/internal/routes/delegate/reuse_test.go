package delegate

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// storedLookup reads alice's session as it stands, and the Secrets authn wrote.
type storedLookup struct {
	*aliceState
	api *secretsAPI
}

func (l storedLookup) Secret(_ context.Context, name string) (*corev1.Secret, error) {
	sec, _ := l.api.read(name)
	return sec, nil
}

// interrupted is a generator after whose answer something else happens, once.
type interrupted struct {
	kubeconfig.Generator
	meanwhile func()
}

func (g *interrupted) GenerateDelegated(s storage.Strategy, u userinfo.Info, actor, claim string, ttl time.Duration, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	out, err := g.Generator.GenerateDelegated(s, u, actor, claim, ttl, opts...)
	if f := g.meanwhile; f != nil {
		g.meanwhile = nil
		f()
	}
	return out, err
}

// reuseRoute is the route over the real generator, signer and store.
type reuseRoute struct {
	k         keys
	h         http.Handler
	route     *route
	api       *secretsAPI
	alice     *aliceState
	gen       *interrupted
	csrs      *[]string
	records   *audittest.Recorder
	discarded int
}

func newReuseRoute(t *testing.T) *reuseRoute {
	t.Helper()
	return newReuseRouteWith(t, `{"allowed":true}`, 0)
}

// newReuseRouteWith is newReuseRoute with the actor's delegation and
// Options.ReuseMinRemaining.
func newReuseRouteWith(t *testing.T, delegation string, minRemaining time.Duration) *reuseRoute {
	t.Helper()
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(delegation))
	api, storeRC := newSecretsAPI(t)
	signer, csrs := configtest.FakeSigner(t)
	alice := &aliceState{}
	lookup := storedLookup{alice, api}
	x := &reuseRoute{k: k, api: api, alice: alice, csrs: csrs}
	x.gen = &interrupted{Generator: kubeconfig.NewGenerator(storeRC, kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"),
		kubeconfig.Log(zerolog.Nop()), kubeconfig.Lookup(lookup),
		kubeconfig.Storage(storage.Default(storeRC)), kubeconfig.CSRClient(signer))}
	rec, records := auditlogtest.New(t)
	x.records = records
	x.route = Route(rc, Options{PrivateKey: k.current, KeyID: "current", Audit: rec, Lookup: lookup, Blocks: alice, Generator: x.gen,
		ReuseMinRemaining: minRemaining,
		Discard:           func(context.Context, storage.Written) error { x.discarded++; return nil }}).(*route)
	x.h = auditlog.Middleware(x.route.Handler())
	return x
}

// exchange exchanges a new token of alice's that lives life.
func (x *reuseRoute) exchange(t *testing.T, life time.Duration) (exchanged, jwtutil.UserInfo) {
	t.Helper()
	return issued(t, x.k, exchange(x.h, "projected-sa-token", form(token(t, x.k.current, "current", life, nil))))
}

// change edits the one stored credential.
func (x *reuseRoute) change(t *testing.T, edit func(*corev1.Secret)) {
	t.Helper()
	x.api.mu.Lock()
	defer x.api.mu.Unlock()
	require.Len(t, x.api.stored, 1)
	for name, sec := range x.api.stored {
		edit(&sec)
		x.api.stored[name] = sec
	}
}

// outcomes are the outcomes recorded for action, in order.
func (x *reuseRoute) outcomes(action string) (out []string) {
	for _, r := range x.records.Records() {
		if auditlogtest.String(r, "krateo.action") == action {
			out = append(out, auditlogtest.String(r, "krateo.audit.outcome"))
		}
	}
	return out
}

func (x *reuseRoute) assertHeld(t *testing.T, out exchanged, nfo jwtutil.UserInfo) {
	t.Helper()
	sec, ok := x.api.read(endpoints.DelegatedSecretName(nfo.Username, nfo.Act.Sub, nfo.Groups))
	require.True(t, ok)
	assert.Equal(t, endpoints.DelegatedCredentialHeld, endpoints.CheckDelegatedCredential(sec, nfo.Username, nfo.Act.Sub, nfo.Groups,
		time.Now().Add(time.Duration(out.ExpiresIn)*time.Second-time.Second)), "held for as long as the token lives")
}

// authn#321, end to end: a second exchange the stored credential covers requests
// no certificate, and what the caller gets is the same. Each exchange is
// recorded; an issuance only when there was one.
func TestAnExchangeTheStoredCredentialCoversRequestsNoCertificate(t *testing.T) {
	x := newReuseRoute(t)
	first, a := x.exchange(t, 5*time.Minute)
	require.Len(t, *x.csrs, 1)
	second, b := x.exchange(t, 5*time.Minute)
	assert.Len(t, *x.csrs, 1)
	assert.Equal(t, a.Groups, b.Groups)
	assert.InDelta(t, first.ExpiresIn, second.ExpiresIn, 2)
	x.assertHeld(t, first, a)
	x.assertHeld(t, second, b)
	assert.Equal(t, []string{audit.OutcomeSuccess, audit.OutcomeSuccess}, x.outcomes(auditlog.ActionDelegate))
	assert.Equal(t, []string{audit.OutcomeSuccess}, x.outcomes(auditlog.ActionDelegateCredential))
}

// A token of 15 minutes ends later than the certificate of the one before.
func TestALaterTokenGetsItsOwnCertificate(t *testing.T) {
	x := newReuseRoute(t)
	x.exchange(t, time.Hour)
	out, nfo := x.exchange(t, time.Hour)
	assert.Len(t, *x.csrs, 2)
	assert.InDelta(t, DefaultTTL.Seconds(), out.ExpiresIn, 2, "not cut to the stored certificate's")
	x.assertHeld(t, out, nfo)
}

// The person's sign-in is ended, or the person blocked, between the read of the
// stored credential and the answer: no token.
func TestASignInEndedWhileTheStoredCredentialIsUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		meanwhile func(*aliceState)
		code      int
		cause     status.CauseType
		discarded int
		outcome   string
	}{
		"ended": {func(a *aliceState) {
			a.validAfter = time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339)
		}, http.StatusUnauthorized, status.CauseSessionEnded, 1, audit.OutcomeDenied},
		"blocked": {func(a *aliceState) { a.blocked = true }, http.StatusForbidden, status.CauseAccountBlocked, 1, audit.OutcomeDenied},
		"unreadable": {func(a *aliceState) { a.readErr = errors.New("down") }, http.StatusServiceUnavailable,
			status.CauseIssuanceFailed, 0, audit.OutcomeFailure},
	} {
		t.Run(name, func(t *testing.T) {
			x := newReuseRoute(t)
			x.exchange(t, 5*time.Minute)
			x.gen.meanwhile = func() { tc.meanwhile(x.alice) }
			rec := exchange(x.h, "projected-sa-token", form(token(t, x.k.current, "current", 5*time.Minute, nil)))
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, string(tc.cause), cause(t, rec))
			assert.NotContains(t, rec.Body.String(), "access_token")
			assert.Equal(t, tc.discarded, x.discarded)
			assert.Len(t, *x.csrs, 1, "control: the stored credential was the one used")
			assert.Equal(t, []string{audit.OutcomeSuccess, tc.outcome}, x.outcomes(auditlog.ActionDelegate))
			assert.Len(t, x.outcomes(auditlog.ActionDelegateCredential), 1)
		})
	}
}

// An "end" with a before that lies between the stored credential and this
// exchange ends the credential, not the exchange. Whether or not the "end" has
// deleted the Secret by then, the token gets a new one.
func TestAStoredCredentialEndedMeanwhileIsReplaced(t *testing.T) {
	for name, deleted := range map[string]bool{"still there": false, "deleted": true} {
		t.Run(name, func(t *testing.T) {
			x := newReuseRoute(t)
			x.exchange(t, 5*time.Minute)
			old := time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339)
			x.change(t, func(sec *corev1.Secret) { sec.Annotations[storage.IssuedAtAnnotation] = old })
			x.gen.meanwhile = func() {
				require.Len(t, *x.csrs, 1, "control: the stored credential was the one used")
				x.alice.validAfter = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
				if deleted {
					x.api.mu.Lock()
					clear(x.api.stored)
					x.api.mu.Unlock()
				}
			}
			out, nfo := x.exchange(t, 5*time.Minute)
			assert.Len(t, *x.csrs, 2)
			assert.Zero(t, x.discarded)
			x.assertHeld(t, out, nfo)
			x.change(t, func(sec *corev1.Secret) { assert.NotEqual(t, old, sec.Annotations[storage.IssuedAtAnnotation]) })
			assert.Len(t, x.outcomes(auditlog.ActionDelegate), 2, "one per exchange")
			assert.Len(t, x.outcomes(auditlog.ActionDelegateCredential), 2, "one per issuance")
		})
	}
}

// Another exchange replaces the Secret between the read and the answer: it never
// shortens the credential, so the token is held all the same.
func TestAStoredCredentialReplacedMeanwhileStillHoldsTheToken(t *testing.T) {
	x := newReuseRoute(t)
	x.exchange(t, 5*time.Minute)
	x.gen.meanwhile = func() { x.exchange(t, time.Hour) }
	out, nfo := x.exchange(t, 5*time.Minute)
	assert.Len(t, *x.csrs, 2, "the other exchange's")
	x.assertHeld(t, out, nfo)
}

// storedGenerator always answers with a stored credential issued at issuedAt.
type storedGenerator struct {
	fakeGenerator
	issuedAt  time.Time
	meanwhile func()
}

func (g *storedGenerator) GenerateDelegated(s storage.Strategy, u userinfo.Info, actor, claim string, ttl time.Duration, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	out, err := g.fakeGenerator.GenerateDelegated(s, u, actor, claim, ttl, opts...)
	out.Reused, out.Secret.Verb, out.Secret.IssuedAt = true, storage.VerbKept, g.issuedAt
	if g.meanwhile != nil {
		g.meanwhile()
	}
	return out, err
}

// The exchange was under way when the sign-in was ended, and the stored
// credential belongs to a newer sign-in: the exchange is refused, and the
// credential, which that sign-in's tokens are served by, is left.
func TestANewerSignInsCredentialIsNotDeleted(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	alice := &aliceState{}
	gen := &storedGenerator{issuedAt: time.Now().Add(time.Minute), meanwhile: func() {
		alice.validAfter = time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339)
	}}
	h := Route(rc, Options{PrivateKey: k.current, KeyID: "current", Lookup: alice, Blocks: alice, Generator: gen,
		Discard: func(context.Context, storage.Written) error {
			t.Error("the credential is a newer sign-in's")
			return nil
		}}).Handler()
	rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))
	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Equal(t, string(status.CauseSessionEnded), cause(t, rec))
}

// A stored credential that can't be shown to be good is asked for again a few
// times, then the exchange fails: it is never answered with it.
func TestAnEndedStoredCredentialIsNeverAnswered(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	gen := &storedGenerator{}
	h, records := k.withGenerator(t, rc, &aliceState{}, gen)
	rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "2", rec.Header().Get("Retry-After"))
	assert.Equal(t, string(status.CauseIssuanceFailed), cause(t, rec))
	assert.NotContains(t, rec.Body.String(), "access_token")
	assert.Len(t, gen.calls, maxCredentials)
	assert.Equal(t, audit.OutcomeFailure, auditlogtest.String(auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate), "krateo.audit.outcome"))
}
