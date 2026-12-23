package delegate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
)

// slowGenerator is a generator during whose work something else happens: the
// CSR takes seconds, and "end" runs meanwhile.
type slowGenerator struct {
	fakeGenerator
	verb      string
	meanwhile func()
}

func (g *slowGenerator) GenerateDelegated(s storage.Strategy, u userinfo.Info, actor, claim string, ttl time.Duration, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	out, err := g.fakeGenerator.GenerateDelegated(s, u, actor, claim, ttl, opts...)
	if g.verb != "" {
		out.Secret.Verb = g.verb
	}
	g.meanwhile()
	return out, err
}

// aliceState is alice's session Secret and block as they stand now.
type aliceState struct {
	everyoneSignedIn
	validAfter string
	readErr    error
	blocked    bool
}

func (a *aliceState) SessionSecret(ctx context.Context, username string) (*corev1.Secret, error) {
	if a.readErr != nil {
		return nil, a.readErr
	}
	sec, _ := a.everyoneSignedIn.SessionSecret(ctx, username)
	sec.Annotations[storage.UsernameAnnotation] = username
	if a.validAfter != "" {
		sec.Annotations[endpoints.ValidAfterAnnotation] = a.validAfter
	}
	return sec, nil
}

func (a *aliceState) Blocked(context.Context, string) (bool, error) { return a.blocked, nil }

// authn#260: the person's sign-in is ended, or the person blocked, while the
// delegated credential is being issued. The token was still good when it was
// checked. No token is answered, and the credential just written is deleted.
func TestASignInEndedWhileTheCredentialIsIssuedGetsNoToken(t *testing.T) {
	soon := func() string { return time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339) }
	for name, tc := range map[string]struct {
		verb      string
		meanwhile func(*aliceState)
		code      int
		cause     status.CauseType
		discarded int
	}{
		"nothing happened":     {"create", func(*aliceState) {}, http.StatusOK, "", 0},
		"ended":                {"create", func(a *aliceState) { a.validAfter = soon() }, http.StatusUnauthorized, status.CauseSessionEnded, 1},
		"ended, replaced one":  {"update", func(a *aliceState) { a.validAfter = soon() }, http.StatusUnauthorized, status.CauseSessionEnded, 1},
		"ended, kept one":      {"kept", func(a *aliceState) { a.validAfter = soon() }, http.StatusUnauthorized, status.CauseSessionEnded, 1},
		"blocked":              {"create", func(a *aliceState) { a.blocked = true }, http.StatusForbidden, status.CauseAccountBlocked, 1},
		"unreadable":           {"create", func(a *aliceState) { a.readErr = errors.New("down") }, http.StatusServiceUnavailable, status.CauseIssuanceFailed, 1},
		"unreadable, kept one": {"kept", func(a *aliceState) { a.readErr = errors.New("down") }, http.StatusServiceUnavailable, status.CauseIssuanceFailed, 0},
	} {
		t.Run(name, func(t *testing.T) {
			k := newKeys(t)
			rc, _ := apiserver(t, mapping(`{"allowed":true}`))
			alice := &aliceState{}
			gen := &slowGenerator{verb: tc.verb, meanwhile: func() { tc.meanwhile(alice) }}
			discarded := 0
			h := Route(rc, Options{PrivateKey: k.current, KeyID: "current", Lookup: alice, Blocks: alice, Generator: gen,
				Discard: func(_ context.Context, w storage.Written) error {
					assert.True(t, storage.IsDelegatedSecretName(w.Name))
					discarded++
					return nil
				}}).Handler()

			rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))
			assert.Equal(t, tc.code, rec.Code, rec.Body.String())
			assert.Equal(t, tc.discarded, discarded)
			if tc.code != http.StatusOK {
				assert.Equal(t, string(tc.cause), cause(t, rec))
				assert.NotContains(t, rec.Body.String(), "access_token")
			}
		})
	}
}

// A credential that can't be deleted changes nothing about the answer.
func TestAFailedDiscardStillRefuses(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	alice := &aliceState{}
	gen := &slowGenerator{meanwhile: func() { alice.blocked = true }}
	h := Route(rc, Options{PrivateKey: k.current, KeyID: "current", Lookup: alice, Blocks: alice, Generator: gen,
		Discard: func(context.Context, storage.Written) error { return errors.New("down") }}).Handler()
	var rec *httptest.ResponseRecorder = exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))
	assert.Equal(t, http.StatusForbidden, rec.Code)
}
