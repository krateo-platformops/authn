package config

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func endedAt(t *testing.T, limit time.Time) *fakeLookup {
	t.Helper()
	sec := ownedBy(t, "alice-clientconfig", "alice", map[string]string{
		storage.ClaimAnnotation:        storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-alice"),
		storage.UsernameAnnotation:     "alice",
		storage.StrategyAnnotation:     string(storage.StrategyOIDC),
		endpoints.ValidAfterAnnotation: limit.UTC().Format(time.RFC3339),
	})
	return &fakeLookup{secret: sec}
}

// A token issued before the person's valid-after counts for nothing, one at or
// after it counts, a token with no iat is the zero time and so void, no Secret
// is no limit, a limit nobody can read refuses, and a read error is a 503.
func TestCheckTokenEnded(t *testing.T) {
	limit := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	ctx := t.Context()

	err := CheckTokenEnded(ctx, endedAt(t, limit), exact, "alice", limit.Add(-time.Second))
	require.Error(t, err)
	assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
	var ce status.CauseError
	require.ErrorAs(t, err, &ce)
	assert.Equal(t, http.StatusUnauthorized, ce.Code)

	assert.NoError(t, CheckTokenEnded(ctx, endedAt(t, limit), exact, "alice", limit))
	assert.NoError(t, CheckTokenEnded(ctx, endedAt(t, limit), exact, "alice", limit.Add(time.Hour)))
	assert.Error(t, CheckTokenEnded(ctx, endedAt(t, limit), exact, "alice", time.Time{}), "no iat is older than any limit")

	assert.NoError(t, CheckTokenEnded(ctx, &fakeLookup{}, exact, "alice", limit.Add(-time.Hour)), "no Secret, no limit")

	bad := endedAt(t, limit)
	bad.secret.Annotations[endpoints.ValidAfterAnnotation] = "garbage"
	assert.Error(t, CheckTokenEnded(ctx, bad, exact, "alice", limit.Add(time.Hour)), "an unreadable limit refuses")

	err = CheckTokenEnded(ctx, &fakeLookup{err: errors.New("down")}, exact, "alice", limit)
	require.ErrorAs(t, err, &ce)
	assert.Equal(t, http.StatusServiceUnavailable, ce.Code)

	// Another username's Secret under the same name decides nothing for alice.
	other := endedAt(t, limit)
	other.secret.Annotations[storage.UsernameAnnotation] = "bob"
	other.secret.Data[storage.ClientCertLabel] = []byte(certFor(t, "bob"))
	assert.NoError(t, CheckTokenEnded(ctx, other, exact, "alice", limit.Add(-time.Hour)))

	assert.Error(t, CheckTokenEnded(ctx, nil, exact, "alice", limit), "no lookup refuses, never passes")
}

// Without a Secret of the person's, what their Person object says was ended counts
// (people.keepOwner), and one that can't be read is a 503. A Secret decides alone.
func TestCheckTokenEndedByThePersonObject(t *testing.T) {
	limit := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	ctx := t.Context()
	for _, naming := range []storage.Naming{exact, {}} {
		gone := &fakeLookup{owner: storage.Owner{Username: "alice", ValidAfter: limit.Format(time.RFC3339)}}
		err := CheckTokenEnded(ctx, gone, naming, "alice", limit.Add(-time.Second))
		assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
		assert.NoError(t, CheckTokenEnded(ctx, gone, naming, "alice", limit))
		old, err := CheckTokenAndCredentialEnded(ctx, gone, naming, "alice", limit, limit.Add(-time.Second))
		require.NoError(t, err)
		assert.True(t, old, "the credential from before it")
		old, err = CheckTokenAndCredentialEnded(ctx, gone, naming, "alice", limit, limit)
		require.NoError(t, err)
		assert.False(t, old)

		gone.owner.ValidAfter = "garbage"
		assert.Equal(t, RefusalSessionEnded, RefusalOf(CheckTokenEnded(ctx, gone, naming, "alice", time.Now())))

		var ce status.CauseError
		require.ErrorAs(t, CheckTokenEnded(ctx, &fakeLookup{ownerErr: errors.New("down")}, naming, "alice", limit), &ce)
		assert.Equal(t, http.StatusServiceUnavailable, ce.Code)

		there := endedAt(t, limit)
		there.ownerErr = errors.New("down")
		assert.NoError(t, CheckTokenEnded(ctx, there, naming, "alice", limit), "not asked")
	}
}

// SessionIdentity and VouchForExchange refuse a token older than the limit
// only when told the token's age.
func TestExchangesHonourValidAfterOnlyWithAnIat(t *testing.T) {
	limit := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	l := endedAt(t, limit)
	_, _, err := SessionIdentity(t.Context(), l, exact, zerolog.Nop(), "alice", TokenIssuedAt(limit.Add(-time.Second)))
	require.Error(t, err)
	assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
	_, _, err = SessionIdentity(t.Context(), l, exact, zerolog.Nop(), "alice", TokenIssuedAt(limit))
	assert.NoError(t, err)
	_, _, err = SessionIdentity(t.Context(), l, exact, zerolog.Nop(), "alice")
	assert.NoError(t, err, "without TokenIssuedAt nothing is compared")
}

func TestRefuseIfBlocked(t *testing.T) {
	assert.NoError(t, RefuseIfBlocked(t.Context(), nil, "alice", zerolog.Nop()))
	assert.NoError(t, RefuseIfBlocked(t.Context(), &blockStub{}, "alice", zerolog.Nop()))
	err := RefuseIfBlocked(t.Context(), &blockStub{seq: []bool{true}}, "alice", zerolog.Nop())
	assert.Equal(t, RefusalAccountBlocked, RefusalOf(err))
	err = RefuseIfBlocked(t.Context(), &blockStub{errAt: map[int]error{0: errors.New("x")}}, "alice", zerolog.Nop())
	var ce status.CauseError
	require.ErrorAs(t, err, &ce)
	assert.Equal(t, http.StatusServiceUnavailable, ce.Code)
}

// An identity provider's token issued before the person's valid-after is
// refused by VouchForExchange; one at the limit passes; without the option
// nothing is compared.
func TestVouchForExchangeHonoursValidAfter(t *testing.T) {
	limit := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	l := &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": ownedBy(t, "alice-clientconfig", "alice", map[string]string{
		storage.ClaimAnnotation:        claims(storage.StrategyOIDC, "a"),
		storage.UsernameAnnotation:     "alice",
		endpoints.ValidAfterAnnotation: limit.Format(time.RFC3339),
	})}}
	vouch := func(opts ...IssueOption) error {
		_, err := VouchForExchange(t.Context(), l, exact, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, userAs("alice", "kc", "a"), opts...)
		return err
	}
	err := vouch(TokenIssuedAt(limit.Add(-time.Second)))
	require.Error(t, err)
	assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
	assert.NoError(t, vouch(TokenIssuedAt(limit)))
	assert.NoError(t, vouch())
}
