package usernames

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
)

// persons is what the Person objects say, from the question after the first
// from ones on; before that, that nobody is blocked.
type persons struct {
	blocked, retired bool
	err              error
	from             int
	asked            int
}

func (p *persons) State(context.Context, string) (bool, bool, error) {
	p.asked++
	if p.asked <= p.from {
		return false, false, nil
	}
	return p.blocked || p.retired, p.retired, p.err
}

// bind makes RoleBindings name users, and nobody else.
func (c *cluster) bind(users ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bound = users
}

// held is how many Secrets there are.
func (c *cluster) held() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.secrets)
}

func ask(t *testing.T, rc *rest.Config, opts Options, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	opts.Audience, opts.Naming, opts.Now = "authn", exactNaming, time.Now
	r := Route(rc, opts)
	switch path {
	case ReservePath:
		r = ReserveRoute(rc, opts)
	case ReleasePath:
		r = ReleaseRoute(rc, opts)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer projected-sa-token")
	rec := httptest.NewRecorder()
	auditlog.Middleware(r.Handler()).ServeHTTP(rec, req)
	return rec
}

func reasonOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var b struct {
		Details struct {
			Causes []struct {
				Reason string `json:"reason"`
			} `json:"causes"`
		} `json:"details"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &b), rec.Body.String())
	require.Len(t, b.Details.Causes, 1, rec.Body.String())
	return b.Details.Causes[0].Reason
}

const noClaimant = `{"username":"alice"}`

// A retired name is another identity's for everybody, whoever held it, also when
// a Secret of theirs is still there; "retired" says why.
func TestCheckOfARetiredName(t *testing.T) {
	for name, secs := range map[string][]corev1.Secret{
		"no Secret": nil, "a Secret left": {shell(exactNaming, "alice", "9f1")},
	} {
		c, rc := newCluster(t, optedInBoth, secs...)
		opts := Options{Persons: &persons{retired: true}}
		for _, bound := range [][]string{nil, {"alice"}} {
			c.bind(bound...)
			assert.JSONEq(t, `{"available":false,"reason":"name_claimed","retired":true}`, ask(t, rc, opts, Path, noClaimant).Body.String(), name)
			assert.JSONEq(t, `{"available":false,"reason":"name_claimed","claimedBy":"another","retired":true}`,
				ask(t, rc, opts, Path, oidcBody("alice", "9f1")).Body.String(), name)
		}
	}
}

// A blocked name without a Secret is taken: the answers are, to the byte, those
// of a name another identity holds. With a Secret nothing changes.
func TestABlockedNameIsTaken(t *testing.T) {
	mine := oidcBody("alice", "9f1")
	_, held := newCluster(t, optedInBoth, shell(exactNaming, "alice", "another"))
	c, free := newCluster(t, optedInBoth)
	blocked, nobody := Options{Persons: &persons{blocked: true}}, Options{Persons: &persons{}}
	same := func(want, got *httptest.ResponseRecorder) {
		t.Helper()
		assert.Equal(t, want.Code, got.Code)
		assert.Equal(t, want.Body.String(), got.Body.String())
	}
	for _, bound := range [][]string{nil, {"alice"}} {
		c.bind(bound...)
		for _, body := range []string{noClaimant, mine} {
			want := ask(t, held, nobody, Path, body)
			require.Contains(t, want.Body.String(), "name_claimed")
			same(want, ask(t, free, blocked, Path, body))
		}
		want := ask(t, held, nobody, ReservePath, mine)
		require.Equal(t, http.StatusConflict, want.Code)
		same(want, ask(t, free, blocked, ReservePath, mine))
		assert.Zero(t, c.held(), "nothing reserved")
	}

	// The claimant's own Secret says whose the name is: as without the block.
	_, own := newCluster(t, optedInBoth, shell(exactNaming, "alice", "9f1"))
	same(ask(t, own, nobody, Path, noClaimant), ask(t, own, blocked, Path, noClaimant))
	same(ask(t, own, nobody, Path, mine), ask(t, own, blocked, Path, mine))
	same(ask(t, own, nobody, ReservePath, mine), ask(t, own, blocked, ReservePath, mine))
	assert.Contains(t, ask(t, own, blocked, Path, mine).Body.String(), `"claimedBy":"you"`)
	assert.JSONEq(t, `{"reserved":true,"changed":false}`, ask(t, own, blocked, ReservePath, mine).Body.String())

	// Without people.namespace, and for a person who isn't blocked, nothing changes.
	for _, opts := range []Options{{}, nobody} {
		_, rc := newCluster(t, optedInBoth)
		assert.JSONEq(t, `{"available":true}`, ask(t, rc, opts, Path, noClaimant).Body.String())
		assert.JSONEq(t, `{"reserved":true,"changed":true}`, ask(t, rc, opts, ReservePath, mine).Body.String())
		assert.JSONEq(t, `{"released":true}`, ask(t, rc, opts, ReleasePath, mine).Body.String())
	}
}

// Nobody can tell: never "available", and nothing is reserved or released.
func TestAnUnreadablePersonIsNeverFree(t *testing.T) {
	boom := errors.New("apiserver down")
	mine := oidcBody("alice", "9f1")
	c, rc := newCluster(t, optedInBoth)
	rec := ask(t, rc, Options{Persons: &persons{err: boom}}, Path, noClaimant)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, string(CauseUsernameCheckFailed), reasonOf(t, rec))
	// Before the reservation is made, and after it: then it is given back.
	for from := range 2 {
		rec = ask(t, rc, Options{Persons: &persons{err: boom, from: from}}, ReservePath, mine)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, string(CauseUsernameReserveFailed), reasonOf(t, rec))
		assert.Zero(t, c.held())
		assert.Equal(t, from, c.count(http.MethodPost))
	}

	c, rc = newCluster(t, optedInBoth, shell(exactNaming, "alice", "9f1"))
	rec = ask(t, rc, Options{Persons: &persons{err: boom}}, ReleasePath, mine)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, 1, c.held())
}

// Retired, or blocked, between the look and the reservation: it is given back.
func TestReserveGivesBackANameTakenMeanwhile(t *testing.T) {
	for _, p := range []*persons{{retired: true, from: 1}, {blocked: true, from: 1}} {
		c, rc := newCluster(t, optedInBoth)
		l := &peopleLog{}
		rec := ask(t, rc, Options{Persons: p, People: l}, ReservePath, oidcBody("alice", "9f1"))
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, string(CauseNameClaimed), reasonOf(t, rec))
		assert.Equal(t, 1, c.count(http.MethodPost))
		assert.Zero(t, c.held())
		assert.Empty(t, l.events)
	}
}

func TestReserveAndReleaseOfARetiredName(t *testing.T) {
	c, rc := newCluster(t, optedInBoth, shell(exactNaming, "alice", "9f1"))
	opts := Options{Persons: &persons{retired: true}}
	rec := ask(t, rc, opts, ReservePath, oidcBody("alice", "9f1"))
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, string(CauseNameClaimed), reasonOf(t, rec), "also for the account that has a reservation of it")
	rec = ask(t, rc, opts, ReleasePath, oidcBody("alice", "9f1"))
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, string(CauseNameRetired), reasonOf(t, rec))
	assert.Equal(t, 1, c.held(), "nothing written or deleted")
}

// The records are those of a name another identity holds.
func TestTheRecordsOfATakenName(t *testing.T) {
	for _, p := range []*persons{{retired: true}, {blocked: true}} {
		_, rc := newCluster(t, optedInBoth)
		for path, want := range map[string][2]string{
			Path:        {audit.OutcomeSuccess, ""},
			ReservePath: {audit.OutcomeDenied, audit.DenialReasonNameClaimed},
		} {
			ar, rec := auditlogtest.New(t)
			ask(t, rc, Options{Persons: p, Audit: ar.WithNaming(exactNaming)}, path, oidcBody("alice", "9f1"))
			r := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, r)
			assert.Equal(t, want[0], auditlogtest.String(r, audit.KeyOutcome))
			assert.Equal(t, want[1], auditlogtest.String(r, audit.KeyDenialReason))
			if path == Path {
				assert.Equal(t, audit.CheckResultNameClaimedByAnother, auditlogtest.String(r, "krateo.audit.check_result"))
			}
		}
	}
}
