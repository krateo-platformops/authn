package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is a clock the tests drive: waiting advances it.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) after(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	if d > 0 {
		c.t = c.t.Add(d)
	}
	t := c.t
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- t
	return ch
}

type renewRig struct {
	s         *session
	clk       *fakeClock
	start     time.Time
	exchanges []time.Time
	stepUps   int
	logs      []string
	cancel    context.CancelFunc
	ctx       context.Context
}

// newRenewRig makes a session against a fake authn whose /pam/exchange answers
// ttl = min(tokenTTL, grantEnd-now) like the real one, or a fixed fixedTTL, and
// refuses with grant_expired once the grant has ended. stopAfter cancels the
// loop after that many exchanges (0: never).
func newRenewRig(t *testing.T, grantLeft, tokenTTL, fixedTTL time.Duration, stopAfter int) *renewRig {
	t.Helper()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	r := &renewRig{clk: &fakeClock{t: start}, start: start}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	grantEnd := start.Add(grantLeft)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		now := r.clk.now()
		r.exchanges = append(r.exchanges, now)
		if !now.Before(grantEnd) {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"details":{"causes":[{"reason":"grant_expired","message":"ended"}]}}`))
			return
		}
		ttl := tokenTTL
		if left := grantEnd.Sub(now); left < ttl {
			ttl = left
		}
		if fixedTTL > 0 {
			ttl = fixedTTL
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "pam", "expires_in": int64(ttl / time.Second)})
		if stopAfter > 0 && len(r.exchanges) >= stopAfter {
			r.cancel()
		}
	}))
	t.Cleanup(srv.Close)
	cfg := &config{Grant: "g", StepUpMaxAge: 5 * time.Minute}
	r.s = &session{cfg: cfg, client: newClient(srv.URL, nil), now: r.clk.now, after: r.clk.after,
		stderr: func(f string, a ...any) { r.logs = append(r.logs, strings.TrimSpace(fmt.Sprintf(f, a...))) }}
	r.s.stepUpFn = func(context.Context) (*stepUpResult, error) {
		r.stepUps++
		return &stepUpResult{Token: "st", AuthTime: r.clk.now()}, nil
	}
	return r
}

// begin does what runSession does before the loop: one sign-in, one exchange.
func (r *renewRig) begin(t *testing.T) {
	t.Helper()
	res, err := r.s.stepUp(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.s.setStep(res)
	if err := r.s.exchange(r.ctx); err != nil {
		t.Fatal(err)
	}
}

func (r *renewRig) countLogs(sub string) int {
	n := 0
	for _, l := range r.logs {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func TestRenewStopsAtGrantEnd15m(t *testing.T) {
	r := newRenewRig(t, 15*time.Minute, 10*time.Minute, 0, 0)
	r.begin(t)
	r.s.renewLoop(r.ctx) // returns by itself
	if len(r.exchanges) != 2 || r.stepUps != 2 {
		t.Fatalf("exchanges=%d stepUps=%d, want 2 and 2", len(r.exchanges), r.stepUps)
	}
	if n := r.countLogs("the grant ends at 12:15Z; the access token is not renewed past it"); n != 1 {
		t.Fatalf("grant-end line logged %d times: %v", n, r.logs)
	}
	end := r.start.Add(15 * time.Minute)
	if _, exp, err := r.s.hold.get(end.Add(-time.Second)); err != nil || !exp.Equal(end) {
		t.Fatalf("token not served before expiry: %v %v", exp, err)
	}
	_, _, err := r.s.hold.get(end)
	if err == nil || !strings.Contains(err.Error(), "the grant ended at 12:15Z") {
		t.Fatalf("after expiry: %v", err)
	}
}

func TestRenewFirstTokenCapped(t *testing.T) {
	r := newRenewRig(t, 8*time.Minute, 10*time.Minute, 0, 0)
	r.begin(t)
	r.s.renewLoop(r.ctx)
	if len(r.exchanges) > 2 {
		t.Fatalf("%d exchanges, want at most 2", len(r.exchanges))
	}
	if n := r.countLogs("is not renewed past it"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
}

func TestRenewLongGrantRenewsNormally(t *testing.T) {
	r := newRenewRig(t, 60*time.Minute, 10*time.Minute, 0, 6)
	r.begin(t)
	r.s.renewLoop(r.ctx)
	if len(r.exchanges) < 6 {
		t.Fatalf("stopped early: %d exchanges, logs %v", len(r.exchanges), r.logs)
	}
	if r.countLogs("is not renewed past it") != 0 {
		t.Fatal("a long grant was taken as capped")
	}
}

func TestRenewFloorBetweenExchanges(t *testing.T) {
	// Equal short lifetimes are never "capped", so only the floor limits the loop.
	r := newRenewRig(t, 24*time.Hour, 10*time.Minute, 30*time.Second, 8)
	r.begin(t)
	r.s.renewLoop(r.ctx)
	if len(r.exchanges) < 8 {
		t.Fatalf("%d exchanges", len(r.exchanges))
	}
	for i := 1; i < len(r.exchanges); i++ {
		if gap := r.exchanges[i].Sub(r.exchanges[i-1]); gap < minExchangeGap {
			t.Fatalf("exchanges %d and %d are %s apart", i-1, i, gap)
		}
	}
}
