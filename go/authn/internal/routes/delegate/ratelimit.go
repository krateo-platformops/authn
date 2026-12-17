package delegate

import (
	"math"
	"sync"
	"time"
)

// limiter is a token bucket per key: burst tokens at most, refilled at
// perMinute a minute. It guards the issuance of scoped tokens, each of which
// costs a certificate signing request.
type limiter struct {
	mu        sync.Mutex
	perMinute float64
	burst     float64
	now       func() time.Time
	buckets   map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(rl RateLimit, now func() time.Time) *limiter {
	if rl.PerMinute <= 0 {
		rl.PerMinute = DefaultRatePerMinute
	}
	if rl.Burst <= 0 {
		rl.Burst = DefaultRateBurst
	}
	if now == nil {
		now = time.Now
	}
	return &limiter{perMinute: float64(rl.PerMinute), burst: float64(rl.Burst), now: now, buckets: map[string]*bucket{}}
}

// allow takes one token for key. When none is left it returns how long until
// there is one.
func (l *limiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: t}
		l.buckets[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+t.Sub(b.last).Minutes()*l.perMinute)
	b.last = t
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / l.perMinute * float64(time.Minute))
}
