package delegate

import "time"

// KeyLimiter is the token bucket the namespace-scoped grant limits callers
// with, for another route to limit its callers by the same rule: burst
// requests at most per key, refilled at perMinute a minute. A zero perMinute
// or burst takes DefaultRatePerMinute or DefaultRateBurst. It is safe for
// concurrent use. It keeps a bucket per key it has seen, so a caller must key
// it by a bounded set.
type KeyLimiter struct{ l *limiter }

// NewKeyLimiter returns a limiter; now nil is time.Now.
func NewKeyLimiter(perMinute, burst int, now func() time.Time) *KeyLimiter {
	return &KeyLimiter{newLimiter(RateLimit{PerMinute: perMinute, Burst: burst}, now)}
}

// Allow takes one token for key. When none is left it returns how long until
// there is one.
func (k *KeyLimiter) Allow(key string) (bool, time.Duration) { return k.l.allow(key) }
