package delegate

import (
	"fmt"
	"time"
)

// leastReuseMinRemaining is the smallest Options.ReuseMinRemaining: a shorter
// token would be of little use to its caller.
const leastReuseMinRemaining = time.Minute

// ParseReuseMinRemaining reads the setting delegation.reuseMinRemaining: a
// duration of at least a minute and less than the longest life of a delegated
// token (DefaultTTL), or "" for off (zero). Anything else, "0" included, is an
// error: a setting that can't be read must not pass for off.
func ParseReuseMinRemaining(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("delegation.reuseMinRemaining: %w", err)
	}
	if d < leastReuseMinRemaining || d >= DefaultTTL {
		return 0, fmt.Errorf("delegation.reuseMinRemaining is %s: it must be at least %s and less than %s, the longest life of a delegated token; leave it empty to turn it off",
			d, leastReuseMinRemaining, DefaultTTL)
	}
	return d, nil
}
