package main

import "time"

const (
	// renewBefore is how long before the krateo-pam token expires the
	// session renews it.
	renewBefore = 60 * time.Second
	// stepUpSafety is the margin kept under authn's step-up age limit: an
	// exchange sent this close to the limit could arrive past it.
	stepUpSafety = 30 * time.Second
)

type renewAction int

const (
	// reExchange trades the held step-up token again, with no browser.
	reExchange renewAction = iota
	// newStepUp runs the browser sign-in first.
	newStepUp
)

// planRenewal says when to renew a token that expires at expiry and which
// action: the held step-up token (authenticated at authTime) is reused only
// if it will still be within maxAge (authn's pam.stepUpMaxAge), less the safety margin, at the
// moment of renewal. A zero authTime always needs a new step-up. The
// moment is never before now.
func planRenewal(now, expiry, authTime time.Time, maxAge time.Duration) (time.Time, renewAction) {
	at := expiry.Add(-renewBefore)
	if at.Before(now) {
		at = now
	}
	if !authTime.IsZero() && !at.After(authTime.Add(maxAge-stepUpSafety)) {
		return at, reExchange
	}
	return at, newStepUp
}
