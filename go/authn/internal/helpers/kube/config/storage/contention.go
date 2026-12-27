package storage

import (
	"math/rand/v2"
	"time"
)

// How long, and how, a write that lost a race with another one (a conflict) is
// read again and repeated. Sign-ins of one identity at the same moment all write
// one Secret, and in each round one of them wins: a fixed small number of
// attempts fails the others once enough of them meet.
//
// contentionLimit ends the repeats. It is well inside answerby.Reserve, the
// time a request keeps for storing its credential and answering.
var contentionLimit = 5 * time.Second

const (
	// The pause before a repeat is random, up to a bound that starts at
	// firstPause and doubles until longestPause, so that writers which met once
	// don't meet again.
	firstPause   = 10 * time.Millisecond
	longestPause = 250 * time.Millisecond
)

// contention paces the repeats of one write.
type contention struct {
	until time.Time
	bound time.Duration
}

func newContention() *contention {
	return &contention{until: time.Now().Add(contentionLimit), bound: firstPause}
}

// again waits before the next repeat, or reports false when the time is over.
func (c *contention) again() bool {
	pause := rand.N(c.bound)
	if time.Now().Add(pause).After(c.until) {
		return false
	}
	time.Sleep(pause)
	c.bound = min(2*c.bound, longestPause)
	return true
}
