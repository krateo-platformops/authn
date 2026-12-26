package main

import (
	"context"
	"time"

	"github.com/rs/zerolog"
)

// runningLineEvery is how often authn writes its running line.
const runningLineEvery = time.Hour

// runningLine is what authn's running line says about the process.
type runningLine struct {
	// Version is authn's own.
	Version string
	// KID is the key ID in the header of every token authn signs.
	KID string
	// KeyThumbprint is the signing key's (jwks.Key.Thumbprint). The KID is a
	// setting and can stay the same when the key changes; this can't.
	KeyThumbprint string
}

// write logs the running line at once and then every interval, until ctx is
// done. authn writes no line for a successful sign-in, so this one tells a quiet
// authn from one whose log no longer arrives. Every replica writes its own.
func (l runningLine) write(ctx context.Context, log zerolog.Logger, interval time.Duration) {
	started := time.Now()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		log.Info().
			Str("version", l.Version).
			Str("kid", l.KID).
			Str("keyThumbprint", l.KeyThumbprint).
			Int64("uptimeSeconds", int64(time.Since(started)/time.Second)).
			Msg("authn is running")
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
