package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The running line is written at once and then every hour, with these fields
// and no other, and stops with the process: log alerts are built on it.
func TestRunningLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs, log := logtest.Capture()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		written := func() []string {
			synctest.Wait()
			return strings.Split(strings.TrimSpace(logs.String()), "\n")
		}

		go runningLine{Version: "1.2.3", KID: "key-1", KeyThumbprint: "print"}.write(ctx, log, runningLineEvery)

		require.Len(t, written(), 1, "one line at start")
		time.Sleep(time.Hour - time.Second)
		require.Len(t, written(), 1, "no second line before the hour")
		time.Sleep(time.Second)
		require.Len(t, written(), 2)
		time.Sleep(time.Hour)
		lines := written()
		require.Len(t, lines, 3)

		for i, line := range lines {
			var got map[string]any
			require.NoError(t, json.Unmarshal([]byte(line), &got))
			assert.Equal(t, map[string]any{
				"level": "info", "message": "authn is running", "version": "1.2.3",
				"kid": "key-1", "keyThumbprint": "print", "uptimeSeconds": float64(i * 3600),
			}, got)
		}

		cancel()
		time.Sleep(3 * time.Hour)
		require.Len(t, written(), 3, "no line after the end")
	})
}
