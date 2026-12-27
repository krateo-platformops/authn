package oidc

import (
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
)

// The sign-in and the step-up say when to try again when no certificate is
// issued in time.
func TestSignerTimeout(t *testing.T) {
	rec, _ := loginRequestWith(t, oidcEnv(t, "", nil), realgen.New(t).NotSigning())
	configtest.AssertSignerTimeout(t, rec)

	claims := map[string]any{"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix())}
	rec = stepUpRequest(t, stepUpEnv(t, stepUpGold, claims), &stepUpGenerator{real: realgen.New(t).NotSigning()})
	configtest.AssertSignerTimeout(t, rec)
}
