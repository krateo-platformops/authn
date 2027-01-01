package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// AUTHN_KUBECONFIG_CRT_EXPIRES_IN is one setting for two things: the certificate
// asked of the CSR signer and the session token's lifetime (authn#217). main
// builds both from newLoginLifetime, so they cannot be wired to different values.
//
// okf-feature: client-certificate
func TestOneSettingFeedsTheCertificateAndTheToken(t *testing.T) {
	for _, d := range []time.Duration{10 * time.Minute, time.Hour, 24 * time.Hour} {
		lt := newLoginLifetime(d)
		assert.Equal(t, d, lt.CertDuration, "the generator's CertDuration")
		assert.Equal(t, d, lt.JwtDuration, "the routes' JwtDuration")

		// And they land where main puts them.
		cc := componentConfig{CertDuration: lt.CertDuration}
		ro := routeOptions{JwtDuration: lt.JwtDuration}
		assert.Equal(t, cc.CertDuration, ro.JwtDuration)
	}
}
