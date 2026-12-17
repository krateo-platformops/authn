package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The public URL is the token endpoint's audience and the metadata's issuer, so
// it is an https URL with a host: http, a bare host, credentials, a query or a
// fragment are refused. Empty is allowed (it is required only with clients).
func TestPublicURLMustBeHTTPS(t *testing.T) {
	for _, ok := range []string{"", "https://authn.example.com", "https://authn.example.com:8443/authn"} {
		assert.NoError(t, checkPublicURL(ok), ok)
	}
	for _, bad := range []string{"http://authn.example.com", "authn.example.com", "https://", "ftp://x", "https://u:p@authn.example.com",
		"https://authn.example.com?x=1", "https://authn.example.com#f"} {
		assert.Error(t, checkPublicURL(bad), bad)
	}
}
