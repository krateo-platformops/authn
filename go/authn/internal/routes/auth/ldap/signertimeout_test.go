package ldap

import (
	"net/http"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
)

// No certificate in time: the caller may try again.
func TestLoginSignerTimeout(t *testing.T) {
	got := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1}, &fakeGenerator{real: realgen.New(t).NotSigning()}, false, "alice", "")
	assert.Equal(t, http.StatusServiceUnavailable, got.code, got.body)
	assert.Contains(t, got.body, `"reason":"SignerTimeout"`)
}
