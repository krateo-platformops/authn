package ldap

import (
	"net/http"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certv1 "k8s.io/api/certificates/v1"
)

// No certificate in time: the caller may try again, and the record says why it
// failed. A denied CSR's record and a success's have no error.type.
func TestLoginSignerTimeout(t *testing.T) {
	got := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1}, &fakeGenerator{real: realgen.New(t).NotSigning()}, false, "alice", "")
	assert.Equal(t, http.StatusServiceUnavailable, got.code, got.body)
	assert.Contains(t, got.body, `"reason":"SignerTimeout"`)
	require.NotNil(t, got.record)
	assert.Equal(t, audit.ErrorTypeSignerTimeout, auditlogtest.String(*got.record, audit.KeyErrorType))

	got = loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1}, &fakeGenerator{real: realgen.New(t).NotSigning(certv1.CertificateDenied)}, false, "alice", "")
	assert.Equal(t, http.StatusInternalServerError, got.code, got.body)
	require.NotNil(t, got.record)
	assert.Empty(t, auditlogtest.String(*got.record, audit.KeyErrorType))

	got = loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1}, &fakeGenerator{real: realgen.New(t)}, false, "alice", "")
	assert.Equal(t, http.StatusOK, got.code, got.body)
	require.NotNil(t, got.record)
	assert.Empty(t, auditlogtest.String(*got.record, audit.KeyErrorType))
}
