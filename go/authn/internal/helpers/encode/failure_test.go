package encode

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefusalSaysHowLongToWaitOnlyWhenTheErrorDoes(t *testing.T) {
	ce := status.CauseError{Code: http.StatusUnauthorized, Cause: status.CauseSessionEnded, Err: errors.New("ended")}
	rec := httptest.NewRecorder()
	require.NoError(t, Refusal(rec, ce))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Empty(t, rec.Header().Values("Retry-After"))

	ce.RetryAfter = 1200 * time.Millisecond
	rec = httptest.NewRecorder()
	require.NoError(t, Refusal(rec, fmt.Errorf("issuing: %w", ce)))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "2", rec.Header().Get("Retry-After"))
}
