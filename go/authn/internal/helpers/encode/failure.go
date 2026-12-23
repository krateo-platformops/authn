package encode

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/krateo-platformops/authn/internal/status"
)

func Unauthorized(w http.ResponseWriter, err error) error {
	return Failure(w, status.New(http.StatusUnauthorized, err))
}

func InternalError(w http.ResponseWriter, err error) error {
	return Failure(w, status.New(http.StatusInternalServerError, err))
}

func MethodNotAllowed(w http.ResponseWriter, err error) error {
	return Failure(w, status.New(http.StatusMethodNotAllowed, err))
}

func NotFound(w http.ResponseWriter, err error) error {
	return Failure(w, status.New(http.StatusNotFound, err))
}

func Forbidden(w http.ResponseWriter, err error) error {
	return Failure(w, status.New(http.StatusForbidden, err))
}

func Failure(w http.ResponseWriter, status status.Status) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status.Code)
	return json.NewEncoder(w).Encode(&status)
}

// Refusal answers err as FromError renders it, with a Retry-After when err says
// how long to wait (status.CauseError.RetryAfter).
func Refusal(w http.ResponseWriter, err error) error {
	if secs, ok := status.RetryAfter(err); ok {
		w.Header().Set("Retry-After", strconv.Itoa(secs))
	}
	return Failure(w, status.FromError(err))
}
