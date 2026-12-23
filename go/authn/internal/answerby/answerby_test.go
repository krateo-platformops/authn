package answerby

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWaitUntil(t *testing.T) {
	near := func(name string, got, want time.Time) {
		t.Helper()
		if d := got.Sub(want).Abs(); d > time.Second {
			t.Errorf("%s: the wait ends %s from where it should", name, d)
		}
	}

	var got time.Time
	h := Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// A context derived from the request's, and one that outlives it, both
		// carry the limit.
		ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
		defer cancel()
		got = WaitUntil(ctx)
	}), 50*time.Second)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	near("a request with a limit", got, time.Now().Add(50*time.Second-Reserve))

	near("no limit", WaitUntil(context.Background()), time.Now().Add(Default))
}
