package telemetry

import (
	"context"
	"net/http"
)

const forwardedForHeader = "X-Forwarded-For"

type forwardedKey struct{}

// HideForwardedFor serves h inside instrument, with X-Forwarded-For hidden from
// instrument and only from it: h gets the request's own header map back. The
// server span's instrumentation (otelhttp) would copy the header's first entry
// into client.address, and authn doesn't need it there.
//
// Without the header, client.address is what otelhttp falls back to, and like
// network.peer.address it is the nearest hop: the other end of the TCP
// connection (RemoteAddr), which is the last proxy when there is one.
//
// The request's header map is never written to: instrument gets a copy.
func HideForwardedFor(h http.Handler, instrument func(http.Handler) http.Handler) http.Handler {
	instrumented := instrument(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if header, ok := r.Context().Value(forwardedKey{}).(http.Header); ok {
			// r is a copy made for this request, by instrument or below.
			r.Header = header
		}
		h.ServeHTTP(w, r)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header[forwardedForHeader]) == 0 {
			instrumented.ServeHTTP(w, r)
			return
		}
		hidden := r.WithContext(context.WithValue(r.Context(), forwardedKey{}, r.Header))
		hidden.Header = r.Header.Clone()
		hidden.Header.Del(forwardedForHeader)
		// net/http removes a multipart form's temporary files through the
		// request it made, so a form parsed on the copy goes back to it.
		defer func() {
			if hidden.MultipartForm != nil {
				r.MultipartForm = hidden.MultipartForm
			}
		}()
		instrumented.ServeHTTP(w, hidden)
	})
}
