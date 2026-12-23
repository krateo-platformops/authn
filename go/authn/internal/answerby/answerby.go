// Package answerby carries the moment a request's answer must be written by.
//
// A server closes a response that is written after its WriteTimeout: the
// handler runs on, does its work, and the caller reads a connection that ended
// without a status. Work that waits on something slow, as an issuance waits
// for the cluster's signer, must therefore end before that moment, while an
// answer can still be given (authn#287).
package answerby

import (
	"context"
	"net/http"
	"time"
)

// Reserve is what is kept of the server's limit for the work after a wait:
// storing the credential and writing the answer.
const Reserve = 10 * time.Second

// Default bounds a wait of a request that carries no limit. It fits every
// listener authn has, so a caller that passes none waits too short rather than
// past its server's limit.
const Default = 10 * time.Second

type key struct{}

// Handler serves h with each request carrying the moment its answer must be
// written by: writeTimeout, the server's own, after it arrived.
func Handler(h http.Handler, writeTimeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		by := time.Now().Add(writeTimeout)
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), key{}, by)))
	})
}

// WaitUntil is when a wait begun on ctx's request must end: Reserve before its
// answer's limit, or Default from now when ctx carries none.
func WaitUntil(ctx context.Context) time.Time {
	if by, ok := ctx.Value(key{}).(time.Time); ok {
		return by.Add(-Reserve)
	}
	return time.Now().Add(Default)
}
