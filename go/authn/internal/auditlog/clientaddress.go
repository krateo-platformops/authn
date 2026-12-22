package auditlog

import (
	"context"
	"net/http"
	"strings"

	"github.com/krateo-platformops/audit"
	"github.com/rs/zerolog"
)

// ForbiddenClientAddressHeader is the one header name that can never carry the
// client's address: X-Forwarded-For is written by every hop and by the client
// itself, so it establishes nothing (it feeds krateo.request.source_ips only).
const ForbiddenClientAddressHeader = "X-Forwarded-For"

// ValidClientAddressHeader reports whether name can be the header the edge
// proxy writes the client's address in: an HTTP token of letters, digits and
// hyphens, and not X-Forwarded-For.
func ValidClientAddressHeader(name string) bool {
	if name == "" || strings.EqualFold(name, ForbiddenClientAddressHeader) {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return true
}

type clientAddressKey struct{}

// EdgeClientAddress is the handler of the edge listener, and only of it. It
// reads the one header a trusted edge proxy writes the client's address in and,
// when that is one bare IP address (audit.NormalizeClientAddress), puts the
// canonical form in the request's context for the audit records
// (ClientAddress). Anything else (a repeated header in any letter case, a
// list, a port, a zone, brackets, a host name, an empty or invalid value)
// leaves the context as it was: no error, no refusal, and the request goes on.
// The value is never logged.
//
// The listener is the only proof that the edge proxy wrote the header, because
// the NetworkPolicy admits only the proxy to it. Nothing in a request marks it
// as edge-received, and the public and internal listeners never wrap their
// handlers with this. header is the configured name; empty (the switch off)
// passes the handler through untouched.
func EdgeClientAddress(header string, log zerolog.Logger, next http.Handler) http.Handler {
	if header == "" {
		return next
	}
	key := http.CanonicalHeaderKey(header)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vs := r.Header[key]
		if len(vs) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		if len(vs) == 1 {
			if addr, ok := audit.NormalizeClientAddress(vs[0]); ok {
				ctx := context.WithValue(r.Context(), clientAddressKey{}, addr)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}
		// The value is personal data and chosen by whoever wrote it: only the count.
		log.Debug().Int("values", len(vs)).Msg("client address header on the edge listener is not one bare IP address; not recorded")
		next.ServeHTTP(w, r)
	})
}

// ClientAddress is the address the edge listener established for the request
// whose context is ctx, in canonical form; empty when it did not.
func ClientAddress(ctx context.Context) string {
	s, _ := ctx.Value(clientAddressKey{}).(string)
	return s
}
