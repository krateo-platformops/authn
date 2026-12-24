// Package outbound is the HTTP client for every call authn makes to another
// service: the IdP's token, UserInfo and discovery endpoints, and snowplow.
// Each of them carries a credential (the client secret, an authorization
// code and PKCE verifier, the user's access token, authn's own JWT), so the
// client refuses every redirect.
//
// net/http's own protection is not enough. It drops Authorization only when
// a redirect leaves for a host that is neither the same hostname nor a
// subdomain of it, so a hop to sub.idp.example or to another port keeps it,
// and a 307/308 resends the request body, with the client secret or the
// user's token in it, to wherever Location points.
package outbound

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/krateo-platformops/authn/internal/telemetry"
	"github.com/krateo-platformops/plumbing/dialguard"
)

// ErrRedirectRefused is wrapped by the error of a call whose answer was a
// redirect: the redirect was not followed, and nothing was sent to it.
var ErrRedirectRefused = errors.New("redirect refused")

// Client returns the client to call another service with: telemetry's (traced
// when tracing is on) with every redirect refused. It is a new client each
// time, so it never changes http.DefaultClient.
func Client() *http.Client {
	base := telemetry.HTTPClient()
	return &http.Client{
		Transport:     base.Transport,
		Jar:           base.Jar,
		Timeout:       base.Timeout,
		CheckRedirect: refuseRedirects,
	}
}

// ErrNoCertificate is returned by Trusting for a CA that holds no certificate.
var ErrNoCertificate = errors.New("no PEM certificate")

// trusting are Trusting's clients, by the SHA-256 of the CA.
var trusting sync.Map

// Trusting is Client for a service whose certificate the PEM certificates in ca
// sign: they are trusted instead of the system roots, and the service's
// certificate is always verified. The same ca gives the same client, so its
// connections are reused, and a caller can keep what it read by the client it
// read it with. It refuses the addresses dialguard refuses, link-local ones
// among them.
func Trusting(ca []byte) (*http.Client, error) {
	key := sha256.Sum256(ca)
	if c, ok := trusting.Load(key); ok {
		return c.(*http.Client), nil
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, ErrNoCertificate
	}
	transport := dialguard.Transport()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	c, _ := trusting.LoadOrStore(key, &http.Client{Transport: telemetry.Transport(transport), CheckRedirect: refuseRedirects})
	return c.(*http.Client), nil
}

func refuseRedirects(req *http.Request, via []*http.Request) error {
	from := ""
	if len(via) > 0 {
		from = via[len(via)-1].URL.Host
	}
	return fmt.Errorf("%w: %s answered a redirect to %s", ErrRedirectRefused, from, req.URL.Host)
}
