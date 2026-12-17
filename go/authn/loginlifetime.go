package main

import "time"

// loginLifetime is what AUTHN_KUBECONFIG_CRT_EXPIRES_IN (--cert-expires) sets:
// the one requested lifetime of a login, handed both to the certificate
// request (the generator's CertDuration) and to the session token (the routes'
// JwtDuration). main takes both from here and from nowhere else, so they cannot
// drift apart (authn#217). The token is still clamped to the certificate's real
// NotAfter (encode.TokenDuration).
type loginLifetime struct {
	CertDuration time.Duration
	JwtDuration  time.Duration
}

func newLoginLifetime(requested time.Duration) loginLifetime {
	return loginLifetime{CertDuration: requested, JwtDuration: requested}
}
