package jwks

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"

	"github.com/krateo-platformops/authn/internal/routes"
)

// Path is the conventional discovery location agentgateway (and most JWKS
// consumers) fetch the key set from.
const Path = "/.well-known/jwks.json"

// jwk is a single JSON Web Key describing the public half of authn's RSA
// signing key. Only the fields required to verify an RS256 signature are set.
type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

// Key is a verification key published in the JWKS: the public half of a
// signing key, under its key ID.
type Key struct {
	KID string
	Pub *rsa.PublicKey
}

func (k Key) jwk() jwk {
	return jwk{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: k.KID,
		N:   base64.RawURLEncoding.EncodeToString(k.Pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.Pub.E)).Bytes()),
	}
}

// Thumbprint is the key's JWK SHA-256 thumbprint (RFC 7638), base64url without
// padding: a name for the key itself, whatever its KID. It is computed from the
// public key alone, so anybody can compute it from the JWKS.
func (k Key) Thumbprint() string {
	j := k.jwk()
	// The required members in lexicographic order, without whitespace. The
	// values are base64url and "RSA", so nothing needs escaping.
	sum := sha256.Sum256([]byte(`{"e":"` + j.E + `","kty":"` + j.Kty + `","n":"` + j.N + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Endpoint serves the JWKS at GET /.well-known/jwks.json: the current signing
// key under kid, then any previous keys. Validators such as agentgateway
// select the key whose "kid" matches the token header, so kid must equal the
// KeyID authn signs with. Previous keys are published for verification only,
// so tokens signed before a key rotation stay valid until they expire. authn
// never signs with them. The document is computed once at construction time
// and served verbatim.
func Endpoint(pub *rsa.PublicKey, kid string, previous ...Key) routes.Route {
	set := jwkSet{Keys: []jwk{Key{KID: kid, Pub: pub}.jwk()}}
	for _, k := range previous {
		set.Keys = append(set.Keys, k.jwk())
	}

	body, err := json.Marshal(set)
	if err != nil {
		// Marshalling a struct of strings cannot fail; guard anyway so a
		// misconfiguration surfaces as an empty body rather than a panic.
		body = []byte(`{"keys":[]}`)
	}

	return &jwksRoute{body: body}
}

var _ routes.Route = (*jwksRoute)(nil)

type jwksRoute struct {
	body []byte
}

func (r *jwksRoute) Name() string { return "jwks" }

func (r *jwksRoute) Pattern() string { return Path }

func (r *jwksRoute) Method() string { return http.MethodGet }

func (r *jwksRoute) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, _ *http.Request) {
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "public, max-age=300")
		wri.WriteHeader(http.StatusOK)
		wri.Write(r.body)
	}
}
