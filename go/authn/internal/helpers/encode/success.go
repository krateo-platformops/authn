package encode

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// DefaultJwtDuration is the token lifetime used when a caller supplies none.
const DefaultJwtDuration = time.Hour * 8

// EnvReturnKubeconfig is the variable chart value signIn.returnKubeconfig renders.
const EnvReturnKubeconfig = "AUTHN_RETURN_KUBECONFIG"

// EnvAccountHash is the variable chart value signIn.accountHash renders.
const EnvAccountHash = "AUTHN_SIGNIN_ACCOUNT_HASH"

// Strategy names the login that issued a session, in the same terms as
// GET /strategies: Kind and, for a strategy configured by a CR, Name match an
// entry there. A client uses it to tell how the person signed in, for example
// to offer a step-up only to a session whose OIDCConfig has one.
type Strategy struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
}

type Extras struct {
	UserInfo userinfo.Info
	// Strategy is nil on a step-up: its token is not a session.
	Strategy      *Strategy
	JwtDuration   time.Duration
	JwtPrivateKey *rsa.PrivateKey
	JwtKeyID      string
	// CertNotAfter is the real expiry of the client certificate issued by the
	// same login. The token is clamped to it. Zero leaves it unclamped.
	CertNotAfter time.Time
	// ReturnKubeconfig puts the kubeconfig into the answer's "data"
	// (EnvReturnKubeconfig). False, the default, leaves it out.
	ReturnKubeconfig bool
	// Principal is the kind of identity signing in, signed into the token as
	// its "principal" claim. Each login sets it from how the person or
	// service authenticated, never from the request; a token is never signed
	// without one.
	Principal jwtutil.Principal
	// AuthTime is when the person last authenticated at the identity provider,
	// signed into the token as its OIDC "auth_time" claim. The oidc sign-in and
	// the step-up set it, from the verified ID token's auth_time, never from the
	// request time or the token's own "iat". Zero leaves the claim out.
	// CreateToken refuses one more than its 5s leeway after the token's issue time.
	AuthTime time.Time
	// PreviousLogin is when the person signed in the time before. It is answered,
	// never signed into the token. Zero leaves it out: a first sign-in, or an
	// answer that is no sign-in of a person.
	PreviousLogin time.Time
	// AuthenticationMethods is how the person signed in, signed into the token as
	// "authentication_methods": the methods of the OIDCConfig's
	// spec.secondFactor that the verified ID token proved, the same the audit
	// record holds. Empty leaves the claim out: the token doesn't say.
	AuthenticationMethods []string
	// AccountHash is which account signed in, as a hash of the verified ID token's
	// issuer and account id, signed into the token as "account_hash". Only the oidc
	// sign-in and the step-up set it, and only with EnvAccountHash. Empty leaves the
	// claim out: the token doesn't say.
	AccountHash jwtutil.AccountHash
	// Audit and Record, when set, run once the token is signed and before the
	// answer is written, in this order: the audit record of the credential, and
	// kubeconfig.Issued.Record. Both can take seconds, so neither runs before the
	// signature. When the signature fails only Audit runs: the credential was
	// written, but nobody signed in.
	Audit, Record func()
}

// tokenDuration resolves the lifetime of the issued token: the requested
// duration, but never past the certificate shipped alongside it.
//
// The two are NOT the same knob even though one value configures both. The
// requested certificate duration is a wish; the signer grants
// min(requested, cluster-signing-duration, signer CA remaining life). Issuing a
// token for the requested duration would let a session outlive the credential
// it authenticates with — the user stays logged in while every user-scoped call
// fails with `x509: certificate has expired`, and there is no refresh endpoint
// to recover from it. Clamping makes the session end with the credential, so
// the user is sent back through login instead.
func tokenDuration(requested time.Duration, notAfter time.Time) time.Duration {
	if requested <= 0 {
		requested = DefaultJwtDuration
	}

	if notAfter.IsZero() {
		return requested
	}

	if remaining := time.Until(notAfter); remaining < requested {
		return remaining
	}

	return requested
}

// TokenDuration is the lifetime a token requested for `requested` gets when
// it is issued with a certificate that expires at notAfter: the clamp every
// login's token follows (see tokenDuration).
func TokenDuration(requested time.Duration, notAfter time.Time) time.Duration {
	return tokenDuration(requested, notAfter)
}

// Success writes the login response. dat, the kubeconfig, is in it only with
// extras.ReturnKubeconfig. It builds the whole body, signing the
// token, before writing anything. If that fails, it answers the request itself
// with a 500 Status whose cause is IssuanceFailed, and returns the error so
// the caller can log it. Every login therefore answers, and none can send an
// empty 200 (#48). The caller must not write again. Once the body is built, a
// failure to write it means the client is gone; there is no one left to tell,
// so it is not returned.
func Success(w http.ResponseWriter, dat []byte, extras *Extras) error {
	body, err := successBody(dat, extras)
	if extras != nil && extras.Audit != nil {
		extras.Audit()
	}
	if err != nil {
		Failure(w, status.FromError(status.Failed(status.CauseIssuanceFailed, fmt.Errorf("issuing access token: %w", err))))
		return err
	}
	if extras != nil && extras.Record != nil {
		extras.Record()
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(body, '\n'))
	return nil
}

func successBody(dat []byte, extras *Extras) (_ []byte, err error) {
	out := response{}

	if extras != nil {
		if extras.ReturnKubeconfig {
			out.Data = dat
		}
		out.Strategy = extras.Strategy
		if at := extras.PreviousLogin; !at.IsZero() {
			out.PreviousLogin = at.UTC().Format(time.RFC3339)
		}

		if nfo := extras.UserInfo; nfo != nil {
			out.User = &user{
				Username:    nfo.GetUserName(),
				DisplayName: nfo.GetExtensions().Get("name"),
				AvatarURL:   nfo.GetExtensions().Get("avatarUrl"),
			}
			out.Groups = nfo.GetGroups()

			if extras.JwtPrivateKey != nil {
				if !extras.Principal.Known() {
					return nil, fmt.Errorf("the login set no principal kind (got %q)", extras.Principal)
				}
				// A certificate that has already expired leaves no life for a
				// token: refuse here, not by CreateToken's error (authn#215).
				dur := tokenDuration(extras.JwtDuration, extras.CertNotAfter)
				if dur <= 0 {
					return nil, errors.New("the credential has already expired")
				}
				out.AccessToken, err = jwtutil.CreateToken(jwtutil.CreateTokenOptions{
					Username:   nfo.GetUserName(),
					Groups:     nfo.GetGroups(),
					Duration:   dur,
					KeyID:      extras.JwtKeyID,
					PrivateKey: extras.JwtPrivateKey,
					Principal:  extras.Principal,
					AuthTime:   extras.AuthTime,

					AuthenticationMethods: extras.AuthenticationMethods,
					AccountHash:           extras.AccountHash,
				})
				if err != nil {
					return nil, err
				}
			}
		}
	}

	return json.Marshal(&out)
}

type user struct {
	DisplayName string `json:"displayName"`
	Username    string `json:"username"`
	AvatarURL   string `json:"avatarURL"`
}

type response struct {
	AccessToken string    `json:"accessToken,omitempty"`
	User        *user     `json:"user,omitempty"`
	Groups      []string  `json:"groups,omitempty"`
	Strategy    *Strategy `json:"strategy,omitempty"`
	// PreviousLogin is RFC 3339, UTC.
	PreviousLogin string          `json:"previousLogin,omitempty"`
	Data          json.RawMessage `json:"data,omitempty"`
}
