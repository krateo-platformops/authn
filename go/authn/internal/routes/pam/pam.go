// Package pam implements POST /pam/exchange: the break-glass exchange. A
// person holding a FRESH step-up token swaps it, for one approved Grant of
// theirs, for a short-lived token that names them and the Grant (and carries
// no groups), after authn has issued the Grant's credential: a client
// certificate stored in the Secret pam-<grant>. The token proves the person
// and the Grant to the hop that uses the Secret; the certificate carries the
// rights. See docs/behavior.md.
package pam

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	// Path is the exchange's route, on the public listener: the portal calls
	// it with the person's own step-up token.
	Path = "/pam/exchange"

	// Audience is the one audience of the token the exchange issues: the hop
	// that uses the Grant's credential.
	Audience = "krateo-pam"

	// TokenSubjectPrefix starts the token's subject. It is the reserved
	// username prefix (userinfo.PAMPrefix + "user:"), never configurable: a
	// consumer that ignored the audience would still see a reserved principal
	// with no groups, which grants nothing anywhere.
	TokenSubjectPrefix = userinfo.PAMPrefix + "user:"

	// AnnotationGrantUID and AnnotationRequester are the annotations of the
	// credential Secret: the live Grant's UID the Secret was issued for, and
	// its requester. The hop and authn compare the first.
	AnnotationGrantUID  = "breakglass.krateo.io/grant-uid"
	AnnotationRequester = "breakglass.krateo.io/requester"

	// SecretPrefix names the credential Secret: pam-<grant>.
	SecretPrefix = "pam-"

	// StepUpLevel is the assurance level the exchange requires.
	StepUpLevel = 2

	// Defaults of the parameters.
	DefaultCertSubjectPrefix = userinfo.PAMPrefix + "user:"
	DefaultCertGroupPrefix   = userinfo.PAMPrefix
	DefaultStepUpMaxAge      = 5 * time.Minute
	DefaultTokenTTL          = 10 * time.Minute

	// MinCertLife is the shortest certificate the CSR API issues (600s).
	MinCertLife = 10 * time.Minute
	// signingMargin is taken off the certificate's requested life: signing
	// takes time and the signer counts from when it signs, so asking for the
	// whole remaining life could outlive the Grant. A certificate that still
	// outlives it is refused, never stored.
	signingMargin = 30 * time.Second

	maxBody      = 4 << 10
	maxGrantName = 200
)

// The causes of an exchange, the values of details.causes[0].reason (docs/api.md).
// The first nine are the refusals of a Grant or of the step-up, distinct and machine-readable; they are
// added, never renamed.
const (
	CauseGrantNotFound           status.CauseType = "grant_not_found"           // 404
	CauseGrantNotActive          status.CauseType = "grant_not_active"          // 403
	CauseGrantExpired            status.CauseType = "grant_expired"             // 403
	CauseGrantRevoked            status.CauseType = "grant_revoked"             // 403
	CauseRequesterMismatch       status.CauseType = "requester_mismatch"        // 403
	CauseGrantNotApproved        status.CauseType = "grant_not_approved"        // 403
	CauseStepUpMissing           status.CauseType = "stepup_missing"            // 403
	CauseStepUpStale             status.CauseType = "stepup_stale"              // 403
	CauseCredentialGrantMismatch status.CauseType = "credential_grant_mismatch" // 409

	// Requests the exchange can't act on, and its own failure.
	CauseTokenMissing   status.CauseType = "token_missing"   // 401
	CauseTokenInvalid   status.CauseType = "token_invalid"   // 401
	CauseInvalidRequest status.CauseType = "invalid_request" // 400
	CauseExchangeFailed status.CauseType = "exchange_failed" // 500
	// No certificate in time is status.CauseSignerTimeout (503), as on every route.
)

// Grants reads a Grant live: no informer, no cache.
type Grants interface {
	Get(ctx context.Context, name string) (*Grant, error)
}

// Store is the credential Secrets' namespace as the exchange uses it.
type Store interface {
	// Annotations returns the annotations of the Secret, read WITHOUT its data
	// (the exchange never reads a credential). apierrors.IsNotFound when absent.
	Annotations(ctx context.Context, name string) (map[string]string, error)
	// Create creates the Secret, and never updates one.
	Create(ctx context.Context, s *corev1.Secret) (*corev1.Secret, error)
}

// Issuer mints the Grant's client certificate through the CSR API.
type Issuer interface {
	// Issue returns the certificate and key PEM and the granted notAfter. It
	// stores nothing.
	Issue(ctx context.Context, log zerolog.Logger, grantUID, username string, groups []string, life time.Duration) (cert, key []byte, notAfter time.Time, err error)
}

// Options configure the route. Grants, Store and Issuer are required.
type Options struct {
	Grants Grants
	Store  Store
	Issuer Issuer

	PrivateKey   *rsa.PrivateKey
	KeyID        string
	PreviousKeys []jwks.Key

	// CertSubjectPrefix and CertGroupPrefix build the certificate's CN and O:
	// CN is CertSubjectPrefix+username, O is exactly one value,
	// CertGroupPrefix+grant name+":"+grant UID (see CertGroup).
	CertSubjectPrefix string
	CertGroupPrefix   string
	// StepUpMaxAge is how old the step-up's auth_time may be.
	StepUpMaxAge time.Duration
	// TokenTTL is the token's longest life; it never outlives the Grant.
	TokenTTL time.Duration

	Audit *auditlog.Recorder
	// Lookup and Naming read the person's session Secrets, whose valid-after
	// voids a token issued before the sign-in was ended (authn#260). Nil
	// Lookup compares nothing.
	Lookup kubeconfig.NameLookup
	Naming storage.Naming
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Validate refuses a configuration the exchange must not run with.
func (o *Options) Validate() error {
	if o.Grants == nil || o.Store == nil || o.Issuer == nil {
		return errors.New("the break-glass exchange needs a Grant reader, a Secret store and a certificate issuer")
	}
	if o.PrivateKey == nil {
		return errors.New("the break-glass exchange needs the token signing key")
	}
	// Both prefixes are inside the reserved one: no certificate subject or
	// group the exchange issues may be one a login could hold.
	if !strings.HasPrefix(o.CertSubjectPrefix, userinfo.PAMPrefix) {
		return fmt.Errorf("pam certSubjectPrefix must start with the reserved prefix %q", userinfo.PAMPrefix)
	}
	if !strings.HasPrefix(o.CertGroupPrefix, userinfo.PAMPrefix) {
		return fmt.Errorf("pam certGroupPrefix must start with the reserved prefix %q", userinfo.PAMPrefix)
	}
	if o.StepUpMaxAge <= 0 || o.TokenTTL <= 0 {
		return errors.New("pam stepUpMaxAge and tokenTTL must be positive")
	}
	return nil
}

// Route builds the exchange.
func Route(opts Options) (routes.Route, error) {
	if opts.CertSubjectPrefix == "" {
		opts.CertSubjectPrefix = DefaultCertSubjectPrefix
	}
	if opts.CertGroupPrefix == "" {
		opts.CertGroupPrefix = DefaultCertGroupPrefix
	}
	if opts.StepUpMaxAge == 0 {
		opts.StepUpMaxAge = DefaultStepUpMaxAge
	}
	if opts.TokenTTL == 0 {
		opts.TokenTTL = DefaultTokenTTL
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	keys := keySet{opts.KeyID: &opts.PrivateKey.PublicKey}
	for _, k := range opts.PreviousKeys {
		keys[k.KID] = k.Pub
	}
	return &route{opts: opts, keys: keys}, nil
}

type route struct {
	opts Options
	keys keySet
}

func (r *route) Name() string              { return "pam-exchange" }
func (r *route) Pattern() string           { return Path }
func (r *route) Method() string            { return http.MethodPost }
func (r *route) Handler() http.HandlerFunc { return r.handle }

// keySet resolves authn's own verification keys by kid.
type keySet map[string]*rsa.PublicKey

func (k keySet) PublicKey(kid string) (*rsa.PublicKey, error) {
	if pub, ok := k[kid]; ok {
		return pub, nil
	}
	return nil, fmt.Errorf("no authn key with kid %q", kid)
}

// refusal is an exchange's refusal with its cause; the code follows the cause.
func refusal(cause status.CauseType, msg string) status.CauseError {
	code := http.StatusForbidden
	switch cause {
	case CauseGrantNotFound:
		code = http.StatusNotFound
	case CauseCredentialGrantMismatch:
		code = http.StatusConflict
	}
	return status.CauseError{Code: code, Cause: cause, Err: errors.New(msg)}
}

func (r *route) handle(wri http.ResponseWriter, req *http.Request) {
	log := zerolog.Ctx(req.Context())
	fail := func(err error, msg string) {
		status.LogFailure(*log, err).Msg(msg)
		encode.Failure(wri, status.FromError(err))
	}

	// 1. The requester: a verified authn token, from the Authorization header.
	bearer, ok := serviceaccount.BearerToken(req)
	if !ok {
		wri.Header().Set("WWW-Authenticate", `Bearer realm="krateo"`)
		fail(status.CauseError{Code: http.StatusUnauthorized, Cause: CauseTokenMissing,
			Err: errors.New("the step-up token must be sent as Authorization: Bearer")}, "break-glass exchange refused")
		return
	}
	claims, err := jwtutil.ValidateClaimsWithKeySource(r.keys, bearer)
	if err != nil || claims.ExpiresAt == nil || claims.Username == "" {
		fail(status.CauseError{Code: http.StatusUnauthorized, Cause: CauseTokenInvalid,
			Err: errors.New("the token isn't a valid, unexpired authn token")}, "break-glass exchange refused")
		r.opts.Audit.RefusedSubjectToken(req, auditlog.ActionPAMExchange, err)
		return
	}
	requester := claims.Username
	now := r.opts.Now()

	grantName, err := readGrantName(req)
	if err != nil {
		// A verified requester's malformed request is recorded too, with no
		// Grant name: the record's target is the endpoint's path.
		r.opts.Audit.PAMExchange(req, auditlog.PAMExchangeRecord{Requester: requester, Roles: claims.Groups,
			Outcome: audit.OutcomeDenied, Cause: string(CauseInvalidRequest)})
		fail(err, "break-glass exchange refused")
		return
	}

	rec := auditlog.PAMExchangeRecord{Requester: requester, Grant: grantName, Roles: claims.Groups}
	deny := func(cause status.CauseType, msg string) {
		rec.Outcome, rec.Cause = audit.OutcomeDenied, string(cause)
		r.opts.Audit.PAMExchange(req, rec)
		fail(refusal(cause, msg), "break-glass exchange refused")
	}
	failed := func(msg string, private error) {
		rec.Outcome, rec.Err = audit.OutcomeFailure, private
		r.opts.Audit.PAMExchange(req, rec)
		if timeout, ok := status.AsSignerTimeout(private); ok {
			status.LogFailure(*log, timeout).Msg(msg)
			encode.Refusal(wri, timeout)
			return
		}
		// The apiserver's error can carry names: it is class-logged only.
		fail(status.FailedPrivately(CauseExchangeFailed, errors.New("the break-glass exchange failed"), private), msg)
	}

	// 2. Step-up and freshness. A token with no auth_time
	// (a session token, or one from before it existed) is not a step-up.
	if !slices.Contains(claims.Groups, userinfo.StepUpGroup(StepUpLevel)) || claims.AuthTime == nil || len(claims.Audience) > 0 ||
		claims.Principal != jwtutil.PrincipalHuman || claims.Act != nil {
		deny(CauseStepUpMissing, "a fresh step-up sign-in is required")
		return
	}
	if age := now.Sub(claims.AuthTime.Time); age > r.opts.StepUpMaxAge {
		deny(CauseStepUpStale, fmt.Sprintf("the step-up sign-in is older than the %s allowed: sign in again", r.opts.StepUpMaxAge))
		return
	}

	// authn#260: a token issued before the person's sign-in was ended counts for
	// nothing, and neither does one when the person's Secrets can't be read.
	// ended answers the refusal itself when the person's sign-in was ended after
	// the moment given.
	ended := func(since time.Time) bool {
		if r.opts.Lookup == nil {
			return false
		}
		err := kubeconfig.CheckTokenEnded(req.Context(), r.opts.Lookup, r.opts.Naming, requester, since)
		if err == nil {
			return false
		}
		rec.Outcome, rec.Cause = audit.OutcomeDenied, "session_ended"
		if status.FromError(err).Code != http.StatusUnauthorized {
			rec.Outcome, rec.Cause = audit.OutcomeFailure, ""
		}
		r.opts.Audit.PAMExchange(req, rec)
		fail(err, "break-glass exchange refused")
		return true
	}
	var iat time.Time
	if claims.IssuedAt != nil {
		iat = claims.IssuedAt.Time
	}
	if ended(iat) {
		return
	}

	// 3. The Grant, read live, and every check of it.
	g, err := r.opts.Grants.Get(req.Context(), grantName)
	switch {
	case apierrors.IsNotFound(err):
		deny(CauseGrantNotFound, "no such grant")
		return
	case err != nil:
		failed("break-glass exchange failed reading the grant", err)
		return
	}
	rec.GrantUID, rec.ApprovedBy = g.UID, g.ApprovedBy
	if cause, msg := g.Check(requester, now); cause != "" {
		deny(cause, msg)
		return
	}
	// The certificate's notAfter is the Grant's expiry. The CSR API issues no
	// life under MinCertLife, so credential() refuses to ISSUE one for a Grant
	// about to end; an existing credential is reused whatever time is left.
	life := g.ExpiresAt.Sub(now) - signingMargin

	// 4. The token, signed before anything is stored: a signing failure then
	// leaves nothing to clean up.
	ttl := min(r.opts.TokenTTL, g.ExpiresAt.Sub(now))
	tok, err := r.sign(requester, g.Name, now, ttl)
	if err != nil {
		failed("break-glass exchange failed signing its token", err)
		return
	}

	// 5. The credential Secret: bound to the Grant's
	// identity, created and never updated.
	secretName := SecretPrefix + g.Name
	reused, err := r.credential(req.Context(), *log, g, requester, secretName, life)
	switch {
	case errors.Is(err, errTooLate):
		deny(CauseGrantExpired, "the grant has too little time left to issue a credential for")
		return
	case errors.Is(err, errGrantMismatch):
		deny(CauseCredentialGrantMismatch, "a credential exists for another grant of this name; an administrator must remove it")
		return
	case err != nil:
		failed("break-glass exchange failed storing the credential", err)
		return
	}

	// Issuing takes seconds: the person's sign-in may have been ended since this
	// request arrived. Then no token is answered. The Secret stays: it is the
	// Grant's, ends with it, and nothing serves it without a token.
	if ended(now) {
		return
	}

	rec.Outcome = audit.OutcomeSuccess
	r.opts.Audit.PAMExchange(req, rec)
	// Nobody is named: the audit record, joined by session.id, names them.
	log.Info().Str("outcome", "issued").Bool("reused", reused).
		Time("expires", now.Add(ttl).UTC()).Msg("break-glass token issued")
	writeIssued(wri, tok, ttl)
}

var errTooLate = errors.New("too little life left to issue a certificate")

// CertGroup is the certificate's one organization (the Kubernetes group), the
// contract's v1.4 rule: prefix + grant name + ":" + the Grant's metadata.uid,
// read live in the same exchange. The UID is in the group so a Grant deleted
// and re-created under the same name gets a different group: an old copied
// certificate then matches no binding made for the new Grant. A Grant name is a
// DNS-1123 subdomain and cannot contain ":", so the last ":"-separated field is
// always the UID. The break-glass controller binds the same group.
func CertGroup(prefix, grantName, grantUID string) string {
	return prefix + grantName + ":" + grantUID
}

var errGrantMismatch = errors.New("credential belongs to another grant")

// credential makes sure Secret pam-<grant> exists for g's live UID and reports
// whether an existing one was reused. It reads the Secret's annotations first
// (never its data): a repeat exchange then spends no certificate. It creates
// and never updates: on AlreadyExists (a lost race, or the read raced a
// create) it reads again, and reuses only a Secret whose grant-uid is g's.
func (r *route) credential(ctx context.Context, log zerolog.Logger, g *Grant, requester, name string, life time.Duration) (reused bool, err error) {
	// Reuse is decided on grant-uid alone: the Grant's spec (spec.requester
	// included) is immutable, enforced by the break-glass admission policy, so
	// the same UID means the same requester.
	check := func(ann map[string]string) error {
		if ann[AnnotationGrantUID] != g.UID {
			return errGrantMismatch
		}
		return nil
	}
	ann, err := r.opts.Store.Annotations(ctx, name)
	switch {
	case err == nil:
		return true, check(ann)
	case !apierrors.IsNotFound(err):
		return false, fmt.Errorf("reading the credential Secret: %w", err)
	}
	// Only issuing needs a certificate's minimum life.
	if life < MinCertLife {
		return false, errTooLate
	}

	if g.UID == "" {
		// Never issue a group ending in ":"; Check already refuses a Grant
		// without a UID, so this is a guard, not a path.
		return false, errors.New("the grant has no UID")
	}
	certPEM, keyPEM, notAfter, err := r.opts.Issuer.Issue(ctx, log, g.UID,
		r.opts.CertSubjectPrefix+requester, []string{CertGroup(r.opts.CertGroupPrefix, g.Name, g.UID)}, life)
	if err != nil {
		return false, fmt.Errorf("issuing the certificate: %w", err)
	}
	// Never store a certificate that outlives the Grant.
	if notAfter.After(g.ExpiresAt) {
		return false, errors.New("the signer issued a certificate that outlives the grant")
	}
	_, err = r.opts.Store.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Annotations: map[string]string{
				AnnotationGrantUID:  g.UID,
				AnnotationRequester: requester,
			},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
	})
	if apierrors.IsAlreadyExists(err) {
		ann, err = r.opts.Store.Annotations(ctx, name)
		if err != nil {
			return false, fmt.Errorf("reading the credential Secret: %w", err)
		}
		return true, check(ann)
	}
	if err != nil {
		return false, fmt.Errorf("creating the credential Secret: %w", err)
	}
	return false, nil
}

// pamClaims is the token: the verified person and the Grant, and NO groups
// claim at all. plumbing's CreateToken can neither omit groups nor carry
// pam_grant, so the token is signed here with the claims it signs otherwise
// (RS256, kid, iss krateo.io, sub, iat, nbf, exp). username equals sub.
type pamClaims struct {
	jwt.RegisteredClaims
	Username  string            `json:"username"`
	Principal jwtutil.Principal `json:"principal"`
	PAMGrant  string            `json:"pam_grant"`
}

// sign makes the token: sub (and username) = krateo:pam:user:<requester>,
// aud = krateo-pam, pam_grant = the Grant, no groups, no act, exp = now+ttl.
func (r *route) sign(requester, grant string, now time.Time, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		return "", errors.New("the token would have no life")
	}
	sub := TokenSubjectPrefix + requester
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	jti := hex.EncodeToString(id[:])
	c := pamClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "krateo.io",
			Subject:   sub,
			Audience:  jwt.ClaimStrings{Audience},
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			// Every exchange mints its own token, also within one second.
			ID: jti,
		},
		Username:  sub,
		Principal: jwtutil.PrincipalHuman,
		PAMGrant:  grant,
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	t.Header["kid"] = r.opts.KeyID
	return t.SignedString(r.opts.PrivateKey)
}

// readGrantName reads the one parameter, grant, from a form or a JSON body.
func readGrantName(req *http.Request) (string, error) {
	bad := func(msg string) error {
		return status.BadRequest(CauseInvalidRequest, errors.New(msg))
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, req.Body, maxBody))
	if err != nil {
		return "", bad("the request body is unreadable or too large")
	}
	var name string
	if mt, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type")); mt == "application/json" {
		var in struct {
			Grant string `json:"grant"`
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return "", bad(`the body must be JSON: {"grant": "<name>"}`)
		}
		name = in.Grant
	} else {
		f, err := url.ParseQuery(string(body))
		if err != nil || len(f["grant"]) != 1 || len(f) != 1 {
			return "", bad("the form takes exactly one parameter, grant")
		}
		name = f["grant"][0]
	}
	if name == "" || len(name) > maxGrantName || len(validation.IsDNS1123Subdomain(name)) > 0 {
		return "", bad("grant is not a grant name")
	}
	return name, nil
}

// response is RFC 8693's token exchange response (section 2.2.1).
type response struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
}

func writeIssued(wri http.ResponseWriter, token string, ttl time.Duration) {
	wri.Header().Set("Content-Type", "application/json")
	wri.Header().Set("Cache-Control", "no-store")
	wri.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(wri).Encode(response{
		AccessToken:     token,
		IssuedTokenType: "urn:ietf:params:oauth:token-type:jwt",
		TokenType:       "Bearer",
		ExpiresIn:       int64(ttl / time.Second),
	})
}
