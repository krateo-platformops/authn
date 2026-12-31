package delegate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/krateo-platformops/plumbing/kubeutil"
	"github.com/rs/zerolog"
)

// idpLeeway absorbs clock drift between authn and the identity provider, as
// the ID token's validation does.
const idpLeeway = time.Minute

// idpAlgorithms are the signatures an identity provider's access token may
// carry: RS256, the only one plumbing's key source reads keys for (it skips a
// JWKS key whose alg is another), and Keycloak's default. Never none, never
// an HMAC, which would let a token sign itself with a public key. Accepting
// RS384 or RS512 here would only turn a realm signing with them into refused
// tokens, since their keys are never loaded.
var idpAlgorithms = []string{"RS256"}

// verifyIdPSubject verifies an identity provider's access token as the
// subject of an exchange (authn#155) and returns the person to issue for and
// the expiry the issued token may not pass.
//
//   - The token's issuer must be one the actor's mapping lists
//     (spec.delegation.subjectTokens): matched by the issuer of each listed
//     OIDCConfig, before the token is trusted, only to pick the keys. A
//     source that can't be resolved is skipped; only if no other source
//     issued the token is it authn's failure, since it may have. The first
//     listed source whose issuer matches is used, and the rest aren't
//     resolved, so a stalled provider listed later never delays it: list one
//     OIDCConfig per issuer.
//   - The OIDCConfig may not map identities through a RESTAction: an
//     exchange doesn't run one, so it would map the person differently from
//     their sign-in (Diego, 2026-11-13).
//   - It must verify against that provider's JWKS: an RSA signature, the
//     issuer exactly, an issue time and an expiry (RFC 9068 §2.2), and an
//     audience the source lists, and a kid. A kid missing from the provider's
//     key set is the token's fault (401) when the set was fetched after the
//     request arrived (jwtutil.NotPublishedSince), or after the token's
//     issue time (jwtutil.NotPublished). Only a kid missing from a set
//     fetched before both, which the key source's refresh floor kept from
//     refetching, is undecided: 503 SubjectKeyUnavailable, retry (Diego,
//     2026-11-14). A provider whose keys can't be read is 503 too.
//   - It must be an access token, not an ID or refresh token the same
//     provider signed: typ at+jwt in its header (RFC 9068 §2.1), or typ
//     Bearer in its claims (Keycloak).
//   - The person is mapped as /oidc/login maps an ID token: the username from
//     preferred_username (kubeutil.MakeDNS1123Compatible), the groups from
//     groups, the identity from iss and sub.
//   - config.VouchForExchange then runs a sign-in's identity checks, the
//     OIDCConfig's allowedGroups among them, and the claim-first rule.
//
// On success claim is the person's, the one their session Secret carries,
// for the delegated credential (authn#167). On a refusal it returns the
// record's reason; with
// auditlog.NoDelegationDenial it is authn's failure. Neither answers the
// provider's addresses, kids or verification detail: the server log has
// them. verified is the person once the token verified, so a refusal of a
// verified identity names them; nil before.
func (r *route) verifyIdPSubject(ctx context.Context, log zerolog.Logger, actor *sav1alpha1.ServiceAccount, token string) (
	subject jwtutil.UserInfo, exp time.Time, claim string, verified *jwtutil.UserInfo, why auditlog.DelegationDenial, err error) {
	// The token was received no later than now: a key set fetched from here
	// on that lacks its kid proves the key isn't published.
	received := time.Now()
	invalid := func(public string, private error) (jwtutil.UserInfo, time.Time, string, *jwtutil.UserInfo, auditlog.DelegationDenial, error) {
		return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.SubjectTokenInvalid, subjectInvalidPrivately(public, private)
	}
	failed := func(public string, private error) (jwtutil.UserInfo, time.Time, string, *jwtutil.UserInfo, auditlog.DelegationDenial, error) {
		return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.NoDelegationDenial,
			status.FailedPrivately(CauseIssuanceFailed, errors.New(public), private)
	}

	sources := actor.Spec.Delegation.SubjectTokens
	if len(sources) == 0 {
		return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.DelegationNotAllowed, status.Refused(CauseDelegationNotAllowed,
			errors.New("the actor's ServiceAccount mapping lists no identity provider whose tokens it may exchange (spec.delegation.subjectTokens)"))
	}
	unverified := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, unverified); err != nil {
		return invalid("the subject token isn't a JWT", err)
	}
	iss, _ := unverified["iss"].(string)
	if iss == "" {
		return invalid("the subject token has no issuer", nil)
	}

	// Pick the first listed source whose provider issued the token.
	var source *sav1alpha1.SubjectTokenSource
	var keys resolvers.OIDCTokenKeys
	var unresolved []error
	for i := range sources {
		k, err := r.tokenKeys.TokenKeys(ctx, sources[i].OIDCConfig)
		if err != nil {
			unresolved = append(unresolved, fmt.Errorf("OIDCConfig %q: %w", sources[i].OIDCConfig, err))
			continue
		}
		if k.Issuer == iss {
			source, keys = &sources[i], k
			break
		}
	}
	if source != nil && len(unresolved) > 0 {
		// Another source issued the token, so the exchange goes on; the
		// broken ones still need an admin.
		log.Warn().Err(errors.Join(unresolved...)).Msg("subject-token sources skipped: they couldn't be resolved")
	}
	switch {
	case source == nil && len(unresolved) > 0:
		// The token's provider may be one that couldn't be resolved, never a
		// refusal. If every such provider is only unreachable, it is an outage
		// the client may outlast, answered as an unreadable key is; otherwise
		// an admin must fix an OIDCConfig.
		if at, ok := providersUnavailable(unresolved); ok {
			return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.NoDelegationDenial,
				subjectKeyUnavailable("an identity provider the actor's mapping lists is unavailable: retry",
					fmt.Errorf("resolving the actor's subject-token sources: %w", errors.Join(unresolved...)), retryAfter(at))
		}
		return failed("an identity provider the actor's mapping lists couldn't be resolved",
			fmt.Errorf("resolving the actor's subject-token sources: %w", errors.Join(unresolved...)))
	case source == nil:
		return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.DelegationNotAllowed, status.Refused(CauseDelegationNotAllowed,
			errors.New("the actor's ServiceAccount mapping lists no identity provider that issued this token"))
	case keys.MapsThroughRESTAction:
		return failed("this OIDCConfig maps identities through a RESTAction, which a token exchange doesn't run",
			fmt.Errorf("OIDCConfig %q sets restActionRef", source.OIDCConfig))
	}

	keySource := r.idpKeySource(keys.JWKSURI, keys.Client)
	claims := jwt.MapClaims{}
	parsed, err := jwt.NewParser(jwt.WithValidMethods(idpAlgorithms), jwt.WithIssuer(keys.Issuer),
		jwt.WithIssuedAt(), jwt.WithExpirationRequired(), jwt.WithLeeway(idpLeeway)).
		ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
			// The issue time is read before the signature is checked, only
			// to tell a key the provider no longer publishes (the token's
			// fault) from one its cached set predates (retry).
			iat, err := t.Claims.GetIssuedAt()
			if err != nil || iat == nil {
				return nil, errNoIssuedAt
			}
			if iat.After(time.Now().Add(idpLeeway)) {
				return nil, jwt.ErrTokenUsedBeforeIssued
			}
			kid, _ := t.Header["kid"].(string)
			if kid == "" {
				return nil, errNoKID
			}
			key, err := keySource.PublicKey(kid)
			if err != nil {
				return nil, jwtutil.NotPublished(jwtutil.NotPublishedSince(err, received), iat.Time)
			}
			return key, nil
		})
	switch {
	case errors.Is(err, jwtutil.ErrKeyNotPublished):
		return invalid("the subject token didn't verify against its identity provider", err)
	case errors.Is(err, jwtutil.ErrKeyUnavailable):
		// The provider's keys couldn't be read, or its set predates both the
		// request and the token: neither is decided, so retry.
		return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.NoDelegationDenial,
			subjectKeyUnavailable("the identity provider's signing key for the subject token isn't available yet: retry", err,
				retryAfter(keySource.NextRefresh()))
	case errors.Is(err, jwt.ErrTokenExpired):
		return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.SubjectTokenExpired, subjectInvalid(errors.New("the subject token has expired"))
	case err != nil:
		return invalid("the subject token didn't verify against its identity provider", err)
	}
	if !isAccessToken(parsed.Header, claims) {
		return invalid("the subject token isn't an access token", fmt.Errorf("header typ %v, claim typ %v", parsed.Header["typ"], claims["typ"]))
	}
	aud, err := claims.GetAudience()
	if err != nil || !slices.ContainsFunc(aud, func(a string) bool { return slices.Contains(source.Audiences, a) }) {
		return invalid("the subject token isn't for an audience the actor's subject-token source lists", fmt.Errorf("aud %v", claims["aud"]))
	}
	expAt, err := claims.GetExpirationTime()
	if err != nil || expAt == nil {
		return invalid("the subject token has no expiry", err)
	}
	if time.Until(expAt.Time) < time.Second {
		return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.SubjectTokenExpired, subjectInvalid(errors.New("the subject token is about to expire"))
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return invalid("the subject token has no sub", nil)
	}
	// authn#165: the subject must be a PERSON. A token from a user's sign-in
	// carries the session it belongs to (sid); a service account's
	// client-credentials token has no session, and so no person behind it.
	// Measured on Keycloak 26.6.3: sid is present on authorization-code,
	// refreshed, offline and refreshed-offline user tokens alike, and absent
	// from client credentials. The username can't tell them apart (a real
	// user may be named service-account-...), and client_id can't either
	// across providers: RFC 9068 section 2.2 puts it on every access token.
	// A provider configured to leave sid out of access tokens (Keycloak's
	// lightweight access tokens) is refused here too: fail closed.
	if sid, ok := claims["sid"].(string); !ok || sid == "" {
		return jwtutil.UserInfo{}, time.Time{}, "", nil, auditlog.SubjectNotAPerson, status.RefusedPrivately(CauseSubjectNotAPerson,
			errors.New("the subject token isn't a person's: it carries no user session (sid), as a service account's token doesn't; if it is a user's, the identity provider must include sid in its access tokens"),
			fmt.Errorf("sid %v", claims["sid"]))
	}
	preferred, ok := stringClaim(claims, "preferred_username")
	if !ok {
		return invalid("the subject token's preferred_username isn't a string", nil)
	}
	groups, ok := stringListClaim(claims, "groups")
	if !ok {
		return invalid("the subject token's groups aren't a list of strings", nil)
	}

	// spec.onlyAllowedGroups, as the sign-in applies it: only the admitted groups
	// are issued, before any other check looks at them.
	if err := kubeconfig.ValidateOnlyAllowedGroups(keys.OnlyAllowedGroups, keys.AllowedGroups); err != nil {
		return failed("this OIDCConfig's spec.onlyAllowedGroups is invalid", fmt.Errorf("OIDCConfig %q: %w", source.OIDCConfig, err))
	}
	if keys.OnlyAllowedGroups {
		var left int
		groups, left = kubeconfig.KeepAllowedGroups(keys.AllowedGroups, groups)
		log.Info().Str("name", source.OIDCConfig).Int("groupsLeftOut", left).Msg("issuing only the admitted groups")
	}

	user := userinfo.NewDefaultUser(kubeutil.MakeDNS1123Compatible(preferred), "", groups, nil)
	user.Subject = userinfo.Subject{Issuer: keys.Issuer, ID: sub}
	person := jwtutil.UserInfo{Username: user.GetUserName(), Groups: user.GetGroups(), Principal: jwtutil.PrincipalHuman}

	lookup, err := r.nameLookup()
	if err != nil {
		return failed("the name lookup couldn't be built", err)
	}
	allowed := keys.AllowedGroups
	admit := kubeconfig.Admit(func(u userinfo.Info) error {
		if len(allowed) == 0 || slices.ContainsFunc(u.GetGroups(), func(g string) bool { return slices.Contains(allowed, g) }) {
			return nil
		}
		return kubeconfig.Refused(kubeconfig.RefusalGroupNotAllowed, status.Refused(CauseGroupNotAllowed,
			errors.New("the person is in none of the groups the OIDCConfig admits")))
	})
	// The access token's second-factor claim, read as the sign-in reads the ID
	// token's, with the same OIDCConfig's mapping (authn#255). The signature
	// verified above; a claim that is missing or malformed proves nothing.
	mapping, mapErr := kubeconfig.SecondFactorFromSpec(keys.SecondFactor)
	if mapErr != nil {
		return failed("this OIDCConfig's spec.secondFactor is invalid", fmt.Errorf("OIDCConfig %q: %w", source.OIDCConfig, mapErr))
	}
	proof := kubeconfig.WithSecondFactorProof(mapping.Read(claims))
	// authn#260: the provider's token counts only if the person signed in at the
	// provider at or after the moment their sign-in was ended.
	signedIn := signedInAt(claims, received)
	claim, err = kubeconfig.VouchForExchange(ctx, lookup, r.opts.Naming, r.opts.GroupNames, log, storage.StrategyOIDC, user, admit, proof,
		kubeconfig.TokenIssuedAt(signedIn))
	if err == nil {
		// A blocked person is refused whatever the token says.
		err = kubeconfig.RefuseIfBlocked(ctx, r.opts.Blocks, user.GetUserName(), log)
	}
	if err != nil {
		if why := kubeconfig.RefusalOf(err); why == kubeconfig.RefusalInsufficientAssurance {
			// An offline token doesn't pick up a proof given later: the agent has
			// to be connected again, so say so.
			err = kubeconfig.Refused(why, status.Refused(status.CauseSecondFactorRequired,
				errors.New("the person's groups require a second factor and the subject token doesn't prove one: the person gives it at their identity provider and the agent is connected again, since an offline token does not pick up a new proof")))
		}
		if why := kubeconfig.RefusalOf(err); why == kubeconfig.RefusalSessionEnded {
			err = kubeconfig.Refused(why, endedAtProvider(signedIn))
		}
		if why := kubeconfig.RefusalOf(err); why != "" {
			return jwtutil.UserInfo{}, time.Time{}, "", &person, auditlog.DelegationRefusal(why), err
		}
		return jwtutil.UserInfo{}, time.Time{}, "", &person, auditlog.NoDelegationDenial, err
	}
	return person, expAt.Time, claim, &person, auditlog.NoDelegationDenial, nil
}

// providersUnavailable says whether every error is a provider's outage
// (resolvers.ErrProviderUnavailable), and the soonest time one of them will
// be fetched again.
func providersUnavailable(errs []error) (time.Time, bool) {
	var soonest time.Time
	for _, err := range errs {
		if !errors.Is(err, resolvers.ErrProviderUnavailable) {
			return time.Time{}, false
		}
		if at, ok := resolvers.RetryAt(err); ok && (soonest.IsZero() || at.Before(soonest)) {
			soonest = at
		}
	}
	return soonest, len(errs) > 0
}

// retryAfter is how long until next, when the key source may fetch the
// provider's keys again (its refresh floor) or the discovery document's
// failure lapses, and at least a second: from then on, the next exchange
// reads them afresh.
func retryAfter(next time.Time) time.Duration {
	return max(time.Until(next), time.Second)
}

// errNoKID refuses an access token without a kid: Keycloak always names the
// key it signed with, and without one a key the provider doesn't publish
// can't be told from one authn can't pick.
var errNoKID = errors.New("the token names no signing key (kid)")

// errNoIssuedAt refuses an access token without iat, which RFC 9068 §2.2
// requires: without it a kid the provider doesn't publish can't be told from
// one its cached key set predates.
var errNoIssuedAt = errors.New("the token has no issue time (iat)")

// isAccessToken says whether a verified token is an access token: typ at+jwt
// in its header (RFC 9068 §2.1), or typ Bearer in its claims, as Keycloak
// marks its access tokens (its ID tokens carry typ ID, its refresh tokens
// typ Refresh).
func isAccessToken(header map[string]any, claims jwt.MapClaims) bool {
	typ, _ := header["typ"].(string)
	if strings.EqualFold(typ, "at+jwt") || strings.EqualFold(typ, "application/at+jwt") {
		return true
	}
	claimed, _ := claims["typ"].(string)
	return claimed == "Bearer"
}

// idpKeysTimeout bounds one fetch of a provider's keys with a client of its own.
const idpKeysTimeout = 5 * time.Second

// idpKeysID is what a provider's keys are kept by: where they are, and the
// client they are read with, one per CA (nil: the system roots).
type idpKeysID struct {
	url    string
	client *http.Client
}

// idpKeySource is the identity provider's key source for url read with cli, so
// its keys are fetched once and refreshed as the source decides.
func (r *route) idpKeySource(url string, cli *http.Client) *jwtutil.JWKSKeySource {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := idpKeysID{url: url, client: cli}
	if s, ok := r.idpKeys[id]; ok {
		return s
	}
	var opts []jwtutil.JWKSOption
	if cli != nil {
		bounded := *cli
		bounded.Timeout = idpKeysTimeout
		opts = append(opts, jwtutil.WithJWKSHTTPClient(&bounded))
	}
	s := jwtutil.NewJWKSKeySource(url, opts...)
	r.idpKeys[id] = s
	return s
}

// stringClaim is claims[key] as a string; absent is "", true; any other type
// is false.
func stringClaim(claims jwt.MapClaims, key string) (string, bool) {
	v, ok := claims[key]
	if !ok || v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

// stringListClaim is claims[key] as a list of strings; absent is nil, true;
// anything but a list of strings is false.
func stringListClaim(claims jwt.MapClaims, key string) ([]string, bool) {
	v, ok := claims[key]
	if !ok || v == nil {
		return nil, true
	}
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// signedInAt is when the person signed in at the identity provider, for the
// comparison with their valid-after: the token's auth_time (OpenID Connect Core,
// section 2), or its iat when that is earlier. A provider keeps auth_time when it
// renews a token and writes a new iat, so iat alone would let a connection made
// before the person's sign-in was ended go on.
//
// It is the zero time, which any valid-after voids, when the token has no
// auth_time, one that isn't a time, or one in the future (now plus idpLeeway).
func signedInAt(claims jwt.MapClaims, now time.Time) time.Time {
	at, ok := claims["auth_time"].(float64)
	if !ok || at < 1 || at > float64(now.Add(idpLeeway).Unix()) {
		return time.Time{}
	}
	signedIn := time.Unix(int64(at), 0)
	if iat, err := claims.GetIssuedAt(); err == nil && iat != nil && iat.Before(signedIn) {
		return iat.Time
	}
	return signedIn
}

// endedAtProvider refuses a provider's token whose sign-in was ended. Signing in
// at Krateo doesn't help a connected agent, so it says what does.
func endedAtProvider(signedIn time.Time) error {
	public := errors.New("the person's sign-in was ended after they signed in at the identity provider: they sign in there again, then connect the agent again")
	if signedIn.IsZero() {
		public = errors.New("the person's sign-in was ended, and the subject token doesn't say when they signed in at the identity provider (auth_time): the provider must include auth_time in its access tokens")
	}
	return status.CauseError{Code: http.StatusUnauthorized, Cause: status.CauseSessionEnded, Err: public}
}
