package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/sessions"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"k8s.io/client-go/rest"
)

// LogoutPath ends the provider's session of a person who signs out (authn#284).
const LogoutPath = "/oidc/logout"

// CauseProviderSignOutNotEnabled refuses a sign-out at a provider whose
// OIDCConfig has no spec.providerSignOut, or no end-session endpoint (403).
const CauseProviderSignOutNotEnabled status.CauseType = "ProviderSignOutNotEnabled"

// providerSignOutWork bounds the calls to the provider: a browser is waiting,
// and an answer that takes longer is "unconfirmed".
const providerSignOutWork = 5 * time.Second

// What a sign-out did at the provider: LogoutResponse.Provider.
const (
	// ProviderEnded: the provider confirmed that the session ended.
	ProviderEnded = "ended"
	// ProviderNone: the browser's session there is somebody else's. Nothing was
	// ended.
	ProviderNone = "none"
	// ProviderUnconfirmed: authn doesn't know. The portal goes to the
	// provider's own sign-out page.
	ProviderUnconfirmed = "unconfirmed"

	// ScopeSession: the session of the browser that signs out ended.
	ScopeSession = "session"
)

// LogoutResponse is the 200 answer of POST /oidc/logout.
type LogoutResponse struct {
	Provider string `json:"provider"`
	// Scope says which sessions ended, with ProviderEnded only.
	Scope string `json:"scope,omitempty"`
}

// LogoutOptions configure POST /oidc/logout.
type LogoutOptions struct {
	// Owner reads whose token the request carries: the one POST /logout ended.
	Owner sessions.TokenOwner
	// Claims are the identities a username's sessions belong to.
	Claims func(ctx context.Context, log zerolog.Logger, username string) ([]string, error)
}

// Logout returns POST /oidc/logout. The portal calls it after POST /logout, with
// a code it got from the provider with prompt=none. It issues nothing: the
// tokens the code is worth end the provider's session and are discarded.
func Logout(rc *rest.Config, opts LogoutOptions) routes.Route {
	return &logoutRoute{rc: rc, opts: opts}
}

type logoutRoute struct {
	rc   *rest.Config
	opts LogoutOptions
}

func (r *logoutRoute) Name() string    { return "oidc.logout" }
func (r *logoutRoute) Pattern() string { return LogoutPath }
func (r *logoutRoute) Method() string  { return http.MethodPost }

func (r *logoutRoute) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := *zerolog.Ctx(req.Context())
		fail := func(err error) {
			status.LogFailure(log, err).Msg("sign-out at the provider refused or failed")
			encode.Refusal(wri, err)
		}
		who, _, err := r.opts.Owner.Person(req)
		if err != nil {
			sessions.Challenge(wri, err)
			fail(err)
			return
		}
		name, code, verifier := req.URL.Query().Get("name"), req.Header.Get(authCodeKey), req.Header.Get(codeVerifierKey)
		switch {
		case name == "":
			fail(status.BadRequest(status.CauseMissingConfigName, errors.New("OIDCConfig 'name' must be specified")))
			return
		case code == "":
			fail(status.BadRequest(status.CauseMissingAuthorizationCode, fmt.Errorf("the %s header must carry the authorization code", authCodeKey)))
			return
		case verifier == "":
			fail(status.BadRequest(CauseMissingCodeVerifier, fmt.Errorf("the %s header must carry the PKCE verifier (RFC 7636)", codeVerifierKey)))
			return
		}

		// The work goes on when the page is closed, and is bounded.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), providerSignOutWork)
		defer cancel()
		cfg, err := getConfig(ctx, r.rc, name)
		if err != nil {
			fail(err)
			return
		}
		if !cfg.ProviderSignOut || cfg.EndSessionURL == "" {
			fail(status.Refused(CauseProviderSignOutNotEnabled, errors.New("a sign-out doesn't end this provider's session (spec.providerSignOut)")))
			return
		}

		res := LogoutResponse{Provider: ProviderUnconfirmed}
		ended, err := r.end(ctx, log, cfg, who.Username, code, verifier)
		switch {
		case err != nil:
			// The person is signed out of Krateo already. The portal is told that
			// the provider's part isn't certain, and the log says why.
			status.LogFailure(log, err).Str("name", name).Msg("sign-out at the provider not confirmed")
		case ended:
			res = LogoutResponse{Provider: ProviderEnded, Scope: ScopeSession}
		default:
			res.Provider = ProviderNone
		}
		log.Info().Str("name", name).Str("provider", res.Provider).Msg("sign-out at the provider done")
		wri.Header().Set("Content-Type", "application/json")
		wri.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(wri).Encode(res)
	}
}

// end exchanges the code and ends the session it stands for, if it is
// username's own: between the sign-in and the sign-out somebody else may have
// signed in at the provider in the same browser, and theirs isn't ended (false).
func (r *logoutRoute) end(ctx context.Context, log zerolog.Logger, cfg *oidcConfig, username, code, verifier string) (bool, error) {
	own, err := r.opts.Claims(ctx, log, username)
	if err != nil {
		return false, fmt.Errorf("reading whose sign-in it is: %w", err)
	}
	claims, token, err := exchangeCode(ctx, code, verifier, cfg)
	if err != nil {
		return false, err
	}
	iss, _ := claims["iss"].(string)
	sub, ok, err := stringClaim(claims, "sub")
	if err != nil || !ok || sub == "" {
		return false, errors.New("the ID token names nobody: no usable sub")
	}
	session := storage.EncodeClaim(storage.StrategyOIDC, iss, sub)
	same := false
	for _, c := range own {
		same = same || storage.SameClaim(c, session)
	}
	if !same {
		return false, nil
	}
	if token.RefreshToken == "" {
		return false, errors.New("the provider sent no refresh token to end the session with")
	}
	return true, endSession(ctx, cfg, token.RefreshToken)
}

// endSession ends the provider's session refreshToken belongs to. Only a 204 is
// an end: a provider that doesn't take a refresh token here answers its sign-out
// page, a redirect or an error, and none of them says that a session ended.
func endSession(ctx context.Context, cfg *oidcConfig, refreshToken string) error {
	data := url.Values{"client_id": {cfg.ClientID}, "refresh_token": {refreshToken}}
	if !cfg.Public {
		data.Set("client_secret", cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.EndSessionURL, strings.NewReader(data.Encode()))
	if err != nil {
		return fmt.Errorf("creating the request to the end-session endpoint: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cfg.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("calling the end-session endpoint: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("the end-session endpoint answered %d, not 204", resp.StatusCode)
	}
	return nil
}

// The /strategies extensions that tell the portal how to end the provider's
// session at a sign-out.
const (
	// ExtSignOutAuthCodeURL is the authorization request to redirect to: the
	// entry's authCodeURL with prompt=none, and without what would make the
	// provider ask something (acr_values, max_age).
	ExtSignOutAuthCodeURL = "signOutAuthCodeURL"
	// ExtSignOutPath is where to POST the code: /oidc/logout.
	ExtSignOutPath = "signOutPath"
)

// SignOutExtensions returns them for an OIDCConfig with spec.providerSignOut and
// an end-session endpoint: nil when either is missing, an error when authCodeURL
// can't be parsed.
func SignOutExtensions(spec *oidcv1alpha1.OIDCProviderSignOut, endSessionURL, authCodeURL string) (map[string]string, error) {
	if spec == nil || endSessionURL == "" {
		return nil, nil
	}
	u, err := url.Parse(authCodeURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("authCodeURL %q is not an absolute URL: %v", authCodeURL, err)
	}
	q := u.Query()
	q.Set("prompt", "none")
	q.Del("acr_values")
	q.Del("max_age")
	u.RawQuery = q.Encode()
	return map[string]string{ExtSignOutAuthCodeURL: u.String(), ExtSignOutPath: LogoutPath}, nil
}
