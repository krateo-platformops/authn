package strategies

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/routes"
	authbasic "github.com/krateo-platformops/authn/internal/routes/auth/basic"
	authldap "github.com/krateo-platformops/authn/internal/routes/auth/ldap"
	authoauth "github.com/krateo-platformops/authn/internal/routes/auth/oauth"
	authoidc "github.com/krateo-platformops/authn/internal/routes/auth/oidc"

	"github.com/rs/zerolog"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// EnvBasicListed is the variable chart value basic.listed renders.
const EnvBasicListed = "AUTHN_BASIC_LISTED"

// List serves GET /strategies. basicListed false leaves the basic entry out
// even when Users exist: it only hides the form, /basic/login still serves.
func List(rc *rest.Config, basicListed bool) routes.Route {
	return &strategiesRoute{
		rc:          rc,
		basicListed: basicListed,
		discovery:   resolvers.NewSignInPageCache(rc),
	}
}

const (
	Path = "/strategies"

	// HeaderIncomplete is "true" when a method that is configured may be missing
	// from the list and asking again may bring it: a listed provider doesn't
	// answer, or the configurations couldn't be read. Retry-After comes with it.
	// The answer stays 200 with the methods that are known. It names neither the
	// provider nor the reason: anybody may call this route.
	HeaderIncomplete = "X-Strategies-Incomplete"
)

// gaps collects what may be missing from the list.
type gaps struct {
	found bool
	retry time.Time // the soonest time asking again is worthwhile
}

// add notes that asking again at the given time may complete the list.
func (g *gaps) add(at time.Time) {
	if !g.found || at.Before(g.retry) {
		g.retry = at
	}
	g.found = true
}

// unread notes a failed read of one kind of configuration. A kind that isn't
// installed has none.
func (g *gaps) unread(err error) {
	if !apierrors.IsNotFound(err) {
		g.add(time.Now().Add(resolvers.SignInPageOutageTTL))
	}
}

// leftOut notes a provider whose entry is left out. Only an outage counts:
// waiting doesn't repair a wrong configuration.
func (g *gaps) leftOut(err error) {
	if !errors.Is(err, resolvers.ErrProviderUnavailable) {
		return
	}
	at, ok := resolvers.RetryAt(err)
	if !ok {
		at = time.Now().Add(resolvers.SignInPageOutageTTL)
	}
	g.add(at)
}

// write sets the headers, before the status is written.
func (g *gaps) write(h http.Header) {
	if !g.found {
		return
	}
	h.Set(HeaderIncomplete, "true")
	// Whole seconds, rounded up: a caller that waits so long isn't too early.
	secs := int64((time.Until(g.retry) + time.Second - 1) / time.Second)
	h.Set("Retry-After", strconv.FormatInt(max(secs, 1), 10))
}

var _ routes.Route = (*strategiesRoute)(nil)

type strategiesRoute struct {
	rc          *rest.Config
	basicListed bool
	// discovery keeps the providers' documents between calls: nobody has to
	// sign in to call this route, and it must not reach a provider every time.
	discovery *resolvers.DiscoveryCache
}

func (r *strategiesRoute) Name() string {
	return "strategies"
}

func (r *strategiesRoute) Pattern() string {
	return Path
}

func (r *strategiesRoute) Method() string {
	return http.MethodGet
}

func (r *strategiesRoute) Handler() http.HandlerFunc {
	return func(wri http.ResponseWriter, req *http.Request) {
		log := zerolog.Ctx(req.Context()).With().
			Str("namespace", os.Getenv(util.NamespaceEnvVar)).
			Logger()

		list := []strategy{}
		var missing gaps

		// Not a security control: unlisted, /basic/login serves as before.
		if r.basicListed {
			if tot, err := r.countBasicAuthUsers(); err == nil {
				if tot > 0 {
					list = append(list, strategy{
						Kind: "basic", Path: authbasic.Path,
					})
				}
			} else {
				missing.unread(err)
				log.Err(err).Msg("unable to get basic auth strategy")
			}
		}

		all, err := r.forOIDC(req.Context(), log, &missing)
		if err == nil {
			list = append(list, all...)
		} else {
			missing.unread(err)
			log.Err(err).Msg("unable to get oidc auth strategies")
		}

		all, err = r.forLDAP()
		if err == nil {
			list = append(list, all...)
		} else {
			missing.unread(err)
			log.Err(err).Msg("unable to get ldap auth strategies")
		}

		all, err = r.forOAuth()
		if err == nil {
			list = append(list, all...)
		} else {
			missing.unread(err)
			log.Err(err).Msg("unable to get oauth auth strategies")
		}

		// Headers must be set before WriteHeader: after it they are ignored and
		// Go sniffs the body as text/plain.
		wri.Header().Set("Content-Type", "application/json")
		missing.write(wri.Header())
		wri.WriteHeader(http.StatusOK)

		enc := json.NewEncoder(wri)
		enc.SetIndent("", "  ")
		if err := enc.Encode(list); err != nil {
			log.Err(err).Msg("unable to serve json encoded strategy list")
		}
	}
}

func (r *strategiesRoute) countBasicAuthUsers() (int, error) {
	all, err := resolvers.UserList(r.rc)
	if err != nil {
		return 0, err
	}

	return len(all), nil
}

func (r *strategiesRoute) forOIDC(ctx context.Context, log zerolog.Logger, missing *gaps) ([]strategy, error) {
	all, err := resolvers.OIDCConfigListRaw(ctx, r.rc)
	if err != nil {
		return []strategy{}, err
	}

	if len(all.Items) == 0 {
		return []strategy{}, nil
	}

	res := make([]strategy, 0, len(all.Items))
	for _, x := range all.Items {
		// Unlisted: served by name, not advertised (not a security control).
		if !x.Spec.IsListed() {
			continue
		}
		// A provider that can't be reached costs its own entry, never another's.
		if err := r.discovery.Endpoints(ctx, &x); err != nil {
			missing.leftOut(err)
			log.Err(err).Str("name", x.Name).Msg("oidc auth strategy left out")
			continue
		}
		if x.Spec.Graphics == nil {
			x.Spec.Graphics = getDefaultGraphicsObject("OIDC")
		}
		ext := map[string]string{
			"authCodeURL": x.Spec.AuthorizationURL,
			"redirectURL": x.Spec.RedirectURI,
			// Public: it is already in authCodeURL. The secret never is.
			"clientID": x.Spec.ClientID,
		}
		// For RP-initiated logout: the portal builds the request itself,
		// with client_id and its own post_logout_redirect_uri. Omitted, not
		// empty, when the provider has none.
		if x.Spec.EndSessionURL != "" {
			ext["endSessionURL"] = x.Spec.EndSessionURL
		}
		// Step-up hints, so the portal can build the step-up authorization
		// request without hardcoding IdP values or composing URLs itself.
		stepUp, err := authoidc.StepUpExtensions(x.Spec.StepUp, x.Spec.AuthorizationURL)
		if err != nil {
			log.Warn().Err(err).Str("name", x.Name).Msg("step-up not advertised")
		}
		maps.Copy(ext, stepUp)
		// Where the provider's methods are read, a person refused for a missing
		// second factor is told where to give it (authn#255).
		secondFactor, err := authoidc.SecondFactorExtensions(x.Spec.SecondFactor, x.Spec.StepUp, x.Spec.AuthorizationURL)
		if err != nil {
			log.Warn().Err(err).Str("name", x.Name).Msg("second factor sign-in not advertised")
		}
		maps.Copy(ext, secondFactor)
		// How a sign-out ends the provider's session too (authn#284).
		signOut, err := authoidc.SignOutExtensions(x.Spec.ProviderSignOut, x.Spec.EndSessionURL, x.Spec.AuthorizationURL)
		if err != nil {
			log.Warn().Err(err).Str("name", x.Name).Msg("sign-out at the provider not advertised")
		}
		maps.Copy(ext, signOut)

		res = append(res, strategy{
			Kind:       "oidc",
			Path:       authoidc.Path,
			Name:       x.Name,
			Graphics:   x.Spec.Graphics,
			Extensions: ext,
		})
	}
	return res, nil
}

func (r *strategiesRoute) forLDAP() ([]strategy, error) {
	all, err := resolvers.LDAPConfigList(r.rc)
	if err != nil {
		return []strategy{}, err
	}

	if len(all.Items) == 0 {
		return []strategy{}, nil
	}

	res := make([]strategy, len(all.Items))
	for i, x := range all.Items {
		if x.Spec.Graphics == nil {
			x.Spec.Graphics = getDefaultGraphicsObject("LDAP")
		}
		res[i] = strategy{
			Kind:     "ldap",
			Path:     authldap.Path,
			Name:     x.Name,
			Graphics: x.Spec.Graphics,
		}
	}
	return res, nil
}

func (r *strategiesRoute) forOAuth() ([]strategy, error) {
	dyn, err := dynamic.NewForConfig(r.rc)
	if err != nil {
		return []strategy{}, err
	}

	all, err := resolvers.ListOAuthConfigs(dyn)
	if err != nil {
		return []strategy{}, err
	}

	res := make([]strategy, len(all))
	for i, x := range all {
		if x.Graphics == nil {
			x.Graphics = getDefaultGraphicsObject("OAuth2")
		}
		res[i] = strategy{
			Kind:     "oauth",
			Path:     authoauth.Path,
			Name:     x.Name,
			Graphics: x.Graphics,
			Extensions: map[string]string{
				"authCodeURL": x.AuthCodeURL,
				"redirectURL": x.RedirectURL,
			},
		}
	}
	return res, nil
}

type strategy struct {
	Kind       string            `json:"kind"`
	Name       string            `json:"name,omitempty"`
	Graphics   *core.Graphics    `json:"graphics,omitempty"`
	Path       string            `json:"path"`
	Extensions map[string]string `json:"extensions,omitempty"`
}
