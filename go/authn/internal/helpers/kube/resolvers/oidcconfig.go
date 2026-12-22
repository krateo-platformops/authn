package resolvers

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/kube/client"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/outbound"
	"golang.org/x/sync/singleflight"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
)

// ErrIssuerConflict reports an OIDCConfig whose spec.issuer differs from the
// issuer its discovery document advertises.
var ErrIssuerConflict = errors.New("spec.issuer differs from the discovered issuer")

// ErrDiscoveryFailed reports a discovery document that could not be read.
var ErrDiscoveryFailed = errors.New("OIDC discovery failed")

// ErrProviderUnavailable reports a discovery fetch the provider didn't
// answer: the connection failed or timed out, or it answered 5xx or 429. That
// is an outage, which a retry may outlast, not a misconfiguration (a 404, a
// redirect, a document that isn't one), which needs an admin. It always comes
// with ErrDiscoveryFailed.
var ErrProviderUnavailable = errors.New("the identity provider is unavailable")

// retryAtError is a cached discovery failure with when TokenKeysResolver will
// fetch the document again.
type retryAtError struct {
	err error
	at  time.Time
}

func (e retryAtError) Error() string { return e.err.Error() }
func (e retryAtError) Unwrap() error { return e.err }

// RetryAt is when the TokenKeysResolver that returned err will next fetch the
// discovery document it failed on, and whether err carries that time.
func RetryAt(err error) (time.Time, bool) {
	var r retryAtError
	if !errors.As(err, &r) {
		return time.Time{}, false
	}
	return r.at, true
}

// ErrEndpointsMissing reports an OIDCConfig whose authorize or token endpoint
// is known neither from its spec nor from discovery.
var ErrEndpointsMissing = errors.New("authorize or token endpoint unknown")

type DiscoveryEndpointResponse struct {
	Issuer                 string `json:"issuer"`
	Authorization_endpoint string `json:"authorization_endpoint"`
	Token_endpoint         string `json:"token_endpoint"`
	Userinfo_endpoint      string `json:"userinfo_endpoint"`
	// End_session_endpoint is where RP-initiated logout goes (OpenID Connect
	// RP-Initiated Logout 1.0 §2.1).
	End_session_endpoint string `json:"end_session_endpoint"`
	// JWKSURI is where the provider publishes the keys its tokens are
	// signed with (OpenID Connect Discovery 1.0 §3, jwks_uri).
	JWKSURI string `json:"jwks_uri"`
}

func OIDCConfigGet(ctx context.Context, rc *rest.Config, name string) (*oidcv1alpha1.OIDCConfig, error) {
	res, err := getOIDCConfig(ctx, rc, name)
	if err != nil {
		return nil, err
	}
	return res, resolveOIDCConfig(ctx, res)
}

// getOIDCConfig reads the OIDCConfig name in the operator namespace, as
// stored.
func getOIDCConfig(ctx context.Context, rc *rest.Config, name string) (*oidcv1alpha1.OIDCConfig, error) {
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		return nil, fmt.Errorf("unable to resolve service namespace: %w", err)
	}

	cli, err := client.New(rc, schema.GroupVersion{
		Group:   oidcv1alpha1.Group,
		Version: oidcv1alpha1.Version,
	})
	if err != nil {
		return nil, err
	}

	res := &oidcv1alpha1.OIDCConfig{}
	err = cli.Get().Resource("oidcconfigs").
		Namespace(ns).Name(name).
		Do(ctx).
		Into(res)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ErrNoJWKS reports an OIDCConfig whose provider's signing keys can't be
// found: it has no discoveryURL, or its discovery document has no jwks_uri.
// An access token can't be verified without them (authn#155).
var ErrNoJWKS = errors.New("the identity provider's signing keys are unknown")

// OIDCTokenKeys is what verifying an access token an OIDCConfig's provider
// issued takes (authn#155): the issuer the token must carry, where the
// provider's signing keys are published, and the config's allowedGroups.
// MapsThroughRESTAction says the config sets restActionRef: its sign-in maps
// the person through a RESTAction, which a token exchange doesn't run, so an
// exchange refuses the config (Diego, 2026-11-13) rather than map the person
// differently from their sign-in.
type OIDCTokenKeys struct {
	Issuer        string
	JWKSURI       string
	AllowedGroups []string
	// OnlyAllowedGroups is the config's spec.onlyAllowedGroups: the identity
	// gets only the groups AllowedGroups names.
	OnlyAllowedGroups     bool
	MapsThroughRESTAction bool
	// SecondFactor is the config's spec.secondFactor, nil when unset: how to
	// read from the access token whether the person gave a second factor
	// (authn#255).
	SecondFactor *oidcv1alpha1.OIDCSecondFactor
}

// Discovery documents are cached for DiscoveryTTL after a successful fetch,
// and for DiscoveryFailureTTL after a failed one, so a provider that is down
// isn't fetched on every exchange either.
const (
	DiscoveryTTL        = 5 * time.Minute
	DiscoveryFailureTTL = 30 * time.Second
)

// TokenKeysResolver resolves OIDCConfigs' OIDCTokenKeys for token exchanges
// (authn#155). It reads the OIDCConfig on every call, as a sign-in does, so a
// change to its allowedGroups, issuer or restActionRef applies at once. The
// provider's discovery document, which only the provider changes, is cached
// by URL, and concurrent exchanges share one fetch of it. It is safe for
// concurrent use.
type TokenKeysResolver struct {
	rc  *rest.Config
	now func() time.Time

	mu     sync.Mutex
	docs   map[string]cachedDiscovery
	flight singleflight.Group
}

type cachedDiscovery struct {
	doc   DiscoveryEndpointResponse
	err   error
	until time.Time
}

func NewTokenKeysResolver(rc *rest.Config) *TokenKeysResolver {
	return &TokenKeysResolver{rc: rc, now: time.Now, docs: map[string]cachedDiscovery{}}
}

// TokenKeys reads the OIDCConfig name and its provider's discovery document
// for OIDCTokenKeys.
func (r *TokenKeysResolver) TokenKeys(ctx context.Context, name string) (OIDCTokenKeys, error) {
	cfg, err := getOIDCConfig(ctx, r.rc, name)
	if err != nil {
		return OIDCTokenKeys{}, err
	}
	return tokenKeys(ctx, cfg, r.discovery)
}

// discovery is the discovery document at url, from the cache while it is
// fresh. Otherwise one fetch serves every caller waiting on url. The fetch is
// bounded by discoveryTimeout, not by a caller's context, so its outcome,
// a timeout included, is always the provider's and is cached. A caller that
// gives up stops waiting without abandoning the fetch for the others.
func (r *TokenKeysResolver) discovery(ctx context.Context, url string) (DiscoveryEndpointResponse, error) {
	r.mu.Lock()
	c, ok := r.docs[url]
	r.mu.Unlock()
	if ok && r.now().Before(c.until) {
		return c.doc, c.err
	}
	fetched := r.flight.DoChan(url, func() (any, error) {
		doc, err := fetchDiscovery(context.WithoutCancel(ctx), url)
		until := r.now().Add(DiscoveryTTL)
		if err != nil {
			until = r.now().Add(DiscoveryFailureTTL)
			err = retryAtError{err: err, at: until}
		}
		r.mu.Lock()
		r.docs[url] = cachedDiscovery{doc: doc, err: err, until: until}
		r.mu.Unlock()
		return doc, err
	})
	select {
	case res := <-fetched:
		doc, _ := res.Val.(DiscoveryEndpointResponse)
		return doc, res.Err
	case <-ctx.Done():
		return DiscoveryEndpointResponse{}, fmt.Errorf("%w: %v", ErrDiscoveryFailed, ctx.Err())
	}
}

// tokenKeys is cfg's OIDCTokenKeys, its discovery document read by discover.
// The issuer follows the login's rule (resolveOIDCConfig): spec.issuer when
// set, which must then equal the discovered issuer, else the discovered one.
// The keys come only from discovery, which every access token's verification
// needs.
func tokenKeys(ctx context.Context, cfg *oidcv1alpha1.OIDCConfig,
	discover func(context.Context, string) (DiscoveryEndpointResponse, error)) (OIDCTokenKeys, error) {
	if cfg.Spec.DiscoveryURL == "" {
		return OIDCTokenKeys{}, fmt.Errorf("%w: the OIDCConfig has no discoveryURL", ErrNoJWKS)
	}
	doc, err := discover(ctx, cfg.Spec.DiscoveryURL)
	if err != nil {
		return OIDCTokenKeys{}, err
	}
	issuer := cfg.Spec.Issuer
	switch {
	case issuer == "":
		issuer = doc.Issuer
	case doc.Issuer != "" && doc.Issuer != issuer:
		return OIDCTokenKeys{}, fmt.Errorf("%w: spec.issuer %q, discovery %q", ErrIssuerConflict, issuer, doc.Issuer)
	}
	if issuer == "" {
		return OIDCTokenKeys{}, fmt.Errorf("%w: neither spec.issuer nor discovery names the issuer", ErrDiscoveryFailed)
	}
	if doc.JWKSURI == "" {
		return OIDCTokenKeys{}, fmt.Errorf("%w: the discovery document has no jwks_uri", ErrNoJWKS)
	}
	return OIDCTokenKeys{Issuer: issuer, JWKSURI: doc.JWKSURI, AllowedGroups: cfg.Spec.AllowedGroups,
		OnlyAllowedGroups: cfg.Spec.OnlyAllowedGroups, MapsThroughRESTAction: cfg.Spec.RESTActionRef != nil, SecondFactor: cfg.Spec.SecondFactor}, nil
}

// resolveOIDCConfig completes cfg for a login: the endpoints, and the issuer
// the ID token is validated against. With a discoveryURL the discovery
// document is always read, because it is where the issuer comes from. Its
// endpoints are applied only when some endpoint is not set, as before.
// cfg.Spec.Issuer stays empty when neither spec.issuer nor discovery provides
// one; the login refuses such a config.
func resolveOIDCConfig(ctx context.Context, cfg *oidcv1alpha1.OIDCConfig) error {
	if cfg.Spec.DiscoveryURL == "" {
		if cfg.Spec.AuthorizationURL != "" && !strings.Contains(cfg.Spec.AuthorizationURL, "?") {
			cfg.Spec.AuthorizationURL = authCodeURL(cfg)
		}
		return nil
	}

	doc, err := fetchDiscovery(ctx, cfg.Spec.DiscoveryURL)
	if err != nil {
		return err
	}

	switch {
	case cfg.Spec.Issuer == "":
		cfg.Spec.Issuer = doc.Issuer
	case doc.Issuer != "" && doc.Issuer != cfg.Spec.Issuer:
		return fmt.Errorf("%w: spec.issuer %q, discovery %q", ErrIssuerConflict, cfg.Spec.Issuer, doc.Issuer)
	}

	if cfg.Spec.AuthorizationURL == "" || cfg.Spec.TokenURL == "" || cfg.Spec.UserInfoURL == "" {
		return applyDiscovery(cfg, doc)
	}
	if !strings.Contains(cfg.Spec.AuthorizationURL, "?") {
		cfg.Spec.AuthorizationURL = authCodeURL(cfg)
	}
	return nil
}

// OIDCConfigListRaw lists the OIDCConfigs as they are stored, with no
// discovery: what a start-up check of their spec needs (authn#255).
func OIDCConfigListRaw(ctx context.Context, rc *rest.Config) (*oidcv1alpha1.OIDCConfigList, error) {
	return listOIDCConfigs(ctx, rc)
}

func OIDCConfigList(rc *rest.Config) (*oidcv1alpha1.OIDCConfigList, error) {
	res, err := listOIDCConfigs(context.Background(), rc)
	if err != nil {
		return res, err
	}

	for i, item := range res.Items {
		// Whether the CR itself set every login endpoint, before discovery
		// fills any of them.
		explicit := item.Spec.AuthorizationURL != "" && item.Spec.TokenURL != "" && item.Spec.UserInfoURL != ""
		if (item.Spec.AuthorizationURL == "" || item.Spec.TokenURL == "" || item.Spec.UserInfoURL == "") && item.Spec.DiscoveryURL != "" {
			err = doDiscovery(context.Background(), &item)
			res.Items[i].Spec.AuthorizationURL = item.Spec.AuthorizationURL
			res.Items[i].Spec.TokenURL = item.Spec.TokenURL
			res.Items[i].Spec.UserInfoURL = item.Spec.UserInfoURL
			res.Items[i].Spec.EndSessionURL = item.Spec.EndSessionURL
		} else if item.Spec.AuthorizationURL != "" && !strings.Contains(item.Spec.AuthorizationURL, "?") {
			res.Items[i].Spec.AuthorizationURL = authCodeURL(&item)
		}
		// Every endpoint is set, so nothing above read the discovery
		// document, but endSessionURL may still come from it. Only that is
		// taken from it, and a failure only leaves it unset: it must not
		// drop a config whose login endpoints are all explicit.
		if res.Items[i].Spec.EndSessionURL == "" && item.Spec.DiscoveryURL != "" && explicit {
			if doc, derr := fetchDiscovery(context.Background(), item.Spec.DiscoveryURL); derr == nil {
				res.Items[i].Spec.EndSessionURL = doc.End_session_endpoint
			}
		}
	}

	return res, err
}

// OIDCConfigsWithoutIssuer names the OIDCConfigs in the operator namespace
// that set neither spec.issuer nor spec.discoveryURL. authn has no issuer to
// validate their ID tokens against, so their logins are refused.
func OIDCConfigsWithoutIssuer(ctx context.Context, rc *rest.Config) ([]string, error) {
	all, err := listOIDCConfigs(ctx, rc)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, item := range all.Items {
		if item.Spec.Issuer == "" && item.Spec.DiscoveryURL == "" {
			names = append(names, item.Name)
		}
	}
	return names, nil
}

// listOIDCConfigs lists the OIDCConfigs in the operator namespace as stored,
// without discovery.
func listOIDCConfigs(ctx context.Context, rc *rest.Config) (*oidcv1alpha1.OIDCConfigList, error) {
	ns, err := util.GetOperatorNamespace()
	if err != nil {
		return nil, fmt.Errorf("unable to resolve service namespace: %w", err)
	}

	cli, err := client.New(rc, schema.GroupVersion{
		Group:   oidcv1alpha1.Group,
		Version: oidcv1alpha1.Version,
	})
	if err != nil {
		return nil, err
	}

	res := &oidcv1alpha1.OIDCConfigList{}
	err = cli.Get().Resource("oidcconfigs").
		Namespace(ns).
		Do(ctx).
		Into(res)
	return res, err
}

func doDiscovery(ctx context.Context, cfg *oidcv1alpha1.OIDCConfig) error {
	// Use the discovery API to find the TokenURL and UserInfoURL, if present
	if cfg.Spec.DiscoveryURL != "" {
		doc, err := fetchDiscovery(ctx, cfg.Spec.DiscoveryURL)
		if err != nil {
			return err
		}
		return applyDiscovery(cfg, doc)
	}
	return applyDiscovery(cfg, DiscoveryEndpointResponse{})
}

// maxDiscoveryBody caps how much of a discovery document authn reads. A real
// one is a few KiB; the cap keeps a misbehaving or hostile endpoint from
// filling authn's memory.
const maxDiscoveryBody = 1 << 20

// discoveryTimeout bounds one discovery fetch, whatever the caller's context
// allows: a provider that accepts the connection and then stalls can't hold a
// sign-in or an exchange, or a connection, for longer. outbound.Client has
// no timeout of its own.
var discoveryTimeout = 10 * time.Second

func fetchDiscovery(ctx context.Context, discoveryURL string) (DiscoveryEndpointResponse, error) {
	var doc DiscoveryEndpointResponse
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return doc, fmt.Errorf("%w: creating the request: %v", ErrDiscoveryFailed, err)
	}
	resp, err := outbound.Client().Do(request)
	if err != nil {
		if errors.Is(err, outbound.ErrRedirectRefused) {
			return doc, fmt.Errorf("%w: %v", ErrDiscoveryFailed, err)
		}
		return doc, fmt.Errorf("%w: %w: %v", ErrDiscoveryFailed, ErrProviderUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode == http.StatusTooManyRequests {
		return doc, fmt.Errorf("%w: %w: %s answered %d", ErrDiscoveryFailed, ErrProviderUnavailable, discoveryURL, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return doc, fmt.Errorf("%w: %s answered %d", ErrDiscoveryFailed, discoveryURL, resp.StatusCode)
	}
	endpointsDataJson, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBody+1))
	if err != nil {
		return doc, fmt.Errorf("%w: %w: reading the response: %v", ErrDiscoveryFailed, ErrProviderUnavailable, err)
	}
	if len(endpointsDataJson) > maxDiscoveryBody {
		return doc, fmt.Errorf("%w: %s answered more than %d bytes", ErrDiscoveryFailed, discoveryURL, maxDiscoveryBody)
	}
	if err := json.Unmarshal(endpointsDataJson, &doc); err != nil {
		return doc, fmt.Errorf("%w: the response is not a discovery document: %v", ErrDiscoveryFailed, err)
	}
	return doc, nil
}

// applyDiscovery fills cfg's endpoints from the discovery document and checks
// that the authorize and token endpoints are known.
func applyDiscovery(cfg *oidcv1alpha1.OIDCConfig, endpointsData DiscoveryEndpointResponse) error {
	if endpointsData.Authorization_endpoint != "" {
		cfg.Spec.AuthorizationURL = endpointsData.Authorization_endpoint
	}

	if endpointsData.Token_endpoint != "" {
		cfg.Spec.TokenURL = endpointsData.Token_endpoint
	}

	if endpointsData.Userinfo_endpoint != "" {
		cfg.Spec.UserInfoURL = endpointsData.Userinfo_endpoint
	}

	// An explicit spec.endSessionURL wins over the discovered one.
	if cfg.Spec.EndSessionURL == "" && endpointsData.End_session_endpoint != "" {
		cfg.Spec.EndSessionURL = endpointsData.End_session_endpoint
	}

	if (cfg.Spec.TokenURL == "" || cfg.Spec.AuthorizationURL == "") && cfg.Spec.DiscoveryURL == "" {
		return fmt.Errorf("%w: url for discovery and authorize/token endpoints cannot be empty", ErrEndpointsMissing)
	} else if cfg.Spec.TokenURL == "" || cfg.Spec.AuthorizationURL == "" {
		return fmt.Errorf("%w: url for authorize/token endpoint cannot be empty", ErrEndpointsMissing)
	}

	cfg.Spec.AuthorizationURL = authCodeURL(cfg)

	return nil
}

// newState returns 32 random bytes, base64url-encoded without padding.
func newState() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+); it panics instead
	return base64.RawURLEncoding.EncodeToString(b)
}

func authCodeURL(cfg *oidcv1alpha1.OIDCConfig) string {
	var buf bytes.Buffer
	buf.WriteString(cfg.Spec.AuthorizationURL)
	v := url.Values{
		"response_type": {"code"},
		"response_mode": {"query"},
		"client_id":     {cfg.Spec.ClientID},
	}
	if cfg.Spec.RedirectURI != "" {
		v.Set("redirect_uri", cfg.Spec.RedirectURI)
	}
	// Space-separated with no stray spaces: an empty or padded
	// additionalScopes used to leave a trailing space in scope.
	v.Set("scope", strings.Join(strings.Fields("openid email profile "+cfg.Spec.AdditionalScopes), " "))

	// state is printable: raw random bytes put binary, sometimes a NUL, in the
	// URL, and Keycloak answers 400 to a state containing a NUL (about 1 URL
	// in 8).
	v.Set("state", newState())

	if strings.Contains(cfg.Spec.AuthorizationURL, "?") {
		buf.WriteByte('&')
	} else {
		buf.WriteByte('?')
	}
	buf.WriteString(v.Encode())
	return buf.String()
}
