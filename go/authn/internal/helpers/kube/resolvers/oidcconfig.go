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
	"github.com/krateo-platformops/authn/internal/helpers/kube/secrets"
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

// retryAtError is a cached discovery failure with when DiscoveryCache will
// fetch the document again.
type retryAtError struct {
	err error
	at  time.Time
}

func (e retryAtError) Error() string { return e.err.Error() }
func (e retryAtError) Unwrap() error { return e.err }

// RetryAt is when the DiscoveryCache that returned err will next fetch the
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

// OIDCConfigGet reads the OIDCConfig name, completed for a login, and the
// client to call its provider with.
func OIDCConfigGet(ctx context.Context, rc *rest.Config, name string) (*oidcv1alpha1.OIDCConfig, *http.Client, error) {
	res, err := getOIDCConfig(ctx, rc, name)
	if err != nil {
		return nil, nil, err
	}
	cli, err := providerClient(ctx, rc, res)
	if err != nil {
		return nil, nil, err
	}
	return res, cli, resolveOIDCConfig(ctx, cli, res)
}

// ErrCAInvalid reports an OIDCConfig whose spec.tlsCA holds no certificate.
var ErrCAInvalid = errors.New("spec.tlsCA holds no PEM certificate")

// ErrCAUnreadable reports an OIDCConfig whose spec.tlsCA Secret couldn't be
// read. The apiserver's answer is only its text: a missing Secret must not read
// as a missing OIDCConfig (apierrors.IsNotFound).
var ErrCAUnreadable = errors.New("spec.tlsCA couldn't be read")

// providerClient is the client to call cfg's provider with: one that trusts
// spec.tlsCA, or nil, for the system roots, without it. A CA that can't be read
// is an error, never a reason to use the system roots.
func providerClient(ctx context.Context, rc *rest.Config, cfg *oidcv1alpha1.OIDCConfig) (*http.Client, error) {
	ref := cfg.Spec.TLSCA
	if ref == nil {
		return nil, nil
	}
	sec, err := secrets.GetReferenced(ctx, rc, "spec.tlsCA", ref)
	if errors.Is(err, secrets.ErrNotOwnNamespace) {
		return nil, fmt.Errorf("OIDCConfig %q: %w", cfg.Name, err)
	}
	if err != nil {
		return nil, fmt.Errorf("OIDCConfig %q: %w: %v", cfg.Name, ErrCAUnreadable, err)
	}
	cli, err := outbound.Trusting(sec.Data[ref.Key])
	if err != nil {
		return nil, fmt.Errorf("OIDCConfig %q: %w: key %q", cfg.Name, ErrCAInvalid, ref.Key)
	}
	return cli, nil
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
	// Client is what the provider's keys are read with, nil for the system roots
	// (spec.tlsCA).
	Client *http.Client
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
	// SignInPageOutageTTL is DiscoveryFailureTTL for the list of sign-in
	// methods while the provider doesn't answer (ErrProviderUnavailable): a
	// person is waiting for the provider's button to come back.
	SignInPageOutageTTL = 5 * time.Second
	// SignInPageWait is how long that list waits for a provider that didn't
	// answer the last time. The others shouldn't wait for it, and one that is
	// back answers well within it.
	SignInPageWait = time.Second
)

// TokenKeysResolver resolves OIDCConfigs' OIDCTokenKeys for token exchanges
// (authn#155). It reads the OIDCConfig on every call, as a sign-in does, so a
// change to its allowedGroups, issuer or restActionRef applies at once. The
// provider's discovery document comes from its DiscoveryCache. It is safe for
// concurrent use.
type TokenKeysResolver struct {
	*DiscoveryCache
}

// DiscoveryCache keeps discovery documents, which only the provider changes,
// by URL and by the CA they were read with. Concurrent callers share one fetch.
// It is safe for concurrent use.
type DiscoveryCache struct {
	rc  *rest.Config
	now func() time.Time
	// outageTTL is how long ErrProviderUnavailable is kept.
	outageTTL time.Duration
	// outageWait is how long a caller waits for a provider whose last outcome
	// was ErrProviderUnavailable, before it gets that error again and the fetch
	// goes on without it. 0: until the fetch ends.
	outageWait time.Duration

	mu     sync.Mutex
	docs   map[documentKey]cachedDiscovery
	flight singleflight.Group
}

// documentKey: outbound.Trusting gives one client per CA, nil is the system
// roots.
type documentKey struct {
	client *http.Client
	url    string
}

type cachedDiscovery struct {
	doc   DiscoveryEndpointResponse
	err   error
	until time.Time
}

func NewTokenKeysResolver(rc *rest.Config) *TokenKeysResolver {
	return &TokenKeysResolver{NewDiscoveryCache(rc)}
}

func NewDiscoveryCache(rc *rest.Config) *DiscoveryCache {
	return &DiscoveryCache{rc: rc, now: time.Now, outageTTL: DiscoveryFailureTTL, docs: map[documentKey]cachedDiscovery{}}
}

// NewSignInPageCache is the DiscoveryCache of the list of sign-in methods: it
// asks a provider that doesn't answer again after SignInPageOutageTTL, and then
// waits for it no longer than SignInPageWait.
func NewSignInPageCache(rc *rest.Config) *DiscoveryCache {
	c := NewDiscoveryCache(rc)
	c.outageTTL = SignInPageOutageTTL
	c.outageWait = SignInPageWait
	return c
}

// TokenKeys reads the OIDCConfig name and its provider's discovery document
// for OIDCTokenKeys.
func (r *TokenKeysResolver) TokenKeys(ctx context.Context, name string) (OIDCTokenKeys, error) {
	cfg, err := getOIDCConfig(ctx, r.rc, name)
	if err != nil {
		return OIDCTokenKeys{}, err
	}
	cli, err := providerClient(ctx, r.rc, cfg)
	if err != nil {
		return OIDCTokenKeys{}, err
	}
	keys, err := tokenKeys(ctx, cfg, func(ctx context.Context, url string) (DiscoveryEndpointResponse, error) {
		return r.discovery(ctx, cli, url)
	})
	keys.Client = cli
	return keys, err
}

// discovery is the discovery document at url, read with cli, from the cache
// while it is fresh. Otherwise one fetch serves every caller waiting on it. The
// fetch is bounded by discoveryTimeout, not by a caller's context, so its
// outcome, a timeout included, is always the provider's and is cached. A caller
// that gives up stops waiting without abandoning the fetch for the others. Nor
// does one that has waited outageWait for a provider that was away before.
func (r *DiscoveryCache) discovery(ctx context.Context, cli *http.Client, url string) (DiscoveryEndpointResponse, error) {
	key := documentKey{client: cli, url: url}
	last, ok := r.fresh(key)
	if ok {
		return last.doc, last.err
	}
	var enough <-chan time.Time
	if r.outageWait > 0 && errors.Is(last.err, ErrProviderUnavailable) {
		t := time.NewTimer(r.outageWait)
		defer t.Stop()
		enough = t.C
	}
	fetched := r.flight.DoChan(fmt.Sprintf("%p %s", cli, url), func() (any, error) {
		// Another caller's fetch may have ended between the look above and here.
		if c, ok := r.fresh(key); ok {
			return c.doc, c.err
		}
		doc, err := fetchDiscovery(context.WithoutCancel(ctx), cli, url)
		until := r.now().Add(DiscoveryTTL)
		if err != nil {
			ttl := DiscoveryFailureTTL
			if errors.Is(err, ErrProviderUnavailable) {
				ttl = r.outageTTL
			}
			until = r.now().Add(ttl)
			err = retryAtError{err: err, at: until}
		}
		r.mu.Lock()
		r.docs[key] = cachedDiscovery{doc: doc, err: err, until: until}
		r.mu.Unlock()
		return doc, err
	})
	select {
	case res := <-fetched:
		doc, _ := res.Val.(DiscoveryEndpointResponse)
		return doc, res.Err
	case <-enough:
		return DiscoveryEndpointResponse{}, retryAtError{err: last.err, at: r.now().Add(r.outageTTL)}
	case <-ctx.Done():
		return DiscoveryEndpointResponse{}, fmt.Errorf("%w: %v", ErrDiscoveryFailed, ctx.Err())
	}
}

// fresh is the last outcome for key, and whether it still counts.
func (r *DiscoveryCache) fresh(key documentKey) (cachedDiscovery, bool) {
	r.mu.Lock()
	c, ok := r.docs[key]
	r.mu.Unlock()
	return c, ok && r.now().Before(c.until)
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
func resolveOIDCConfig(ctx context.Context, cli *http.Client, cfg *oidcv1alpha1.OIDCConfig) error {
	if cfg.Spec.DiscoveryURL == "" {
		if cfg.Spec.AuthorizationURL != "" && !strings.Contains(cfg.Spec.AuthorizationURL, "?") {
			cfg.Spec.AuthorizationURL = authCodeURL(cfg)
		}
		return nil
	}

	doc, err := fetchDiscovery(ctx, cli, cfg.Spec.DiscoveryURL)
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
// discovery.
func OIDCConfigListRaw(ctx context.Context, rc *rest.Config) (*oidcv1alpha1.OIDCConfigList, error) {
	return listOIDCConfigs(ctx, rc)
}

// Endpoints completes cfg for the list of sign-in methods: the endpoints that
// its spec leaves to discovery, and the complete authorization request.
// It fails when a login endpoint can't be found. When the spec sets them all,
// only endSessionURL can still come from the document, and a failed fetch
// leaves it unset: it must not cost the sign-in.
func (r *DiscoveryCache) Endpoints(ctx context.Context, cfg *oidcv1alpha1.OIDCConfig) error {
	s := &cfg.Spec
	if s.DiscoveryURL != "" && (s.AuthorizationURL == "" || s.TokenURL == "" || s.UserInfoURL == "") {
		doc, err := r.document(ctx, cfg)
		if err != nil {
			return err
		}
		return applyDiscovery(cfg, doc)
	}
	if s.AuthorizationURL != "" && !strings.Contains(s.AuthorizationURL, "?") {
		s.AuthorizationURL = authCodeURL(cfg)
	}
	if s.EndSessionURL == "" && s.DiscoveryURL != "" {
		if doc, err := r.document(ctx, cfg); err == nil {
			s.EndSessionURL = doc.End_session_endpoint
		}
	}
	return nil
}

// document is cfg's discovery document.
func (r *DiscoveryCache) document(ctx context.Context, cfg *oidcv1alpha1.OIDCConfig) (DiscoveryEndpointResponse, error) {
	cli, err := providerClient(ctx, r.rc, cfg)
	if err != nil {
		return DiscoveryEndpointResponse{}, err
	}
	return r.discovery(ctx, cli, cfg.Spec.DiscoveryURL)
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

// maxDiscoveryBody caps how much of a discovery document authn reads. A real
// one is a few KiB; the cap keeps a misbehaving or hostile endpoint from
// filling authn's memory.
const maxDiscoveryBody = 1 << 20

// discoveryTimeout bounds one discovery fetch, whatever the caller's context
// allows: a provider that accepts the connection and then stalls can't hold a
// sign-in or an exchange, or a connection, for longer. outbound.Client has
// no timeout of its own.
var discoveryTimeout = 10 * time.Second

// fetchDiscovery reads the document with cli, nil for the system roots.
func fetchDiscovery(ctx context.Context, cli *http.Client, discoveryURL string) (DiscoveryEndpointResponse, error) {
	var doc DiscoveryEndpointResponse
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return doc, fmt.Errorf("%w: creating the request: %v", ErrDiscoveryFailed, err)
	}
	if cli == nil {
		cli = outbound.Client()
	}
	resp, err := cli.Do(request)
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
