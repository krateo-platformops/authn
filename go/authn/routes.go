package main

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"net/http"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/apis/core"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/basic"
	"github.com/krateo-platformops/authn/internal/routes/auth/ldap"
	"github.com/krateo-platformops/authn/internal/routes/auth/oauth"
	"github.com/krateo-platformops/authn/internal/routes/auth/oidc"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/routes/auth/strategies"
	"github.com/krateo-platformops/authn/internal/routes/delegate"
	"github.com/krateo-platformops/authn/internal/routes/discovery"
	"github.com/krateo-platformops/authn/internal/routes/exchange"
	"github.com/krateo-platformops/authn/internal/routes/health"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/authn/internal/routes/openapi"
	"github.com/krateo-platformops/authn/internal/routes/pam"
	sessionsroute "github.com/krateo-platformops/authn/internal/routes/sessions"
	"github.com/krateo-platformops/authn/internal/routes/token"
	"github.com/krateo-platformops/authn/internal/routes/usernames"
	"github.com/krateo-platformops/authn/internal/signinlimit"
	xcontext "github.com/krateo-platformops/plumbing/context"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// routeOptions is what the HTTP surface needs from main.
type routeOptions struct {
	RestConfig *rest.Config
	Generator  kubeconfig.Generator
	PrivateKey *rsa.PrivateKey
	KeyID      string
	// PreviousKeys are published in the JWKS for verification only.
	PreviousKeys           []jwks.Key
	JwtDuration            time.Duration
	ServiceAccountAudience string
	// MappingIndex finds the mapping of a caller's ServiceAccount without a list;
	// nil lists the mappings at each call.
	MappingIndex     *resolvers.MappingIndex
	BasicDecoySecret *core.SecretKeySelector
	SelfUsername     string
	SnowplowURL      string
	Healthy          *int32
	Version          string
	ServiceName      string
	// Audit records credential issuance (AUDIT-4). Nil records nothing.
	Audit *auditlog.Recorder
	// Naming is how session Secrets are named (AUTHN_EXACT_USERNAMES,
	// authn#140); the zero value is the legacy naming.
	Naming storage.Naming
	// People writes the Person objects of reserved and released names (the
	// reserve and release routes); nil writes none.
	People *people.Recorder
	// BlockedList is the list of blocked people; nil when it is off.
	BlockedList *people.BlockedList
	// Blocks says whether a person is blocked (authn#260); the generator holds
	// the same reader. Nil blocks nobody.
	Blocks kubeconfig.BlockReader
	// Persons reads whether a username is blocked, and retired, for the check, the
	// reserve and the release; nil: no username is.
	Persons usernames.PersonReader
	// PersonsNamespace is where the Person objects are, for the retire's record.
	PersonsNamespace string
	// RetireRecord writes the audit record of POST /usernames/retire, for tests;
	// nil uses Audit's, and serves no such route while there is none
	// (auditlog.UsernameRetireReady).
	RetireRecord func(*http.Request, auditlog.RetireRecord)
	// SessionLookup reads a person's session Secrets for the exchanges that
	// check valid-after (authn#260); nil builds one from RestConfig.
	SessionLookup kubeconfig.NameLookup
	// GroupNames is the installation's rule about group names
	// (groups.reserved, groups.requireFullPath), which POST /delegate checks an
	// identity provider's token against; the generator holds the same rule for
	// every credential it issues.
	GroupNames kubeconfig.GroupNames
	// RefusedNames is the installation's rule about usernames nobody holds
	// (usernames.refusedPrefixes, usernames.refusedParts), which the check and
	// the reserve of a username apply; the generator holds the same rule.
	RefusedNames kubeconfig.RefusedNames
	// InternalTLS is whether the internal listener serves TLS.
	InternalTLS bool
	// BasicUnlisted leaves basic out of GET /strategies (AUTHN_BASIC_LISTED
	// false); /basic/login is unaffected. Not a security control.
	BasicUnlisted bool
	// ReturnKubeconfig puts the kubeconfig into the answer of a person's
	// sign-in (AUTHN_RETURN_KUBECONFIG); false leaves it out.
	ReturnKubeconfig bool
	// OAuthClients are the clients POST /token serves (client credentials,
	// RFC 6749 section 4.4). None: every request to it is refused
	// invalid_client, and the discovery document leaves the token endpoint
	// out.
	OAuthClients []token.Client
	// DelegationPolicies are the namespace-scoped delegation policies POST
	// /delegate answers. None (the default): it answers only a person's
	// exchange.
	DelegationPolicies *delegate.PolicyConfig
	// ReuseMinRemaining lets a delegated token end with the stored
	// credential when that has at least this long left
	// (delegation.reuseMinRemaining); zero never does.
	ReuseMinRemaining time.Duration
	// PublicURL is where authn is served: the base of the discovery
	// document's endpoints. Required with OAuthClients.
	PublicURL string
	// PAM configures POST /pam/exchange, the break-glass exchange. Nil (the
	// default) serves no such route.
	PAM *PAMConfig
	// AudienceExchange is the allow-list of POST /exchange. Nil or empty (the
	// default) serves no such route.
	AudienceExchange *exchange.Config
	// UsernameMove configures POST /usernames/move. Nil (the default) serves no
	// such route.
	UsernameMove *UsernameMoveConfig
	// SignInLimit bounds the sign-ins worked on at a time, on all listeners
	// together (signInLimit); nil limits none.
	SignInLimit *signinlimit.Limiter
	// Now is the audience exchange's clock for tests; nil is time.Now.
	Now func() time.Time
}

// PAMConfig is what POST /pam/exchange needs from main: where the credentials
// live and the exchange's parameters. Grants, Store and Issuer are for tests;
// nil builds them from RestConfig.
type PAMConfig struct {
	CredentialsNamespace string
	CertSubjectPrefix    string
	CertGroupPrefix      string
	StepUpMaxAge         time.Duration
	TokenTTL             time.Duration

	Grants pam.Grants
	Store  pam.Store
	Issuer pam.Issuer
	Now    func() time.Time
}

// UsernameMoveConfig is what POST /usernames/move needs from main. Client,
// Configured, Record and Now are for tests; nil builds them from RestConfig, and
// writes the audit record.
type UsernameMoveConfig struct {
	StepUpMaxAge time.Duration
	// PeopleNamespace is where the Person objects are, "" for none.
	PeopleNamespace string

	Client     kubernetes.Interface
	Configured func(ctx context.Context, strategy storage.Strategy, issuer string) (bool, error)
	Record     func(*http.Request, auditlog.MoveRecord)
	Now        func() time.Time
}

// buildRoutes returns every route authn serves. It is the whole HTTP surface:
// TestPublicSurface (routes_test.go) pins this list and checks that no request
// without a successful login gets key material back.
func buildRoutes(o routeOptions) ([]routes.Route, error) {
	// The sign-ins share the places of their kind. Everything else is never
	// limited: the health, the keys, the strategies, every sign-out, and the
	// exchanges that need a step-up token, break-glass among them.
	person := func(r routes.Route) routes.Route { return o.SignInLimit.Route(signinlimit.People, r, nil) }
	service := func(r routes.Route) routes.Route { return o.SignInLimit.Route(signinlimit.Services, r, nil) }

	all := []routes.Route{}
	all = append(all, strategies.List(o.RestConfig, !o.BasicUnlisted))
	all = append(all, health.Check(o.Healthy, o.Version, o.ServiceName))
	all = append(all, jwks.Endpoint(&o.PrivateKey.PublicKey, o.KeyID, o.PreviousKeys...))

	all = append(all, person(basic.Login(o.RestConfig, basic.LoginOptions{
		KubeconfigGenerator: o.Generator,
		Audit:               o.Audit,
		JwtDuration:         o.JwtDuration,
		JwtPrivateKey:       o.PrivateKey,
		JwtKeyID:            o.KeyID,
		ReturnKubeconfig:    o.ReturnKubeconfig,
		DecoySecret:         o.BasicDecoySecret,
	})))

	// Kubernetes intra-service auth: backend services exchange their own (audience-bound)
	// ServiceAccount token (validated via TokenReview) for an authn JWT + clientconfig.
	all = append(all, service(serviceaccount.Login(o.RestConfig, serviceaccount.LoginOptions{
		KubeconfigGenerator: o.Generator,
		Audit:               o.Audit,
		JwtDuration:         o.JwtDuration,
		JwtPrivateKey:       o.PrivateKey,
		JwtKeyID:            o.KeyID,
		Audience:            o.ServiceAccountAudience,
		MappingIndex:        o.MappingIndex,
	})))

	// Agent delegation (AUDIT-6): a service that opted in exchanges a person's
	// authn JWT for a short-lived one naming the person as subject and itself
	// as actor (RFC 8693). docs/design/agent-delegation.md.
	all = append(all, service(delegate.Route(o.RestConfig, delegateOptions(o))))

	all = append(all, person(ldap.Login(o.RestConfig, ldap.LoginOptions{
		KubeconfigGenerator: o.Generator,
		Audit:               o.Audit,
		JwtDuration:         o.JwtDuration,
		JwtPrivateKey:       o.PrivateKey,
		JwtKeyID:            o.KeyID,
		ReturnKubeconfig:    o.ReturnKubeconfig,
	})))

	accessToken, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{
		Username:   o.SelfUsername,
		Groups:     []string{kubeconfig.SelfGroup},
		KeyID:      o.KeyID,
		PrivateKey: o.PrivateKey,
		Duration:   time.Hour * 8760, // 1 year,
		Principal:  jwtutil.PrincipalService,
	})
	if err != nil {
		return nil, fmt.Errorf("cannot create jwt token for %s: %w", o.SelfUsername, err)
	}

	// The RESTAction enrichment shared by the oauth, oidc and step-up logins:
	// snowplow runs it as authn's own identity.
	restActionContext := func() context.Context {
		return xcontext.BuildContext(context.Background(),
			xcontext.WithAccessToken(accessToken),
			func(ctx context.Context) context.Context {
				ctx = context.WithValue(ctx,
					restaction.RestActionContextKey("username"), o.SelfUsername)
				return context.WithValue(ctx,
					restaction.RestActionContextKey("snowplowURL"), o.SnowplowURL)
			},
		)
	}

	all = append(all, person(oauth.Login(restActionContext(), o.RestConfig, oauth.LoginOptions{
		KubeconfigGenerator: o.Generator,
		Audit:               o.Audit,
		JwtDuration:         o.JwtDuration,
		JwtPrivateKey:       o.PrivateKey,
		JwtKeyID:            o.KeyID,
		ReturnKubeconfig:    o.ReturnKubeconfig,
	})))

	all = append(all, person(oidc.Login(restActionContext(), o.RestConfig, oidc.LoginOptions{
		KubeconfigGenerator: o.Generator,
		Audit:               o.Audit,
		JwtDuration:         o.JwtDuration,
		JwtPrivateKey:       o.PrivateKey,
		JwtKeyID:            o.KeyID,
		ReturnKubeconfig:    o.ReturnKubeconfig,
	})))

	// Step-up (#49): a short-lived krateo:loa:2 credential for an OIDC login
	// that proves a higher assurance level.
	all = append(all, person(oidc.StepUp(restActionContext(), o.RestConfig, oidc.StepUpOptions{
		KubeconfigGenerator: o.Generator,
		Audit:               o.Audit,
		JwtPrivateKey:       o.PrivateKey,
		JwtKeyID:            o.KeyID,
	})))

	// The break-glass exchange: a fresh step-up token for one approved Grant's
	// credential. Served only when a credentials namespace is configured.
	if o.PAM != nil && o.PAM.CredentialsNamespace != "" {
		r, err := pamRoute(o)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}

	// The audience exchange: a fresh step-up token for a short token addressed
	// to one configured audience. Served only with a non-empty allow-list.
	if o.AudienceExchange != nil && len(o.AudienceExchange.Audiences) > 0 {
		lookup, err := o.sessionLookup()
		if err != nil {
			return nil, err
		}
		r, err := exchange.Route(exchange.Options{
			Config: o.AudienceExchange, PrivateKey: o.PrivateKey, KeyID: o.KeyID,
			PreviousKeys: o.PreviousKeys, Audit: o.Audit, Now: o.Now,
			Lookup: lookup, Naming: o.Naming,
		})
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}

	// An administrator moves a username to a new identity of the same person
	// (authn#330), with their own fresh step-up token. Served only when on.
	if o.UsernameMove != nil {
		r, err := usernameMoveRoute(o)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}

	// A person ends all of their own sign-ins with their own token (authn#192).
	all = append(all, sessionsroute.LogoutRoute(sessionsroute.LogoutOptions{
		Options: sessionsOptions(o), RestConfig: o.RestConfig,
		PublicKey: &o.PrivateKey.PublicKey, KeyID: o.KeyID, PreviousKeys: o.PreviousKeys,
	}))
	// And then the provider's session of the browser that signs out (authn#284).
	all = append(all, oidc.Logout(o.RestConfig, oidc.LogoutOptions{
		Owner:  sessionsroute.NewTokenOwner(&o.PrivateKey.PublicKey, o.KeyID, o.PreviousKeys),
		Claims: sessionsroute.ClaimsReader(o.RestConfig, sessionsOptions(o)),
	}))

	all = append(all, o.SignInLimit.Route(signinlimit.Services, token.Route(token.Options{
		RestConfig:  o.RestConfig,
		Clients:     o.OAuthClients,
		BaseURL:     strings.TrimRight(o.PublicURL, "/"),
		DecoySecret: o.BasicDecoySecret,
		Generator:   o.Generator,
		Audit:       o.Audit,
		PrivateKey:  o.PrivateKey,
		KeyID:       o.KeyID,
	}), token.Unavailable))
	all = append(all, discovery.Route(discoveryOptions(o)))
	all = append(all, openapi.Route())

	return all, nil
}

// pamRoute builds POST /pam/exchange from the configuration, on the real
// apiserver unless the configuration hands in its own readers.
func pamRoute(o routeOptions) (routes.Route, error) {
	c := o.PAM
	lookup, err := o.sessionLookup()
	if err != nil {
		return nil, err
	}
	opts := pam.Options{
		Grants: c.Grants, Store: c.Store, Issuer: c.Issuer,
		PrivateKey: o.PrivateKey, KeyID: o.KeyID, PreviousKeys: o.PreviousKeys,
		CertSubjectPrefix: c.CertSubjectPrefix, CertGroupPrefix: c.CertGroupPrefix,
		StepUpMaxAge: c.StepUpMaxAge, TokenTTL: c.TokenTTL,
		Audit: o.Audit, Now: c.Now,
		Lookup: lookup, Naming: o.Naming,
	}
	if opts.Grants == nil {
		g, err := pam.NewClusterGrants(o.RestConfig)
		if err != nil {
			return nil, fmt.Errorf("building the Grant reader: %w", err)
		}
		opts.Grants = g
	}
	if opts.Store == nil {
		s, err := pam.NewClusterStore(o.RestConfig, c.CredentialsNamespace)
		if err != nil {
			return nil, fmt.Errorf("building the credential store: %w", err)
		}
		opts.Store = s
	}
	if opts.Issuer == nil {
		cs, err := kubernetes.NewForConfig(o.RestConfig)
		if err != nil {
			return nil, fmt.Errorf("building the certificate issuer: %w", err)
		}
		opts.Issuer = pam.CSRIssuer{Client: cs}
	}
	return pam.Route(opts)
}

// usernameMoveRoute builds POST /usernames/move. Without an audit record for it,
// it isn't served at all: authn doesn't start.
func usernameMoveRoute(o routeOptions) (routes.Route, error) {
	c := o.UsernameMove
	opts := usernames.MoveOptions{
		StepUpMaxAge: c.StepUpMaxAge,
		PublicKey:    &o.PrivateKey.PublicKey, KeyID: o.KeyID, PreviousKeys: o.PreviousKeys,
		Client: c.Client, Naming: o.Naming, Blocks: o.Blocks, PeopleNamespace: c.PeopleNamespace,
		Configured: c.Configured, Record: c.Record, Now: c.Now,
	}
	if o.People != nil {
		opts.People = o.People.Store
	}
	if opts.Record == nil {
		if err := auditlog.UsernameMoveReady(); err != nil {
			return nil, err
		}
		opts.Record = o.Audit.UsernameMove
	}
	var err error
	if opts.Lookup, err = o.sessionLookup(); err != nil {
		return nil, err
	}
	if opts.Client == nil {
		if opts.Client, err = kubernetes.NewForConfig(o.RestConfig); err != nil {
			return nil, fmt.Errorf("building the client for moving a username: %w", err)
		}
	}
	if opts.Configured == nil {
		opts.Configured = resolvers.NewIssuerResolver(o.RestConfig).Configured
	}
	return usernames.MoveRoute(opts)
}

// sessionsOptions are the end, unblock and logout routes': the Person store is the
// recorder's, nil when people.namespace is empty.
func sessionsOptions(o routeOptions) sessionsroute.Options {
	opts := sessionsroute.Options{Audience: o.ServiceAccountAudience, MappingIndex: o.MappingIndex, Naming: o.Naming, Audit: o.Audit.WithNaming(o.Naming)}
	if o.People != nil {
		opts.People, opts.BlockedList = o.People.Store, o.BlockedList
	}
	return opts
}

// usernameRetireRoute is POST /usernames/retire, nil without an audit record for
// it: a retire that leaves none isn't served.
func usernameRetireRoute(o routeOptions) routes.Route {
	record := o.RetireRecord
	if record == nil {
		if auditlog.UsernameRetireReady() != nil {
			return nil
		}
		record = o.Audit.UsernameRetire
	}
	return sessionsroute.RetireRoute(o.RestConfig, sessionsroute.RetireOptions{Options: sessionsOptions(o), PeopleNamespace: o.PersonsNamespace, Longest: o.longestLifetime, Record: record})
}

// longestLifetime is how long a token or credential issued to a person lives at
// most, as authn is set now: a sign-in's, a step-up's by the OIDCConfigs, a
// delegated one's, and those of /exchange and /pam/exchange. A new kind of token
// for a person goes here too.
func (o routeOptions) longestLifetime(ctx context.Context) (time.Duration, error) {
	if o.JwtDuration <= 0 {
		return 0, errors.New("the lifetime of a sign-in is not known")
	}
	longest := max(o.JwtDuration, oidc.DefaultStepUpTTL, delegate.DefaultTTL, kubeconfig.MinCertDuration, exchange.MaxDuration)
	if o.PAM != nil {
		longest = max(longest, o.PAM.TokenTTL)
	}
	configs, err := resolvers.OIDCConfigListRaw(ctx, o.RestConfig)
	if err != nil {
		return 0, err
	}
	for i := range configs.Items {
		if s := configs.Items[i].Spec.StepUp; s != nil && s.TTL != nil {
			longest = max(longest, s.TTL.Duration)
		}
	}
	return longest, nil
}

// sessionLookup is the reader of a person's session Secrets.
func (o routeOptions) sessionLookup() (kubeconfig.NameLookup, error) {
	if o.SessionLookup != nil {
		return o.SessionLookup, nil
	}
	l, err := kubeconfig.NewNameLookup(o.RestConfig)
	if err != nil {
		return nil, fmt.Errorf("building the session lookup: %w", err)
	}
	return l, nil
}

// discoveryOptions is what the discovery document says, from the routes
// above: their own path constants, so a route that moves moves with it.
// TestDiscoveryNamesRealRoutes checks every endpoint it names is served.
func discoveryOptions(o routeOptions) discovery.Options {
	d := discovery.Options{
		BaseURL:        o.PublicURL,
		JWKSPath:       jwks.Path,
		StrategiesPath: strategies.Path,
		OpenAPIPath:    openapi.Path,
		Logins: []discovery.Login{
			{Name: "basic", Path: basic.Path},
			{Name: "ldap", Path: ldap.Path},
			{Name: "oauth", Path: oauth.Path},
			{Name: "oidc", Path: oidc.Path},
			{Name: "oidcStepUp", Path: oidc.StepUpPath},
		},
	}
	if len(o.OAuthClients) > 0 {
		d.TokenPath = token.Path
		d.GrantTypes = []string{token.GrantType}
		d.AuthMethods = token.Methods()
		d.SigningAlgs = delegate.AssertionAlgorithms()
	}
	return d
}

// buildInternalRoutes returns every route authn serves on its internal
// listener: calls only in-cluster services make, which no public route may
// reach. TestInternalSurface (routes_test.go) pins this list, and
// TestPublicSurface that none of it is public.
func buildInternalRoutes(o routeOptions) []routes.Route {
	all := []routes.Route{
		// Whether a username could be given to a new identity, for an
		// access-request controller that opted in (spec.usernameCheck).
		usernames.Route(o.RestConfig, usernames.Options{Audience: o.ServiceAccountAudience, MappingIndex: o.MappingIndex,
			Audit: o.Audit.WithNaming(o.Naming), Naming: o.Naming, RefusedNames: o.RefusedNames, Persons: o.Persons}),
		// Which usernames belong to an identity, for a service that opted in
		// (spec.usernameLookup), authn#279.
		usernames.LookupRoute(o.RestConfig, usernames.LookupOptions{Audience: o.ServiceAccountAudience, MappingIndex: o.MappingIndex, Audit: o.Audit}),
		// A username reserved for an identity before its first sign-in, and
		// the reservation released while nobody has signed in under it, for
		// a service that opted in (spec.usernameReserve).
		usernames.ReserveRoute(o.RestConfig, usernames.Options{Audience: o.ServiceAccountAudience, MappingIndex: o.MappingIndex,
			Audit: o.Audit.WithNaming(o.Naming), Naming: o.Naming, RefusedNames: o.RefusedNames, People: o.People, Persons: o.Persons}),
		usernames.ReleaseRoute(o.RestConfig, usernames.Options{Audience: o.ServiceAccountAudience, MappingIndex: o.MappingIndex,
			Audit: o.Audit.WithNaming(o.Naming), Naming: o.Naming, People: o.People, Persons: o.Persons}),
		// A person's sign-in ended, the person blocked, the block lifted, for a
		// service that opted in (spec.sessionEnd), authn#260.
		sessionsroute.EndRoute(o.RestConfig, sessionsOptions(o)),
		sessionsroute.UnblockRoute(o.RestConfig, sessionsOptions(o)),
		// What this listener serves, as OpenAPI.
		openapi.InternalRoute(),
	}
	// Only the name of a blocked person is kept, for a service that opted in
	// (spec.usernameRetire).
	if r := usernameRetireRoute(o); r != nil {
		all = append(all, r)
	}
	// The exchange for a service that signs a client assertion
	// (spec.clientAssertion): a gateway's built-in token exchange. A
	// person's token and the assertion travel in the request, so it needs TLS.
	if o.InternalTLS {
		d := delegateOptions(o)
		d.ClientAssertions = true
		all = append(all, o.SignInLimit.Route(signinlimit.Services, delegate.Route(o.RestConfig, d), nil))
	}
	return all
}

// delegateOptions is how both listeners serve the exchange.
func delegateOptions(o routeOptions) delegate.Options {
	return delegate.Options{
		Audience:     o.ServiceAccountAudience,
		MappingIndex: o.MappingIndex,
		PrivateKey:   o.PrivateKey,
		KeyID:        o.KeyID,
		PreviousKeys: o.PreviousKeys,
		Audit:        o.Audit,
		// An identity provider's subject (authn#155) is checked against the
		// Secrets a sign-in reads.
		Naming:     o.Naming,
		GroupNames: o.GroupNames,
		// A blocked person's identity provider token is refused (authn#260).
		Blocks: o.Blocks,
		// Each delegated token is issued with its own credential (authn#167).
		Generator: o.Generator,
		// Namespace-scoped delegation (delegation.policies).
		Policies: o.DelegationPolicies,
		// Tokens that end with the stored credential (delegation.reuseMinRemaining).
		ReuseMinRemaining: o.ReuseMinRemaining,
	}
}
