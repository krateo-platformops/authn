package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	sav1alpha1 "github.com/krateo-platformops/authn/apis/authn/serviceaccount/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/encode"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/certrenewal"
	"github.com/krateo-platformops/authn/internal/credentialreaders"
	"github.com/krateo-platformops/authn/internal/credentialstrip"
	"github.com/krateo-platformops/authn/internal/env"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/identitybackfill"
	"github.com/krateo-platformops/authn/internal/issuance"
	"github.com/krateo-platformops/authn/internal/leader"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/routes/auth/basic"
	"github.com/krateo-platformops/authn/internal/routes/auth/serviceaccount"
	"github.com/krateo-platformops/authn/internal/routes/auth/strategies"
	"github.com/krateo-platformops/authn/internal/routes/delegate"
	"github.com/krateo-platformops/authn/internal/routes/exchange"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/krateo-platformops/authn/internal/routes/pam"
	"github.com/krateo-platformops/authn/internal/routes/token"
	"github.com/krateo-platformops/authn/internal/routes/usernames"
	"github.com/krateo-platformops/authn/internal/signinlimit"
	"github.com/krateo-platformops/authn/internal/stepupsweep"
	"github.com/krateo-platformops/authn/internal/telemetry"
	"github.com/krateo-platformops/authn/internal/uuid"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/rs/zerolog"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	serviceName = "authn"
)

var (
	Version string
	Build   string
)

func main() {
	// Flags
	kconfig := flag.String(clientcmd.RecommendedConfigPathFlag, "", "absolute path to the kubeconfig file")
	debugOn := flag.Bool("debug", env.Bool("AUTHN_DEBUG", false), "dump verbose output")
	corsOn := flag.Bool("cors", env.Bool("AUTHN_CORS", true), "enable or disable CORS")
	corsOrigins := flag.String("cors-allowed-origins", env.String("AUTHN_CORS_ALLOWED_ORIGINS", ""),
		"comma-separated origins whose pages may read authn's answers, such as https://portal.example.com (default: any)")
	otelTracingOn := flag.Bool("otel-tracing", telemetry.TracingEnabled(),
		"enable OpenTelemetry tracing (OTLP/HTTP); defaults to OTEL_TRACING_ENABLED, which defaults to OTEL_ENABLED; default off")
	servicePort := flag.Int("port", env.Int("AUTHN_PORT", 8082), "port to listen on")
	internalPort := flag.Int("internal-port", env.Int("AUTHN_INTERNAL_PORT", 8090),
		"port of the internal listener, for in-cluster callers only (POST /usernames/check); never route it publicly")
	edgePort := flag.Int("edge-port", env.Int("AUTHN_EDGE_PORT", 8092),
		"port of the edge listener: the public routes, for the trusted edge proxy only; always served (authn#252)")
	clientAddressHeader := flag.String("client-address-header", os.Getenv("AUTHN_CLIENT_ADDRESS_HEADER"),
		"header the edge listener, and only it, reads the client's address from, for krateo.request.client_address; empty (the default) records none")
	internalTLSCert := flag.String("internal-tls-cert-file", os.Getenv("AUTHN_INTERNAL_TLS_CERT_FILE"),
		"certificate the internal listener serves TLS with (authn#145); with internal-tls-key-file, or neither for plain HTTP")
	internalTLSKey := flag.String("internal-tls-key-file", os.Getenv("AUTHN_INTERNAL_TLS_KEY_FILE"),
		"private key of internal-tls-cert-file")
	tlsPort := flag.Int("tls-port", env.Int("AUTHN_TLS_PORT", 8443),
		"port that serves the public routes over TLS, next to the plain one; only with tls-cert-file")
	edgeTLSPort := flag.Int("edge-tls-port", env.Int("AUTHN_EDGE_TLS_PORT", 8444),
		"port that serves the edge listener over TLS, next to the plain one; only with tls-cert-file")
	tlsCert := flag.String("tls-cert-file", os.Getenv("AUTHN_TLS_CERT_FILE"),
		"certificate of the public surface's TLS ports; with tls-key-file, or neither for no TLS ports")
	tlsKey := flag.String("tls-key-file", os.Getenv("AUTHN_TLS_KEY_FILE"), "private key of tls-cert-file")
	certExpiresIn := flag.Duration("cert-expires",
		env.Duration("AUTHN_KUBECONFIG_CRT_EXPIRES_IN", time.Hour*24), "requested duration of a login certificate (default: 24h)")
	serviceCertExpiresIn := flag.Duration("service-cert-expires",
		env.Duration("AUTHN_SERVICE_CRT_EXPIRES_IN", certrenewal.DefaultDuration),
		"requested duration of authn's own service certificate (default: 8760h)")
	certRenewalOn := flag.Bool("cert-renewal",
		env.Bool("AUTHN_CRT_RENEWAL_ENABLED", true),
		"keep authn's own service certificate renewed in the background")
	certRenewalThreshold := flag.Float64("cert-renewal-threshold",
		env.Float64("AUTHN_CRT_RENEWAL_THRESHOLD", certrenewal.DefaultThreshold),
		"fraction of the GRANTED certificate lifetime after which it is re-issued (default: 0.66)")

	clusterName := flag.String("kubeconfig-cluster-name",
		env.String("AUTHN_KUBECONFIG_CLUSTER_NAME", "krateo"), "cluster name for generated kubeconfig")
	kubernetesURL := flag.String("kubeconfig-server-url",
		env.String("AUTHN_KUBECONFIG_SERVER_URL", ""), "kubernetes api server url for generated kubeconfig")
	snowplowHOST := flag.String("snowplow-host",
		env.String("SNOWPLOW_SERVICE_HOST", ""), "snowplow host for restaction api calls")
	snowplowPORT := flag.String("snowplow-post",
		env.String("SNOWPLOW_SERVICE_PORT", "8081"), "snowplow port for restaction api calls")
	var snowplowURL *string
	temp := "http://" + *snowplowHOST + ":" + *snowplowPORT
	snowplowURL = &temp
	if *snowplowURL == "http://:8081" {
		snowplowURL = flag.String("snowplow-url", env.String("URL_SNOWPLOW", "http://snowplow.krateo-system.svc.cluster.local:8081"), "snowplow url for restaction api calls")
	}
	storageNamespace := flag.String("namespace",
		env.String("AUTHN_NAMESPACE", ""), "namespace where to store secrets with generated config")
	loginTimesNamespace := flag.String("login-times-namespace",
		env.String("AUTHN_LOGIN_TIMES_NAMESPACE", ""),
		"namespace where each person's previous and last sign-in times are recorded (empty: not recorded)")
	peopleNamespace := flag.String("people-namespace",
		env.String("AUTHN_PEOPLE_NAMESPACE", ""),
		"namespace where each person's Person object is written (empty: none is written)")
	peopleIncludeGroups := flag.Bool("people-include-groups",
		env.Bool("AUTHN_PEOPLE_INCLUDE_GROUPS", false),
		"write the groups issued with the last session credential on each Person object (status.issuedGroups)")
	peopleIncludeAccount := flag.Bool("people-include-account",
		env.Bool("AUTHN_PEOPLE_INCLUDE_ACCOUNT", false),
		"write the issuer and the account id of the last oidc sign-in on each Person object (status.account)")
	peopleKeepOwner := flag.Bool("people-keep-owner",
		env.Bool("AUTHN_PEOPLE_KEEP_OWNER", false),
		"keep on each Person object whose username it is (status.ownerHash), and use it when the sign-in Secret is missing")
	authnUsername := flag.String("authn-username",
		env.String("AUTHN_USERNAME", "authn"), "authn username for clientconfig for restaction api calls")
	signKeyFile := flag.String("jwt-sign-key-file", env.String("JWT_SIGN_KEY_FILE", ""), "path to the PEM-encoded RSA private key used to sign JWT tokens (mounted from a Secret)")
	jwtKeyID := flag.String("jwt-kid", env.String("JWT_KID", ""), "key ID (kid) set in the JWT header; must match the kid published in the JWKS")
	jwtPreviousKeys := flag.String("jwt-previous-keys", env.String("JWT_PREVIOUS_KEYS", ""),
		"verification-only keys of a key rotation, published in the JWKS next to the current key: comma-separated kid=path, each a PEM RSA private or public key")
	serviceAccountAudience := flag.String("serviceaccount-audience",
		env.String("AUTHN_SERVICEACCOUNT_AUDIENCE", serviceaccount.DefaultAudience),
		"audience the projected ServiceAccount token must carry for the /serviceaccount/login strategy")

	exactUsernames := flag.Bool("exact-usernames", env.Bool(storage.EnvExactUsernames, false),
		"name each session Secret after the exact username, read it exact-then-legacy, and stamp the identity keys (authn#140, authn#144); "+
			"turn on only once snowplow reads exact-then-legacy and the tenant handover is done")

	stripExpired := flag.Bool("strip-expired-credentials", env.Bool(credentialstrip.EnvStrip, false),
		"strip a person's expired client certificate and key from their session Secret, keeping the Secret and its name claim (never deleting it)")

	basicListed := flag.Bool("basic-listed", env.Bool(strategies.EnvBasicListed, true),
		"list basic in GET /strategies when a User exists; false only hides the form (not a security control), /basic/login still serves")

	returnKubeconfig := flag.Bool("return-kubeconfig", env.Bool(encode.EnvReturnKubeconfig, false),
		"put the person's kubeconfig into the answer to a sign-in, as data")

	accountHash := flag.Bool("signin-account-hash", env.Bool(encode.EnvAccountHash, false),
		"say in the token of an oidc sign-in or step-up which account signed in, as a hash (account_hash)")

	basicDecoySecret := flag.String("basic-decoy-secret",
		env.String("AUTHN_BASIC_DECOY_SECRET", ""),
		"name of the Secret, in authn's namespace, that /basic/login reads for an unknown user")

	oauthClientsFile := flag.String("oauth-clients-file", env.String("AUTHN_OAUTH_CLIENTS_FILE", ""),
		"file declaring the OAuth 2.0 clients that may use POST /token (client credentials); empty declares none")
	delegationPoliciesFile := flag.String("delegation-policies-file", env.String("AUTHN_DELEGATION_POLICIES_FILE", ""),
		"file declaring the namespace-scoped delegation policies POST /delegate answers (policy and namespace); empty declares none")
	delegationReuseMinRemaining := flag.String("delegation-reuse-min-remaining", env.String("AUTHN_DELEGATION_REUSE_MIN_REMAINING", ""),
		"let a delegated token end with the stored credential, without a new certificate, when that has at least this long left (at least 1m and less than 15m); empty never does")
	audienceExchangeFile := flag.String("audience-exchange-file", env.String("AUTHN_AUDIENCE_EXCHANGE_FILE", ""),
		"file declaring the audiences POST /exchange may issue a token for (audience, ttl, stepUpMaxAge); empty serves no such route")
	pamNamespace := flag.String("pam-credentials-namespace", env.String("AUTHN_PAM_CREDENTIALS_NAMESPACE", ""),
		"namespace of the break-glass credential Secrets (pam-<grant>); setting it serves POST /pam/exchange, empty serves no such route")
	pamSubjectPrefix := flag.String("pam-cert-subject-prefix", env.String("AUTHN_PAM_CERT_SUBJECT_PREFIX", pam.DefaultCertSubjectPrefix),
		"prefix of the break-glass certificate's CN; must start with the reserved krateo:pam:")
	pamGroupPrefix := flag.String("pam-cert-group-prefix", env.String("AUTHN_PAM_CERT_GROUP_PREFIX", pam.DefaultCertGroupPrefix),
		"prefix of the break-glass certificate's O (the O is exactly one value: prefix, the grant's name, \":\", the grant's UID); must start with the reserved krateo:pam:")
	pamStepUpMaxAge := flag.Duration("pam-stepup-max-age", env.Duration("AUTHN_PAM_STEPUP_MAX_AGE", pam.DefaultStepUpMaxAge),
		"how old the step-up's auth_time may be for the break-glass exchange")
	signInLimitPeople := flag.Int("signin-limit-people", env.Int("AUTHN_SIGNIN_LIMIT_PEOPLE", 0),
		"how many sign-ins of people this process works on at a time; one more is answered 503 at once (0: no limit)")
	signInLimitServices := flag.Int("signin-limit-services", env.Int("AUTHN_SIGNIN_LIMIT_SERVICES", 0),
		"the same for services: /serviceaccount/login, /delegate and /token (0: no limit)")
	pamTokenTTL := flag.Duration("pam-token-ttl", env.Duration("AUTHN_PAM_TOKEN_TTL", pam.DefaultTokenTTL),
		"longest life of a break-glass token (never past its grant)")
	usernamesMove := flag.Bool("usernames-move-enabled", env.Bool("AUTHN_USERNAMES_MOVE_ENABLED", false),
		"serve POST /usernames/move: an administrator with the right to it moves a username to a new identity of the same person")
	usernamesMoveStepUpMaxAge := flag.Duration("usernames-move-stepup-max-age", env.Duration("AUTHN_USERNAMES_MOVE_STEPUP_MAX_AGE", usernames.DefaultMoveStepUpMaxAge),
		"how old the administrator's step-up may be for moving a username (at most 1h)")
	requireFullPath := flag.Bool("require-full-path", env.Bool("AUTHN_REQUIRE_FULL_PATH", false),
		"refuse an identity source's group that doesn't start with \"/\" (groups.requireFullPath)")
	oneInstallation := flag.String("one-installation-mode", env.String(envOneInstallation, ""),
		"what this authn does when another installation is the first on the cluster: off (nothing is checked), report, or refuse (it doesn't start)")
	publicURL := flag.String("public-url", env.String("AUTHN_PUBLIC_URL", ""),
		"the public URL authn is served at: the issuer and endpoints of GET /.well-known/oauth-authorization-server are absolute under it, and a client assertion must be addressed to <url>/token; https only; required when clients are declared")

	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Flags:")
		flag.PrintDefaults()
	}

	flag.Parse()

	if len(*storageNamespace) > 0 {
		os.Setenv(util.NamespaceEnvVar, *storageNamespace)
	}

	// Initialize the logger
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix

	// Default level for this log is info, unless debug flag is present
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	if *debugOn {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	}

	log := zerolog.New(os.Stdout).With().
		Str("service", serviceName).
		Timestamp().
		Logger()

	origins, err := parseOrigins(*corsOrigins)
	if err != nil {
		log.Fatal().Err(err).Msg("AUTHN_CORS_ALLOWED_ORIGINS")
	}

	log.Debug().
		Str("version", Version).
		Str("build", Build).
		Str("debug", fmt.Sprintf("%t", *debugOn)).
		Str("cors", fmt.Sprintf("%t", *corsOn)).
		Str("corsAllowedOrigins", cmp.Or(*corsOrigins, "any")).
		Str("port", fmt.Sprintf("%d", *servicePort)).
		Str("clusterName", *clusterName).
		Str("kubernetesURL", *kubernetesURL).
		Dur("certExpire", *certExpiresIn).
		Dur("serviceCertExpire", *serviceCertExpiresIn).
		Bool("certRenewal", *certRenewalOn).
		Msg("configuration info")

	log.Debug().Msgf("Snowplow URL from Service ENV: %s", temp)
	log.Debug().Msgf("Snowplow URL computed/from parameter: %s", *snowplowURL)

	// OpenTelemetry (default OFF). The master gate is OTEL_ENABLED; tracing and
	// metrics each default to it and can be overridden per-signal via
	// OTEL_TRACING_ENABLED / OTEL_METRICS_ENABLED. The --otel-tracing flag
	// (default OTEL_TRACING_ENABLED, which itself defaults to OTEL_ENABLED)
	// continues to drive the tracing pipeline: when it resolves true, reflect
	// that into the env the telemetry package reads (the flag may have been set
	// explicitly on the CLI).
	if *otelTracingOn {
		os.Setenv(telemetry.EnvTracingEnabled, "true")
	}
	// A failed export is a line of authn's own log (signal, endpoint's host and
	// port, error class), not the SDK's plain text; installed only with a
	// signal on, so the off path registers nothing globally.
	if telemetry.TracingEnabled() || telemetry.MetricsEnabled() || telemetry.LogsEnabled() {
		telemetry.Install(telemetry.NewReporter(log))
	}
	otelShutdown, err := telemetry.Setup(context.Background(), serviceName, Version)
	if err != nil {
		log.Fatal().Err(err).Msg("initializing OpenTelemetry")
	}
	// Audit records (AUDIT-4) go over OTLP logs, gated by OTEL_LOGS_ENABLED
	// (default OTEL_ENABLED). Off, the provider is nil and no record is written.
	auditLogs, auditShutdown, err := telemetry.SetupLogs(context.Background(), serviceName, Version, auditlog.ScopeRequest)
	if err != nil {
		log.Fatal().Err(err).Msg("initializing the OTLP logs pipeline for audit records")
	}
	if telemetry.TracingEnabled() || telemetry.MetricsEnabled() || telemetry.LogsEnabled() {
		log.Info().
			Bool("tracing", telemetry.TracingEnabled()).
			Bool("metrics", telemetry.MetricsEnabled()).
			Bool("auditLogs", telemetry.LogsEnabled()).
			Str("tracesEndpoint", enabledEndpoint(telemetry.TracingEnabled(), telemetry.SignalTraces)).
			Str("metricsEndpoint", enabledEndpoint(telemetry.MetricsEnabled(), telemetry.SignalMetrics)).
			Str("auditEndpoint", enabledEndpoint(telemetry.LogsEnabled(), telemetry.SignalAudit)).
			Msg("OpenTelemetry enabled")
	}

	// Certificates issued for requests, and those not issued in time: counters,
	// and a line in the log.
	issuance.Install(issuance.New(log))

	// Kubernetes configuration
	var cfg *rest.Config
	if len(*kconfig) > 0 {
		cfg, err = clientcmd.BuildConfigFromFlags("", *kconfig)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		log.Fatal().Err(err).Msg("resolving kubeconfig for rest client")
	}

	// One authn per cluster (oneInstallation.mode): before anything is issued or
	// written, authn's own certificate included.
	installationGuard, err := startOneInstallation(context.Background(), cfg, *oneInstallation, log)
	if err != nil {
		log.Fatal().Err(err).Msg("one authn installation per cluster")
	}

	// How session Secrets are named (authn#140). Off, authn behaves as it
	// always has.
	naming, err := sessionNaming(*exactUsernames, *authnUsername)
	if err != nil {
		log.Fatal().Err(err).Msg("exact session-Secret names")
	}
	if naming.Exact {
		log.Info().Msg("exact session-Secret names on")
	}

	// JWT signing key: an RSA private key, PEM-encoded, mounted from a Secret.
	// The matching public key must be published in the JWKS under *jwtKeyID.
	if *jwtKeyID == "" {
		log.Fatal().Msg("JWT key ID must be set (--jwt-kid / JWT_KID)")
	}
	pemBytes, err := os.ReadFile(*signKeyFile)
	if err != nil {
		log.Fatal().Err(err).Msg("reading JWT signing key file")
	}
	privateKey, err := jwtutil.ParseRSAPrivateKeyFromPEM(pemBytes)
	if err != nil {
		log.Fatal().Err(err).Msg("parsing JWT signing key")
	}
	// Keys retired by a rotation: published for verification until the tokens
	// they signed expire, never used to sign.
	previousKeys, err := jwks.ParsePreviousKeys(*jwtPreviousKeys, *jwtKeyID, &privateKey.PublicKey)
	if err != nil {
		log.Fatal().Err(err).Msg("JWT previous keys (--jwt-previous-keys / JWT_PREVIOUS_KEYS)")
	}
	for _, k := range previousKeys {
		log.Info().Str("kid", k.KID).Msg("publishing a previous JWT key for verification only")
	}

	var decoySecret *core.SecretKeySelector
	if *basicDecoySecret != "" {
		decoySecret = &core.SecretKeySelector{
			Name:      *basicDecoySecret,
			Namespace: os.Getenv(util.NamespaceEnvVar),
			Key:       basic.DecoyKey,
		}
	} else {
		log.Warn().Msg("no basic decoy Secret configured: a refused basic login takes less time for an unknown user")
	}

	oauthClients, err := token.LoadConfig(*oauthClientsFile)
	if err != nil {
		log.Fatal().Err(err).Msg("loading the OAuth clients")
	}
	if len(oauthClients.Clients) > 0 && *publicURL == "" {
		log.Fatal().Msg("OAuth clients are declared but no public URL is set (--public-url, AUTHN_PUBLIC_URL)")
	}
	if err := checkPublicURL(*publicURL); err != nil {
		log.Fatal().Err(err).Msg("the public URL")
	}

	audienceExchange, err := exchange.LoadConfig(*audienceExchangeFile)
	if err != nil {
		log.Fatal().Err(err).Msg("loading the audience exchange allow-list")
	}

	delegationPolicies, err := delegate.LoadPolicies(*delegationPoliciesFile)
	if err != nil {
		log.Fatal().Err(err).Msg("loading the delegation policies")
	}
	reuseMinRemaining, err := delegate.ParseReuseMinRemaining(*delegationReuseMinRemaining)
	if err != nil {
		log.Fatal().Err(err).Msg("reading the least time left of a stored delegated credential")
	}
	if reuseMinRemaining > 0 {
		log.Info().Str("minRemaining", reuseMinRemaining.String()).Msg("delegated tokens may end with the stored credential")
	}
	if err := checkClientsAgainstPolicies(oauthClients.Clients, delegationPolicies.Prefixes()); err != nil {
		log.Fatal().Err(err).Msg("OAuth clients and delegation policies")
	}
	// The mappings known now are checked the same way. They are read per login
	// afterwards, so one created later is refused at its login instead.
	if mappings, err := resolvers.ServiceAccountMappings(context.Background(), cfg); err != nil {
		log.Warn().Err(err).Msg("listing the ServiceAccount mappings to check them against the reserved prefixes: skipped; the login-time refusal still applies")
	} else {
		// Cluster data, created at any time by whoever may create a mapping: one bad one
		// must not stop every pod at its next restart. The login-time refusal already
		// stops it, so say so once per mapping and start.
		for _, err := range checkMappingsAgainstPolicies(mappings, delegationPolicies.Prefixes()) {
			log.Error().Err(err).Msg("ServiceAccount mapping under a reserved prefix: its logins are refused; starting anyway")
		}
	}
	if n := len(delegationPolicies.Policies); n > 0 {
		log.Info().Int("policies", n).Msg("namespace-scoped delegation policies loaded; their group prefixes are reserved")
	}

	groupNames, err := loadGroupNames(os.Getenv(envReservedGroups), *requireFullPath)
	if err != nil {
		log.Fatal().Err(err).Msg("the group name rules")
	}
	groupNames, err = loadSecondFactorGroups(groupNames, os.Getenv(envSecondFactorGroups))
	if err != nil {
		log.Fatal().Err(err).Msg("the second factor rule")
	}
	// One line, numbers and a switch only, never a name: an operator sees that
	// the settings arrived (authn#267).
	logGroupRules(log, groupNames, os.Getenv(envReservedGroups), os.Getenv(envSecondFactorGroups))
	if groupNames.SecondFactorGroups() {
		warnIfNoSecondFactorProof(context.Background(), cfg, log)
	}

	refusedNames, err := loadRefusedNames(os.Getenv(envRefusedPrefixes), os.Getenv(envRefusedParts))
	if err != nil {
		log.Fatal().Err(err).Msg("the refused usernames")
	}
	if p, q := jsonListLen(os.Getenv(envRefusedPrefixes)), jsonListLen(os.Getenv(envRefusedParts)); p+q > 0 {
		log.Info().Int("refusedPrefixes", p).Int("refusedParts", q).Msg("username rules")
	}

	blockedList, err := blockedListMode(os.Getenv(envBlockedList), *peopleNamespace)
	if err != nil {
		log.Fatal().Err(err).Msg("the list of blocked people")
	}

	if err := checkKeepOwner(*peopleKeepOwner, *peopleNamespace); err != nil {
		log.Fatal().Err(err).Msg("keeping whose a username is")
	}

	// One flag feeds the certificate request and the token lifetime (loginlifetime.go).
	lifetime := newLoginLifetime(*certExpiresIn)

	healthy := int32(0)

	auditRec, auditCtl, err := newAudit(cfg, auditLogs)
	if err != nil {
		log.Fatal().Err(err).Msg("building the audit recorders")
	}

	readerRoles, err := credentialreaders.LoadRoles(os.Getenv(credentialreaders.EnvRoles))
	if err != nil {
		log.Fatal().Err(err).Msg("the credential readers")
	}

	// Everything that writes or reads session Secrets, with the naming.
	comps := newComponents(componentConfig{
		RestConfig:           cfg,
		Naming:               naming,
		Log:                  log,
		Audit:                auditCtl,
		KubernetesURL:        *kubernetesURL,
		ClusterName:          *clusterName,
		CertDuration:         lifetime.CertDuration,
		SelfUsername:         *authnUsername,
		StorageNamespace:     *storageNamespace,
		LoginTimesNamespace:  *loginTimesNamespace,
		PeopleNamespace:      *peopleNamespace,
		PeopleIncludeGroups:  *peopleIncludeGroups,
		PeopleIncludeAccount: *peopleIncludeAccount,
		PeopleKeepOwner:      *peopleKeepOwner,
		BlockedList:          blockedList,
		ReservedPrefixes:     delegationPolicies.Prefixes(),
		GroupNames:           groupNames,
		RefusedNames:         refusedNames,
		ServiceCertDuration:  *serviceCertExpiresIn,
		ReaderRoles:          readerRoles,
		RenewalThreshold:     *certRenewalThreshold,
	})
	gen := comps.Generator

	// Filled once authn runs, and never waited for: without it a call with a
	// ServiceAccount token lists the mappings.
	mappingIndex := resolvers.NewMappingIndex(log)

	signInLimit, err := signinlimit.New(signinlimit.Limits{People: *signInLimitPeople, Services: *signInLimitServices}, log)
	if err != nil {
		log.Fatal().Err(err).Msg("reading the limit of sign-ins at a time")
	}

	ro := routeOptions{
		BasicUnlisted:          !*basicListed,
		ReturnKubeconfig:       *returnKubeconfig,
		AccountHash:            *accountHash,
		OAuthClients:           oauthClients.Clients,
		DelegationPolicies:     delegationPolicies,
		ReuseMinRemaining:      reuseMinRemaining,
		GroupNames:             groupNames,
		RefusedNames:           refusedNames,
		PublicURL:              *publicURL,
		RestConfig:             comps.RequestConfig,
		Generator:              gen,
		PrivateKey:             privateKey,
		KeyID:                  *jwtKeyID,
		PreviousKeys:           previousKeys,
		JwtDuration:            lifetime.JwtDuration,
		ServiceAccountAudience: *serviceAccountAudience,
		MappingIndex:           mappingIndex,
		SignInLimit:            signInLimit,
		BasicDecoySecret:       decoySecret,
		SelfUsername:           *authnUsername,
		SnowplowURL:            *snowplowURL,
		Healthy:                &healthy,
		Version:                Version,
		ServiceName:            serviceName,
		Audit:                  auditRec,
		Naming:                 naming,
		People:                 comps.People,
		Blocks:                 comps.Blocks,
		Persons:                comps.Persons,
		Owners:                 comps.Owners,
		PersonsNamespace:       *peopleNamespace,
		BlockedList:            comps.BlockedList,
	}
	if n := len(audienceExchange.Audiences); n > 0 {
		ro.AudienceExchange = audienceExchange
		log.Info().Int("audiences", n).Msg("audience exchange served at POST /exchange")
	}
	if *pamNamespace != "" {
		ro.PAM = &PAMConfig{
			CredentialsNamespace: *pamNamespace,
			CertSubjectPrefix:    *pamSubjectPrefix,
			CertGroupPrefix:      *pamGroupPrefix,
			StepUpMaxAge:         *pamStepUpMaxAge,
			TokenTTL:             *pamTokenTTL,
		}
		log.Info().Str("namespace", *pamNamespace).Msg("break-glass exchange served at POST /pam/exchange")
	}

	if *usernamesMove {
		ro.UsernameMove = &UsernameMoveConfig{StepUpMaxAge: *usernamesMoveStepUpMaxAge, PeopleNamespace: *peopleNamespace}
		log.Info().Msg("moving a username to a new identity served at POST /usernames/move")
	}

	// An OIDCConfig with no issuer refuses every login (#50). Name each one at
	// startup so the cause is visible before the first user hits it.
	if names, err := resolvers.OIDCConfigsWithoutIssuer(context.Background(), cfg); err != nil {
		log.Warn().Err(err).Msg("checking OIDCConfigs for an issuer")
	} else {
		for _, name := range names {
			log.Warn().Str("oidcconfig", name).
				Msg("OIDCConfig sets neither spec.issuer nor spec.discoveryURL: its logins are refused until one is set")
		}
	}

	internalTLS, err := internalTLSConfig(*internalTLSCert, *internalTLSKey, log)
	if err != nil {
		log.Fatal().Err(err).Msg("configuring the internal listener's TLS")
	}
	if *clientAddressHeader != "" && !auditlog.ValidClientAddressHeader(*clientAddressHeader) {
		log.Fatal().Msg("client-address-header (AUTHN_CLIENT_ADDRESS_HEADER) must be a header name of letters, digits and hyphens, and not X-Forwarded-For")
	}
	server, internalServer, edgeServer, err := newListeners(ro, log, *corsOn, origins, *servicePort, *internalPort, *edgePort, *clientAddressHeader, internalTLS)
	if err != nil {
		log.Fatal().Err(err).Msg("building the listeners")
	}
	publicTLS, err := publicTLSConfig(*tlsCert, *tlsKey, log)
	if err != nil {
		log.Fatal().Err(err).Msg("configuring the public surface's TLS")
	}
	tlsServers, err := publicTLSServers(server, edgeServer, *tlsPort, *edgeTLSPort, publicTLS, *servicePort, *internalPort, *edgePort)
	if err != nil {
		log.Fatal().Err(err).Msg("building the public surface's TLS listeners")
	}

	ctx, stop := signal.NotifyContext(context.Background(), []os.Signal{
		os.Interrupt,
		syscall.SIGINT,
		syscall.SIGTERM,
		syscall.SIGKILL,
		syscall.SIGHUP,
		syscall.SIGQUIT,
	}...)
	defer stop()

	// The summaries of ended flood windows of refused sign-ins (authn#254).
	go auditRec.Run(ctx)

	// Whether another installation has come, for the log and the metric.
	go installationGuard.Run(ctx)

	// Every replica serves ServiceAccount logins, so each has its own index.
	go mappingIndex.Run(ctx, cfg)

	// authn's own-identity work has a single writer: the replica holding the
	// authn-cert-renewal Lease. That work is issuing and renewing
	// authn-clientconfig (the identity snowplow presents for authn's
	// RESTActions) and backfilling identity annotations. The CSR is named after
	// the username and an existing one is deleted and recreated, so two writers
	// would delete each other's in-flight requests. Every replica serves logins
	// regardless, so authn can run with more than one replica.
	renewer, err := certrenewal.New(comps.Renewer)
	if err != nil {
		// A clientconfig authn cannot create has never been a reason to refuse
		// logins (only snowplow-backed identity enrichment degrades), so this
		// stays non-fatal.
		log.Err(err).Msg("client certificate renewal unavailable")
		renewer = nil
	}

	// One clientset for the leader-only work: the election itself and the
	// step-up sweep.
	leaderClient, leaderErr := kubernetes.NewForConfig(cfg)

	ownIdentity := func(lctx context.Context) {
		var wait time.Duration
		if renewer != nil {
			// This read is the only one until renewal falls due: the wait
			// it returns is handed straight to the loop.
			w, ensureErr := renewer.Ensure(lctx)
			if ensureErr != nil {
				log.Err(ensureErr).Msg("issuing authn clientconfig")
			}
			wait = w
		}

		// Stamp the identity annotations (strategy, groups) onto clientconfig
		// Secrets written before authn recorded them, so policy deciding from
		// them also covers identities that never log in again. In the
		// operator namespace, also give each service identity's Secret its
		// ServiceAccount mapping as owner, so retiring the mapping retires the
		// credential; orphans are only reported.
		operatorNamespace, err := util.GetOperatorNamespace()
		if err != nil {
			log.Err(err).Msg("identity annotation backfill: resolving the operator namespace")
		}
		backfill := comps.Backfill
		backfill.Namespaces = []string{operatorNamespace, *storageNamespace}
		backfill.MappingNamespace = operatorNamespace
		res, err := identitybackfill.Run(lctx, backfill)
		if err != nil {
			log.Err(err).Msg("identity annotation backfill")
		} else {
			evt := log.Info().
				Int("scanned", res.Scanned).
				Int("stamped", res.Stamped).
				Int("skipped", res.Skipped).
				Int("owned", res.Owned).
				Int("orphaned", res.Orphaned).
				Int("stripped", res.Stripped).
				Int("strippedUnnamed", res.StrippedUnnamed)
			if naming.Exact {
				evt = evt.Int("inconsistent", res.Inconsistent)
			}
			evt.Msg("identity annotation backfill done")
		}

		// Make each person's object follow the session Secrets: the ones that
		// failed to be written, the people who signed in before people.namespace
		// was set, and a reservation whose object is missing or gone.
		if comps.People != nil && comps.PeopleReconcileStore != nil {
			go people.RunReconcile(lctx, people.ReconcileOptions{
				Client:         leaderClient,
				Namespaces:     []string{operatorNamespace, *storageNamespace},
				Store:          comps.PeopleReconcileStore,
				BlockedList:    comps.ReconcileBlockedList,
				IncludeGroups:  comps.People.IncludeGroups,
				IncludeAccount: comps.People.IncludeAccount,
				KeepOwner:      comps.People.KeepOwner,
				Naming:         naming,
				Log:            log,
			})
		}

		// Keep the names in the credential readers' Roles (credentialReaders).
		if comps.ReconcileReaders != nil {
			go comps.ReconcileReaders.Run(lctx, 0)
		}

		// Say on each basic User whether its name is its own (authn#275).
		runUserStatus(lctx, cfg, operatorNamespace, naming, refusedNames, comps.Owners, log)

		// Say on each sign-in configuration whether authn's connection to its
		// server is encrypted.
		runConnectionStatus(lctx, cfg, operatorNamespace, log)

		// Delete expired step-up credentials (#49): they are never renewed,
		// and nothing else removes them.
		go stepupsweep.Run(lctx, stepupsweep.Options{
			Client:     leaderClient,
			Namespaces: []string{operatorNamespace, *storageNamespace},
			Log:        log,
			Delete:     stepupsweep.RESTDelete(leaderClient.CoreV1().RESTClient()),
			Audit:      auditCtl,
		})

		// Strip a person's expired credential from their session Secret, and
		// keep the Secret: it holds the person's name claim (opt-in).
		if *stripExpired {
			log.Info().Msg("expired session credentials are stripped, never deleted")
			go credentialstrip.Run(lctx, credentialstrip.Options{
				Client:     leaderClient,
				Namespaces: []string{operatorNamespace, *storageNamespace},
				Naming:     naming,
				Log:        log,
				Update:     credentialstrip.RESTUpdate(leaderClient.CoreV1().RESTClient()),
				Audit:      auditCtl,
			})
		}

		switch {
		case renewer != nil && *certRenewalOn:
			renewer.Run(lctx, wait)
		case renewer != nil:
			log.Warn().
				Str("secret", renewer.SecretName()).
				Msg("client certificate renewal is disabled; the stored certificate will expire without a restart")
			<-lctx.Done()
		default:
			<-lctx.Done()
		}
	}

	if leaderErr != nil {
		log.Err(leaderErr).Msg("leader election unavailable; authn's own certificate is not maintained")
	} else {
		go func() {
			err := leader.Run(ctx, leader.Options{
				Client:    leaderClient,
				Namespace: *storageNamespace,
				Name:      leader.CertRenewalLease,
				Identity:  leaderIdentity(),
				Log:       log,
			}, ownIdentity)
			if err != nil {
				log.Err(err).Msg("leader election unavailable; authn's own certificate is not maintained")
			}
		}()
	}

	go func() {
		if err := listenAndServe(internalServer); err != nil && err != http.ErrServerClosed {
			log.Fatal().Err(err).Msgf("could not listen on %s (internal)", internalServer.Addr)
		}
	}()
	go func() {
		if err := edgeServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal().Err(err).Msgf("could not listen on %s (edge)", edgeServer.Addr)
		}
	}()
	for _, s := range tlsServers {
		go func() {
			if err := listenAndServe(s); err != nil && err != http.ErrServerClosed {
				log.Fatal().Err(err).Msgf("could not listen on %s (TLS)", s.Addr)
			}
		}()
	}
	go func() {
		atomic.StoreInt32(&healthy, 1)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal().Err(err).Msgf("could not listen on %s", server.Addr)
		}
	}()

	// Listen for the interrupt signal.
	log.Info().Msgf("server is ready to handle requests at @ %s", server.Addr)
	go runningLine{
		Version:       Version,
		KID:           *jwtKeyID,
		KeyThumbprint: jwks.Key{KID: *jwtKeyID, Pub: &privateKey.PublicKey}.Thumbprint(),
	}.write(ctx, log, runningLineEvery)
	<-ctx.Done()

	// Restore default behavior on the interrupt signal and notify user of shutdown.
	stop()
	log.Info().Msg("server is shutting down gracefully, press Ctrl+C again to force")
	atomic.StoreInt32(&healthy, 0)

	// Every listener serves for a moment more, then all stop accepting and drain together.
	shutdownErr := stopServers(stopAfter, stopWithin, append(tlsServers, server, internalServer, edgeServer)...)
	if shutdownErr != nil {
		log.Err(shutdownErr).Msg("server forced to shutdown")
	}
	// The pending summaries of refused sign-ins go first: they are records, and
	// the audit pipeline is flushed below (authn#254).
	auditRec.FlushSummaries()
	// And the certificate timeouts no line has reported yet.
	issuance.Current().Flush()
	// And the sign-ins refused by the limit.
	signInLimit.Flush()
	// After the servers, so the requests they drained have written their spans,
	// metrics and records; and on a context of their own, since a forced
	// shutdown means ctx has expired, and a flush on it would export nothing.
	flushCtx, cancelFlush := context.WithTimeout(context.Background(), flushTimeout)
	defer cancelFlush()
	// The audit records first: their queue counts what it could not deliver, and
	// the metrics carry that count. It leaves the rest time of its own.
	auditCtx, cancelAudit := context.WithTimeout(flushCtx, auditFlushTimeout)
	if err := auditShutdown(auditCtx); err != nil {
		log.Err(err).Msg("flushing audit records")
	}
	cancelAudit()
	if err := otelShutdown(flushCtx); err != nil {
		log.Err(err).Msg("error shutting down OpenTelemetry")
	}
	// What the one-a-minute limit held back is not lost with the process.
	telemetry.Current().Flush()
	if shutdownErr != nil {
		os.Exit(1)
	}

	log.Info().Msg("server gracefully stopped")
}

// leaderIdentity is this process's identity in the leader election: the pod
// name plus a random suffix, unique per process so a restarted container never
// inherits its predecessor's lease.
func leaderIdentity() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "authn"
	}
	return host + "_" + uuid.NewGen().NewV4().String()
}

// checkPublicURL refuses a public URL that isn't an https URL with a host and
// no query or fragment: the token endpoint's audience and the metadata's issuer
// are built from it, and a client assertion is a bearer credential. Empty is
// allowed: it is required only with clients.
func checkPublicURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("--public-url (AUTHN_PUBLIC_URL) must be an https URL with a host, and no credentials, query or fragment")
	}
	return nil
}

// checkClientsAgainstPolicies refuses to start when a declared OAuth client
// holds a group under a reserved group prefix (a delegation prefix or a
// built-in one), or a username under a reserved username prefix
// (krateo:delegated:, krateo:pam:): the identity is reserved to the exchange
// that grants it, and the generator would refuse every token of that client at
// request time. Failing at start says so once, early.
func checkClientsAgainstPolicies(clients []token.Client, prefixes []string) error {
	prefixes = append(append([]string{}, userinfo.BuiltinReservedGroupPrefixes...), prefixes...)
	for _, c := range clients {
		if p, ok := userinfo.ReservedUsername(c.Username); ok {
			return fmt.Errorf("OAuth client %q has a username under the reserved prefix %q, which only the exchange that grants it may issue", c.ClientID, p)
		}
		for _, g := range c.Groups {
			for _, p := range prefixes {
				if strings.HasPrefix(g, p) {
					return fmt.Errorf("OAuth client %q has a group under the reserved prefix %q, which only the exchange that grants it may issue", c.ClientID, p)
				}
			}
		}
	}
	return nil
}

// checkMappingsAgainstPolicies returns one error per ServiceAccount mapping
// that holds a group under a reserved group prefix (a delegation prefix or a
// built-in one), or is named under a reserved username prefix (the mapping's
// name is the identity's username): the generator refuses every login of that
// mapping. Unlike the OAuth clients, mappings are cluster data, so the caller
// logs these and starts: exiting would crash-loop every pod on one bad object.
// Platform families such as krateo:cdc: pass the prefix's shape check, so an
// operator who reserves one finds out here, once, instead of from the first
// refused login.
func checkMappingsAgainstPolicies(mappings []sav1alpha1.ServiceAccount, prefixes []string) []error {
	prefixes = append(append([]string{}, userinfo.BuiltinReservedGroupPrefixes...), prefixes...)
	var errs []error
	for _, m := range mappings {
		if p, ok := userinfo.ReservedUsername(m.Name); ok {
			errs = append(errs, fmt.Errorf("ServiceAccount mapping %q is named under the reserved prefix %q, which only the exchange that grants it may issue", m.Name, p))
		}
		for _, g := range m.Spec.Groups {
			for _, p := range prefixes {
				if strings.HasPrefix(kubeconfig.Unslash(g), p) {
					errs = append(errs, fmt.Errorf("ServiceAccount mapping %q has the group %q under the reserved prefix %q, which only the exchange that grants it may issue; change the mapping's groups or remove the prefix from delegation.reservedPrefixes", m.Name, g, p))
				}
			}
		}
	}
	return errs
}

// envReservedGroups holds groups.reserved: a JSON array of strings (the chart
// renders it), so no group name has to be escaped against a separator.
const envReservedGroups = "AUTHN_RESERVED_GROUPS"

// loadGroupNames builds the group name rule from the reserved list (a JSON
// array of strings, "" for none) and the full-path switch. A list that isn't
// one, or an entry that is invalid, is an error that names the entry's
// position and never its text: authn refuses to start.
func loadGroupNames(reserved string, requireFullPath bool) (kubeconfig.GroupNames, error) {
	var list []string
	if strings.TrimSpace(reserved) != "" {
		if err := json.Unmarshal([]byte(reserved), &list); err != nil {
			return kubeconfig.GroupNames{}, fmt.Errorf("%s must be a JSON array of strings: %w", envReservedGroups, err)
		}
	}
	return kubeconfig.NewGroupNames(list, requireFullPath)
}

// envRefusedPrefixes and envRefusedParts hold usernames.refusedPrefixes and
// usernames.refusedParts: each a JSON array of strings (the chart renders it).
const (
	envRefusedPrefixes = "AUTHN_USERNAMES_REFUSED_PREFIXES"
	envRefusedParts    = "AUTHN_USERNAMES_REFUSED_PARTS"
)

// loadRefusedNames builds the rule about usernames nobody holds from the two
// lists (each a JSON array of strings, "" for none). A list that isn't one, or
// an entry that is invalid, is an error that names the entry's position: authn
// refuses to start.
func loadRefusedNames(prefixes, parts string) (kubeconfig.RefusedNames, error) {
	var lists [2][]string
	for i, l := range []struct{ env, raw string }{{envRefusedPrefixes, prefixes}, {envRefusedParts, parts}} {
		if strings.TrimSpace(l.raw) == "" {
			continue
		}
		if err := json.Unmarshal([]byte(l.raw), &lists[i]); err != nil {
			return kubeconfig.RefusedNames{}, fmt.Errorf("%s must be a JSON array of strings: %w", l.env, err)
		}
	}
	return kubeconfig.NewRefusedNames(lists[0], lists[1])
}

// envSecondFactorGroups holds secondFactor.requiredGroups: a JSON array of
// strings (the chart renders it).
const envSecondFactorGroups = "AUTHN_SECOND_FACTOR_REQUIRED_GROUPS"

// loadSecondFactorGroups adds secondFactor.requiredGroups (a JSON array of
// strings, "" for none) to the group name rule. A list that isn't one, or an
// entry that is invalid, is an error that names the entry's position and never
// its text: authn refuses to start.
func loadSecondFactorGroups(names kubeconfig.GroupNames, required string) (kubeconfig.GroupNames, error) {
	var list []string
	if strings.TrimSpace(required) != "" {
		if err := json.Unmarshal([]byte(required), &list); err != nil {
			return kubeconfig.GroupNames{}, fmt.Errorf("%s must be a JSON array of strings: %w", envSecondFactorGroups, err)
		}
	}
	return names.WithSecondFactor(list)
}

// warnIfNoSecondFactorProof logs a warning when secondFactor.requiredGroups is
// set and no OIDCConfig can prove a second factor (none has spec.secondFactor
// with a value that proves one): every person in a listed group is then
// refused, whatever way they sign in. It only warns: an OIDCConfig created
// after the start is read at its next sign-in, and a failed listing is no
// reason to stop.
func warnIfNoSecondFactorProof(ctx context.Context, cfg *rest.Config, log zerolog.Logger) {
	list, err := resolvers.OIDCConfigListRaw(ctx, cfg)
	if err != nil {
		log.Warn().Err(err).Msg("listing the OIDCConfigs to check that one can prove a second factor: skipped")
		return
	}
	if slices.ContainsFunc(list.Items, func(c oidcv1alpha1.OIDCConfig) bool {
		m, err := kubeconfig.SecondFactorFromSpec(c.Spec.SecondFactor)
		return err == nil && m.CanProve()
	}) {
		return
	}
	log.Warn().Msg("secondFactor.requiredGroups is set and no OIDCConfig can prove a second factor (spec.secondFactor): every person in a listed group is refused until one can")
}

// enabledEndpoint is the host and port a signal's exporter sends to, "" when
// the signal is off: the start-up line names it, so a wrong one is seen at once.
func enabledEndpoint(on bool, signal telemetry.Signal) string {
	if !on {
		return ""
	}
	return telemetry.EndpointHostPort(signal)
}

// jsonListLen is the number of entries of a JSON array of strings, 0 for ""
// or anything that isn't one (loadGroupNames and loadSecondFactorGroups have
// already refused such a value by the time this is called). It is the whole of
// what the start-up line says about a list: the entries are names and stay out
// of the log.
func jsonListLen(raw string) int {
	var list []string
	if strings.TrimSpace(raw) == "" || json.Unmarshal([]byte(raw), &list) != nil {
		return 0
	}
	return len(list)
}

// logGroupRules writes the start-up line about the group name rules: how many
// groups.reserved entries, whether requireFullPath is on, how many
// secondFactor.requiredGroups entries. Numbers and a switch, never a name.
func logGroupRules(log zerolog.Logger, names kubeconfig.GroupNames, reserved, secondFactor string) {
	log.Info().
		Int("reservedGroups", jsonListLen(reserved)).
		Bool("requireFullPath", names.RequireFullPath()).
		Int("secondFactorRequiredGroups", jsonListLen(secondFactor)).
		Msg("group name rules")
}
