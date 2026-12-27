package v1alpha1

import (
	"github.com/krateo-platformops/authn/apis/core"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +kubebuilder:validation:XValidation:rule="(has(self.allowedGroups) && self.allowedGroups.size() > 0) || !(has(self.onlyAllowedGroups) && self.onlyAllowedGroups)",message="onlyAllowedGroups needs at least one allowedGroups entry"
type OIDCConfigSpec struct {
	//+optional
	DiscoveryURL string `json:"discoveryURL"`

	// TLSCA names a Secret key holding the PEM certificate(s) of the CA that
	// signs the provider's certificate, trusted instead of the system roots for
	// every call authn makes to the provider: discovery, token, UserInfo,
	// signing keys and end-session. Set it for a provider with a private CA;
	// omitted, the system roots verify it.
	//+optional
	TLSCA *core.SecretKeySelector `json:"tlsCA,omitempty"`

	// Issuer is the expected `iss` of the ID token. Required when
	// discoveryURL is not set; otherwise it is read from the discovery
	// document, and if set here it must equal the discovered one.
	// An OIDCConfig with neither refuses logins.
	//+optional
	Issuer string `json:"issuer,omitempty"`

	//+optional
	AuthorizationURL string `json:"authorizationURL"`
	//+optional
	TokenURL string `json:"tokenURL"`
	//+optional
	UserInfoURL string `json:"userInfoURL"`

	// EndSessionURL is the provider's end_session_endpoint, which the portal
	// uses for RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0).
	// When set it wins over the discovery document's; when unset and
	// discoveryURL is set, the discovered one is used. With neither,
	// GET /strategies omits endSessionURL.
	//+optional
	EndSessionURL string `json:"endSessionURL,omitempty"`

	RedirectURI string `json:"redirectURI"`

	ClientID string `json:"clientID"`

	// ClientSecret is the client's secret at the provider. Omit it for a
	// public client: authn then sends no client_secret. Every login, public
	// or confidential, must carry a PKCE verifier (400 MissingCodeVerifier
	// otherwise). When set, the Secret and its key must exist.
	//+optional
	ClientSecret *core.SecretKeySelector `json:"clientSecret,omitempty"`

	//+optional
	AdditionalScopes string `json:"additionalScopes"`

	// AllowedGroups restricts who may log in with this provider: a user is
	// admitted only if their groups (from the ID token, or the RESTAction)
	// include at least one of these. Anyone else is refused with 403
	// GroupNotAllowed, and no credential is issued. Empty or omitted: every
	// user the provider authenticates is admitted, and RBAC alone decides
	// what they may do.
	//+optional
	// +kubebuilder:validation:items:MinLength=1
	AllowedGroups []string `json:"allowedGroups,omitempty"`

	// OnlyAllowedGroups issues only the admitted groups: true gives the
	// identity those of the person's groups that are in allowedGroups,
	// compared exactly, and no others. The filter runs on the person's final
	// groups (after the RESTAction) before every other check, so a group that
	// is not issued is not judged. It needs at least one allowedGroups entry.
	// false or omitted: the identity keeps every group the provider sent.
	//+optional
	// +kubebuilder:default=false
	OnlyAllowedGroups bool `json:"onlyAllowedGroups,omitempty"`

	// StepUp enables POST /oidc/stepup for this provider: a login that proves
	// a higher assurance level (acr) gets a short-lived credential carrying
	// the group krateo:loa:2. Without it, step-up is refused.
	//+optional
	StepUp *OIDCStepUp `json:"stepUp,omitempty"`

	// SecondFactor says how authn reads from the provider's validated token
	// whether the person gave a second factor (authn#255): which claim, and
	// which of its values stand for which method. Without it this OIDCConfig
	// proves nothing, and a person in a group of the chart's
	// secondFactor.requiredGroups is refused 403 SignInMethodNotAllowed here.
	// With it, step-up (POST /oidc/stepup) also requires a value that proves a
	// second factor, for everybody.
	//+optional
	SecondFactor *OIDCSecondFactor `json:"secondFactor,omitempty"`

	// ProviderSignOut ends the person's session at the provider when they sign
	// out (authn#284), server to server and without a question: the portal asks
	// the provider for a code with prompt=none, and POST /oidc/logout exchanges
	// it, ends the session and discards the tokens. It needs a provider whose
	// end-session endpoint takes a refresh token, as Keycloak's does, and
	// answers 204; the client must get refresh tokens. Omitted: not offered,
	// and the portal goes to the provider's own sign-out page.
	//+optional
	ProviderSignOut *OIDCProviderSignOut `json:"providerSignOut,omitempty"`

	//+optional
	RESTActionRef *core.ObjectRef `json:"restActionRef,omitempty"`
	//+optional
	Graphics *core.Graphics `json:"graphics,omitempty"`

	// Listed is whether GET /strategies advertises this OIDCConfig. false
	// leaves it out, including its step-up advertisement; /oidc/login and
	// /oidc/stepup still serve it by name, with allowedGroups, stepUp, the
	// RESTAction and the audit record applying as ever. Unset reads as true.
	// This is not a security control: an unlisted config is only not
	// advertised, and a client that knows its name can still use it.
	//+optional
	// +kubebuilder:default=true
	Listed *bool `json:"listed,omitempty"`
}

// IsListed reports whether GET /strategies advertises the config. nil, as in
// an object stored before the field existed, is listed.
func (s OIDCConfigSpec) IsListed() bool {
	return s.Listed == nil || *s.Listed
}

// OIDCStepUp configures step-up logins (#49).
type OIDCStepUp struct {
	// AcrValues are the ID token `acr` values that prove level of assurance
	// 2. A step-up whose acr is not listed is refused. Each value is
	// non-empty and has no whitespace: acr_values is space-separated.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:Pattern=`^\S+$`
	AcrValues []string `json:"acrValues"`

	// MaxAge is how long ago the user may have authenticated (`auth_time`)
	// for a step-up to be granted. A long-lived SSO session at that level
	// is not enough on its own. Default 5m.
	//+optional
	MaxAge *metav1.Duration `json:"maxAge,omitempty"`

	// SendMaxAge is whether the step-up authorization request (and the
	// /strategies extension stepUpMaxAge) carries max_age=maxAge, which makes
	// the IdP re-authenticate fully when the last sign-in is older. false only
	// stops asking the IdP to re-authenticate: authn still refuses an ID token
	// whose auth_time is older than maxAge (or absent) as StaleAuthentication.
	// So with false the IdP must refresh auth_time on the step-up (e.g.
	// Keycloak's step-up factor), or step-ups older than maxAge after sign-in
	// are refused StaleAuthentication. Unset reads as true.
	//+optional
	// +kubebuilder:default=true
	SendMaxAge *bool `json:"sendMaxAge,omitempty"`

	// TTL is the requested lifetime of the step-up credential. It is never
	// renewed. Default 15m. The Kubernetes CSR API's minimum is 10m, and a
	// shorter TTL is refused.
	//+optional
	TTL *metav1.Duration `json:"ttl,omitempty"`
}

// IsSendMaxAge reports whether the step-up request carries max_age. nil, as in
// an object stored before the field existed, sends it.
func (s OIDCStepUp) IsSendMaxAge() bool {
	return s.SendMaxAge == nil || *s.SendMaxAge
}

// OIDCProviderSignOut is how a sign-out ends the person's sessions at the
// provider.
type OIDCProviderSignOut struct {
	// Sessions says which of the person's sessions at the provider end.
	// Current: the one of the browser that signs out. The provider ends it for
	// every application that shares it.
	//+optional
	// +kubebuilder:validation:Enum=Current
	// +kubebuilder:default=Current
	Sessions string `json:"sessions,omitempty"`
}

// OIDCSecondFactor maps the values of a token claim to the methods a person
// signed in with (authn#255). At least one entry must name a method that proves
// a second factor: a block that can't prove one would refuse everybody.
// +kubebuilder:validation:XValidation:rule="self.methods.exists(m, m.method in ['otp', 'security_key', 'external_second_factor'])",message="at least one method must be otp, security_key or external_second_factor: a block that can never prove a second factor refuses everybody"
type OIDCSecondFactor struct {
	// Claim is the token claim that lists the methods the person gave in
	// their session, a list of strings (RFC 8176's amr). It is read from the
	// validated ID token, and on POST /delegate from the validated access
	// token. Default amr.
	//+optional
	// +kubebuilder:default=amr
	// +kubebuilder:validation:MinLength=1
	Claim string `json:"claim,omitempty"`

	// Methods say what each value the provider sends stands for (1 to 16
	// entries). A value the list doesn't name is ignored and never recorded.
	// Only otp, security_key and external_second_factor prove a second factor,
	// and at least one entry must be one of them.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=map
	// +listMapKey=value
	Methods []OIDCSecondFactorMethod `json:"methods"`

	// StepUp says what a step-up (POST /oidc/stepup) whose token proves no
	// second factor gets. Require (the default): it is refused 403
	// SecondFactorRequired. Record: it is granted as without this block, and
	// authn's log and the audit record say which methods the provider sent: to
	// see on a running installation that the provider sends the values before
	// anybody depends on them. The groups of the chart's
	// secondFactor.requiredGroups need the proof either way.
	//+optional
	// +kubebuilder:default=Require
	// +kubebuilder:validation:Enum=Require;Record
	StepUp string `json:"stepUp,omitempty"`
}

// The values of OIDCSecondFactor.StepUp.
const (
	SecondFactorStepUpRequire = "Require"
	SecondFactorStepUpRecord  = "Record"
)

// OIDCSecondFactorMethod is one value of the claim and the method it stands
// for.
type OIDCSecondFactorMethod struct {
	// Value is what the provider sends in the claim: 1 to 256 characters (a
	// provider may send a URN), no whitespace, unique in the list.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^\S+$`
	Value string `json:"value"`

	// Method is the method the value stands for: password, otp (a one-time
	// code), security_key (any WebAuthn key, a synchronised one too),
	// external_idp (signed in through a brokered provider; says nothing about a
	// factor) or external_second_factor (that provider confirmed one).
	// +kubebuilder:validation:Enum=password;otp;security_key;external_idp;external_second_factor
	Method string `json:"method"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={krateo,authn,oidc}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
// +kubebuilder:printcolumn:name="ConnectionEncrypted",type=string,JSONPath=`.status.conditions[?(@.type=="ConnectionEncrypted")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="ConnectionEncrypted")].reason`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// OIDCConfig is a AuthN Service OIDC configuration.
type OIDCConfig struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec OIDCConfigSpec `json:"spec"`
	// +optional
	Status core.ConnectionStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OIDCConfigList contains a list of OIDCConfig
type OIDCConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OIDCConfig `json:"items"`
}

type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
	IDToken     string `json:"id_token"`
}
