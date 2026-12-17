package token

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	// DefaultSecretKey is the key of the client's Secret that holds the
	// SHA-256 digest of its client secret, in hex, when secretRef sets none.
	DefaultSecretKey = "secretHash"
	// DefaultMaxTokenTTL is the longest a token lives when a client sets none.
	DefaultMaxTokenTTL = time.Hour

	// systemGroupPrefix is the prefix of Kubernetes' own groups.
	systemGroupPrefix = "system:"
)

// clientIDPattern is what a client_id may be: RFC 7617 forbids a colon in the
// user-id of HTTP Basic, and the rest keeps it free of anything that needs
// escaping.
var clientIDPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

// Client is one declared OAuth 2.0 client (RFC 6749 §2): a non-browser caller
// that gets a token for the service identity Username with the client
// credentials grant. Clients are configuration, read at startup from the file
// the chart renders from oauthClients.clients; a client's credentials are
// Kubernetes Secrets, read on every request, so a rotation needs no restart.
type Client struct {
	// ClientID is the client_id. Required, unique.
	ClientID string `json:"clientId"`

	// SecretRef is the Secret key that holds the SHA-256 digest (hex) of the
	// client secret: client_secret_basic and client_secret_post. authn never
	// holds the secret itself. Omit it for a client that only signs
	// assertions.
	SecretRef *core.SecretKeySelector `json:"secretRef,omitempty"`

	// CertificateRef is the Secret whose tls.crt holds the certificate of the
	// key the client signs its assertions with (private_key_jwt, RFC 7523),
	// as a ServiceAccount mapping's spec.clientAssertion does. Omit it for a
	// client that only uses a secret.
	CertificateRef *core.ObjectRef `json:"certificateRef,omitempty"`

	// Username is the identity the token is issued for, as a ServiceAccount
	// mapping's name is: the token's sub and username, and the owner of the
	// <username>-clientconfig Secret snowplow reads. Required, unique.
	Username string `json:"username"`

	// Groups the identity belongs to: the token's groups and the client
	// certificate's O=. authn never authors RBAC.
	Groups []string `json:"groups,omitempty"`

	// DisplayName is a human-friendly name for the identity.
	DisplayName string `json:"displayName,omitempty"`

	// Principal is the kind of identity: agent, controller or service
	// (default).
	Principal string `json:"principal,omitempty"`

	// MaxTokenTTL is how long a token lives (a Go duration, default 1h). A
	// token never outlives the client certificate issued with it.
	MaxTokenTTL string `json:"maxTokenTTL,omitempty"`

	ttl time.Duration
}

// TTL is the validated MaxTokenTTL.
func (c *Client) TTL() time.Duration { return c.ttl }

// Config is the file of declared clients.
type Config struct {
	Clients []Client `json:"clients"`
}

// LoadConfig reads and validates the clients file. An empty path declares no
// client.
func LoadConfig(path string) (*Config, error) {
	if path == "" {
		return &Config{}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the OAuth clients file: %w", err)
	}
	return ParseConfig(b)
}

// ParseConfig validates a clients document. Unknown fields are refused, so a
// misspelt key doesn't silently loosen a client.
func ParseConfig(b []byte) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("the OAuth clients file: %w", err)
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for i := range cfg.Clients {
		c := &cfg.Clients[i]
		if err := c.validate(); err != nil {
			return nil, fmt.Errorf("OAuth client %d: %w", i, err)
		}
		if ids[c.ClientID] {
			return nil, fmt.Errorf("OAuth client %q is declared twice", c.ClientID)
		}
		if names[c.Username] {
			return nil, fmt.Errorf("OAuth client %q: username %q is another client's", c.ClientID, c.Username)
		}
		ids[c.ClientID], names[c.Username] = true, true
	}
	return &cfg, nil
}

func (c *Client) validate() error {
	if !clientIDPattern.MatchString(c.ClientID) {
		return errors.New("clientId must be 1-128 characters of A-Z a-z 0-9 . _ ~ -")
	}
	if len(validation.IsDNS1123Subdomain(c.Username)) > 0 {
		return fmt.Errorf("client %q: username must be a DNS-1123 subdomain", c.ClientID)
	}
	for _, g := range c.Groups {
		if g == "" || strings.ContainsAny(g, "\n\r") {
			return fmt.Errorf("client %q: a group is empty or has a newline", c.ClientID)
		}
		if userinfo.IsReserved(g) {
			return fmt.Errorf("client %q: group %q is reserved to authn", c.ClientID, g)
		}
		// Kubernetes' own: system:masters is cluster-admin. The generator
		// refuses these per request too (403); a declared client that could
		// never be issued a token fails the pod at start instead.
		if strings.HasPrefix(g, systemGroupPrefix) {
			return fmt.Errorf("client %q: group %q is reserved to Kubernetes (%s...)", c.ClientID, g, systemGroupPrefix)
		}
	}
	if c.SecretRef == nil && c.CertificateRef == nil {
		return fmt.Errorf("client %q: set secretRef, certificateRef or both", c.ClientID)
	}
	if r := c.SecretRef; r != nil {
		if r.Name == "" || r.Namespace == "" {
			return fmt.Errorf("client %q: secretRef needs a name and a namespace", c.ClientID)
		}
		if r.Key == "" {
			r.Key = DefaultSecretKey
		}
	}
	if r := c.CertificateRef; r != nil && (r.Name == "" || r.Namespace == "") {
		return fmt.Errorf("client %q: certificateRef needs a name and a namespace", c.ClientID)
	}
	switch c.Principal {
	case "":
		c.Principal = string(jwtutil.PrincipalService)
	case string(jwtutil.PrincipalAgent), string(jwtutil.PrincipalController), string(jwtutil.PrincipalService):
	default:
		return fmt.Errorf("client %q: principal must be agent, controller or service", c.ClientID)
	}
	c.ttl = DefaultMaxTokenTTL
	if c.MaxTokenTTL != "" {
		d, err := time.ParseDuration(c.MaxTokenTTL)
		if err != nil || d <= 0 {
			return fmt.Errorf("client %q: maxTokenTTL must be a positive duration", c.ClientID)
		}
		c.ttl = d
	}
	return nil
}
