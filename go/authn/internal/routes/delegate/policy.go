package delegate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"k8s.io/apimachinery/pkg/util/validation"
)

// DefaultPolicyTTL is the longest a token of a policy that sets no ttl lives.
const DefaultPolicyTTL = 10 * time.Minute

// Policy lets named callers ask POST /delegate for the identity of one
// namespace (docs/design/namespace-scoped-delegation.md): a delegated user
// whose only group is GroupPrefix+<namespace>, valid for at most TTL. Policies
// are configuration, read at startup from the file the chart renders from
// delegation.policies. None are declared by default.
type Policy struct {
	// Name identifies the policy in a request. A DNS-1123 label, unique. It
	// is part of the issued identity's username, so two policies never issue
	// the same one.
	Name string `json:"name"`

	// Callers are the identities that may ask. A caller is a ServiceAccount
	// mapping (the service authenticates as it, with its ServiceAccount token
	// or its client assertion): it matches by the mapping's name (its
	// username) ONLY, never by the mapping's spec.groups, which whoever may
	// write a mapping chooses. At least one.
	Callers Callers `json:"callers"`

	// Audience is the aud of every token the policy issues: the one hop that
	// may accept it. A request can't choose it. Required.
	Audience string `json:"audience"`

	// GroupPrefix is what every issued group starts with, such as
	// "krateo:incident-analysis:". The group is GroupPrefix+<namespace>. The
	// prefix is reserved: no other path may issue an identity with a group
	// under it. Policies' prefixes never overlap.
	GroupPrefix string `json:"groupPrefix"`

	// Namespaces is an allowlist of regular expressions (RE2), each matched
	// against the WHOLE namespace name. At least one. A namespace no pattern
	// matches is refused.
	Namespaces []string `json:"namespaces"`

	// TTL is the longest an issued token lives (a Go duration, default 10m).
	// A request may ask for less, never for more.
	TTL string `json:"ttl,omitempty"`

	ttl time.Duration
	res []*regexp.Regexp
}

// Callers names who may use a policy.
type Callers struct {
	// Usernames are mapping names (metadata.name of a ServiceAccount mapping).
	Usernames []string `json:"usernames,omitempty"`
}

// MaxTTL is the validated TTL.
func (p *Policy) MaxTTL() time.Duration { return p.ttl }

// Group is the one group the identity of namespace holds.
func (p *Policy) Group(namespace string) string { return p.GroupPrefix + namespace }

// Username is the username of the identity of namespace: one no real user
// can have (userinfo.ScopedUsernamePrefix).
func (p *Policy) Username(namespace string) string { return userinfo.ScopedUsername(p.Name, namespace) }

// AllowsCaller reports whether the mapping named username may use the policy.
func (p *Policy) AllowsCaller(username string) bool {
	for _, u := range p.Callers.Usernames {
		if u == username {
			return true
		}
	}
	return false
}

// AllowsNamespace reports whether a pattern matches the whole of namespace.
func (p *Policy) AllowsNamespace(namespace string) bool {
	for _, re := range p.res {
		if re.MatchString(namespace) {
			return true
		}
	}
	return false
}

// RateLimit bounds how fast one caller may be issued scoped tokens: a token
// bucket per caller. Defaults: 30 a minute, a burst of 10.
type RateLimit struct {
	PerMinute int `json:"perMinute,omitempty"`
	Burst     int `json:"burst,omitempty"`
}

// Default rate limit of scoped issuance, per caller.
const (
	DefaultRatePerMinute = 30
	DefaultRateBurst     = 10
)

// PolicyConfig is the file of delegation settings.
type PolicyConfig struct {
	// ReservedPrefixes are group prefixes reserved on every path whether or
	// not a policy uses one, and for as long as they are listed. Every
	// policy's GroupPrefix is among them: removing a policy never un-reserves
	// its prefix, so a RoleBinding left behind can't be claimed by another
	// identity. Removing an entry is a decision to make once every binding
	// for it is gone.
	ReservedPrefixes []string  `json:"reservedPrefixes,omitempty"`
	RateLimit        RateLimit `json:"rateLimit,omitempty"`
	Policies         []Policy  `json:"policies"`
}

// Prefixes are the group prefixes the generator reserves: the sticky list
// (which holds every policy's prefix).
func (c *PolicyConfig) Prefixes() []string {
	return append([]string{}, c.ReservedPrefixes...)
}

// Find returns the policy named name.
func (c *PolicyConfig) Find(name string) *Policy {
	for i := range c.Policies {
		if c.Policies[i].Name == name {
			return &c.Policies[i]
		}
	}
	return nil
}

// LoadPolicies reads and validates the policies file. An empty path declares
// none.
func LoadPolicies(path string) (*PolicyConfig, error) {
	if path == "" {
		return &PolicyConfig{}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the delegation policies file: %w", err)
	}
	return ParsePolicies(b)
}

// ParsePolicies validates a policies document. Unknown fields are refused, so
// a misspelt key doesn't silently loosen a policy.
func ParsePolicies(b []byte) (*PolicyConfig, error) {
	var cfg PolicyConfig
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("the delegation policies file: %w", err)
	}
	names := map[string]bool{}
	for i := range cfg.Policies {
		p := &cfg.Policies[i]
		if err := p.validate(); err != nil {
			return nil, fmt.Errorf("delegation policy %d: %w", i, err)
		}
		if names[p.Name] {
			return nil, fmt.Errorf("delegation policy %q is declared twice", p.Name)
		}
		names[p.Name] = true
		for _, other := range cfg.Policies[:i] {
			if strings.HasPrefix(p.GroupPrefix, other.GroupPrefix) || strings.HasPrefix(other.GroupPrefix, p.GroupPrefix) {
				return nil, fmt.Errorf("delegation policies %q and %q have overlapping groupPrefix values: one would hold the other's groups", other.Name, p.Name)
			}
		}
	}
	for _, rp := range cfg.ReservedPrefixes {
		if err := checkPrefix(rp); err != nil {
			return nil, fmt.Errorf("delegation reservedPrefixes %q: %w", rp, err)
		}
	}
	for i, rp := range cfg.ReservedPrefixes {
		for _, other := range cfg.ReservedPrefixes[:i] {
			if strings.HasPrefix(rp, other) || strings.HasPrefix(other, rp) {
				return nil, fmt.Errorf("delegation reservedPrefixes %q and %q overlap", other, rp)
			}
		}
	}
	for _, p := range cfg.Policies {
		found := false
		for _, rp := range cfg.ReservedPrefixes {
			found = found || rp == p.GroupPrefix
		}
		if !found {
			return nil, fmt.Errorf("delegation policy %q: its groupPrefix %q must be listed in delegation.reservedPrefixes, which stays reserved when a policy is removed", p.Name, p.GroupPrefix)
		}
	}
	if cfg.RateLimit.PerMinute < 0 || cfg.RateLimit.Burst < 0 {
		return nil, errors.New("delegation rateLimit: perMinute and burst may not be negative")
	}
	if cfg.RateLimit.PerMinute == 0 {
		cfg.RateLimit.PerMinute = DefaultRatePerMinute
	}
	if cfg.RateLimit.Burst == 0 {
		cfg.RateLimit.Burst = DefaultRateBurst
	}
	return &cfg, nil
}

// prefixShape is what a delegation group prefix looks like: krateo:<name>:,
// the platform's own namespace of groups. Policies declare platform groups,
// and identity sources can never assert anything under krateo:, so a prefix
// outside it could be built into the name of a group that exists, such as
// "cluster-" with the namespace "admins" making "cluster-admins".
var prefixShape = regexp.MustCompile(`^krateo:[a-z0-9]([-a-z0-9]*[a-z0-9])?:$`)

// checkPrefix refuses a prefix that isn't of the form krateo:<name>: (a
// lowercase DNS-1123 label between the colons), or that takes over what authn
// or Kubernetes grants.
func checkPrefix(g string) error {
	if !prefixShape.MatchString(g) {
		return fmt.Errorf("a group prefix must have the form krateo:<name>: (for example krateo:incident-analysis:), where <name> is a lowercase DNS-1123 label: it starts with krateo: so no existing group's name can be built from it, and ends in a colon so it can't run into the namespace; got %q", g)
	}
	for _, owned := range groupsOwnedByAuthn {
		if strings.HasPrefix(g, owned) || strings.HasPrefix(owned, g) {
			return fmt.Errorf("the prefix overlaps %q, which authn or Kubernetes grants", owned)
		}
	}
	return nil
}

// groupsOwnedByAuthn are the prefixes and names authn itself grants or
// Kubernetes reserves: a policy may not take them over.
var groupsOwnedByAuthn = []string{userinfo.ReservedGroupPrefix, userinfo.HumanGroup, userinfo.DelegatedGroup, userinfo.PAMPrefix, "system:"}

func (p *Policy) validate() error {
	if len(validation.IsDNS1123Label(p.Name)) > 0 {
		return errors.New("name must be a DNS-1123 label")
	}
	if len(p.Callers.Usernames) == 0 {
		return fmt.Errorf("policy %q: callers.usernames needs at least one mapping name: a policy nobody may use is a mistake", p.Name)
	}
	for _, c := range p.Callers.Usernames {
		if c == "" || strings.ContainsAny(c, "\n\r") {
			return fmt.Errorf("policy %q: a caller is empty or has a newline", p.Name)
		}
	}
	if err := checkPrefix(p.GroupPrefix); err != nil {
		return fmt.Errorf("policy %q: groupPrefix: %w", p.Name, err)
	}
	if p.Audience == "" || !audit.ValidTokenAudience(p.Audience) {
		return fmt.Errorf("policy %q: audience must be set, in the format of a token audience", p.Name)
	}
	if len(p.Namespaces) == 0 {
		return fmt.Errorf("policy %q: namespaces needs at least one pattern: a policy with no namespace is a mistake, and one for every namespace must say so (.*)", p.Name)
	}
	p.res = p.res[:0]
	for _, pat := range p.Namespaces {
		// Alone first: a pattern that doesn't compile by itself, such as one
		// with an unbalanced ")", could otherwise close the anchoring group
		// below and widen the allowlist.
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("policy %q: namespaces pattern %q: %w", p.Name, pat, err)
		}
		re, err := regexp.Compile(`^(?:` + pat + `)$`)
		if err != nil {
			return fmt.Errorf("policy %q: namespaces pattern %q: %w", p.Name, pat, err)
		}
		p.res = append(p.res, re)
	}
	p.ttl = DefaultPolicyTTL
	if p.TTL != "" {
		d, err := time.ParseDuration(p.TTL)
		if err != nil || d <= 0 {
			return fmt.Errorf("policy %q: ttl must be a positive duration", p.Name)
		}
		p.ttl = d
	}
	return nil
}
