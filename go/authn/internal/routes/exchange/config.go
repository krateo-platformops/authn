package exchange

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/krateo-platformops/authn/internal/routes/pam"
)

const (
	// DefaultTTL and DefaultStepUpMaxAge apply to an entry that sets none.
	DefaultTTL          = 5 * time.Minute
	DefaultStepUpMaxAge = 5 * time.Minute
	// MaxDuration bounds both ttl and stepUpMaxAge of an entry.
	MaxDuration = 15 * time.Minute

	maxAudienceLen = 253
)

// ReservedAudiences are the audiences the exchange never issues, in config
// and per request: each is another route's own audience, whose token carries
// claims (pam_grant) this exchange never signs. This is the one list.
var ReservedAudiences = []string{pam.Audience}

// IsReserved reports whether aud is a reserved audience.
func IsReserved(aud string) bool {
	for _, r := range ReservedAudiences {
		if aud == r {
			return true
		}
	}
	return false
}

// Audience is one allow-list entry: an audience the exchange may issue for,
// how long its token lives at most, and how old the step-up's auth_time may be.
type Audience struct {
	Audience     string
	TTL          time.Duration
	StepUpMaxAge time.Duration
}

// Config is the allow-list. Empty serves no route.
type Config struct {
	Audiences []Audience
}

// Lookup returns the entry for aud.
func (c *Config) Lookup(aud string) (Audience, bool) {
	if c != nil {
		for _, a := range c.Audiences {
			if a.Audience == aud {
				return a, true
			}
		}
	}
	return Audience{}, false
}

type fileEntry struct {
	Audience     string  `json:"audience"`
	TTL          *string `json:"ttl"`
	StepUpMaxAge *string `json:"stepUpMaxAge"`
}

type fileConfig struct {
	Audiences []fileEntry `json:"audiences"`
}

// LoadConfig reads and validates the allow-list file. An empty path declares
// none.
func LoadConfig(path string) (*Config, error) {
	if path == "" {
		return &Config{}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the audience exchange file: %w", err)
	}
	return ParseConfig(b)
}

// ParseConfig validates an allow-list document. Unknown fields are refused,
// so a misspelt key doesn't silently loosen an entry.
func ParseConfig(b []byte) (*Config, error) {
	var f fileConfig
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("the audience exchange file: %w", err)
	}
	seen := map[string]bool{}
	var cfg Config
	for i, e := range f.Audiences {
		a, err := e.resolve()
		if err != nil {
			return nil, fmt.Errorf("audience exchange entry %d: %w", i, err)
		}
		if seen[a.Audience] {
			return nil, fmt.Errorf("audience exchange entry %d: the audience is declared twice", i)
		}
		seen[a.Audience] = true
		cfg.Audiences = append(cfg.Audiences, a)
	}
	return &cfg, nil
}

func (e fileEntry) resolve() (Audience, error) {
	a := Audience{Audience: e.Audience, TTL: DefaultTTL, StepUpMaxAge: DefaultStepUpMaxAge}
	switch {
	case a.Audience == "":
		return a, errors.New("audience is empty")
	case len(a.Audience) > maxAudienceLen:
		return a, fmt.Errorf("audience is longer than %d bytes", maxAudienceLen)
	case strings.IndexFunc(a.Audience, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return a, errors.New("audience has whitespace or a control character")
	case IsReserved(a.Audience):
		return a, errors.New("audience is reserved: it belongs to another route")
	}
	for _, d := range []struct {
		name string
		in   *string
		out  *time.Duration
	}{{"ttl", e.TTL, &a.TTL}, {"stepUpMaxAge", e.StepUpMaxAge, &a.StepUpMaxAge}} {
		if d.in == nil {
			continue
		}
		v, err := time.ParseDuration(*d.in)
		if err != nil {
			return a, fmt.Errorf("%s is not a Go duration", d.name)
		}
		if v <= 0 || v > MaxDuration {
			return a, fmt.Errorf("%s must be positive and at most %s", d.name, MaxDuration)
		}
		*d.out = v
	}
	return a, nil
}
