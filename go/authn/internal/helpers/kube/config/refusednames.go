package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/plumbing/usernames"
)

// RefusedNames is the operator's rule about which usernames are given to
// nobody new (the chart's usernames.refusedPrefixes and
// usernames.refusedParts). It applies to names nobody holds: whoever holds one
// keeps signing in, and a name reserved for an identity is held. The zero value
// refuses nothing.
type RefusedNames struct {
	prefixes, parts []string
}

// NewRefusedNames validates the entries (ValidateRefusedName) and returns the
// rule. An invalid entry is an error that names its position, never its text:
// authn refuses to start with it.
func NewRefusedNames(prefixes, parts []string) (RefusedNames, error) {
	for i, e := range prefixes {
		err := ValidateRefusedName(e)
		if err == nil && strings.HasPrefix(e, "-") {
			err = errors.New(`starts with "-", which no name does`)
		}
		if err != nil {
			return RefusedNames{}, fmt.Errorf("usernames.refusedPrefixes entry %d: %w", i+1, err)
		}
	}
	for i, e := range parts {
		if err := ValidateRefusedName(e); err != nil {
			return RefusedNames{}, fmt.Errorf("usernames.refusedParts entry %d: %w", i+1, err)
		}
	}
	return RefusedNames{prefixes: prefixes, parts: parts}, nil
}

// ValidateRefusedName says why e can't be an entry of either list: it is
// empty, or can never occur in a name's shortened form, which has at most
// storage.UsernameLabelMaxLen characters, all of them a-z, 0-9 or "-".
func ValidateRefusedName(e string) error {
	switch {
	case e == "":
		return errors.New("is empty")
	case len(e) > storage.UsernameLabelMaxLen:
		return fmt.Errorf("is longer than %d characters", storage.UsernameLabelMaxLen)
	case strings.Trim(e, "abcdefghijklmnopqrstuvwxyz0123456789-") != "":
		return errors.New(`has a character other than a-z, 0-9 and "-"`)
	}
	return nil
}

// Refuses reports whether username starts with a refused prefix or contains a
// refused part. It compares the name's shortened form (usernames.Bounded, the
// value of the label authn.krateo.io/username-label), which is what other
// components derive from a name: "team.a" is "team-a--<hash>" there, and a
// long name is cut. The entries are compared as they are: "team-" is no name
// itself, and shortening it would turn it into another string.
func (n RefusedNames) Refuses(username string) bool {
	if len(n.prefixes) == 0 && len(n.parts) == 0 {
		return false
	}
	label := usernames.Bounded(username, storage.UsernameLabelMaxLen)
	for _, p := range n.prefixes {
		if strings.HasPrefix(label, p) {
			return true
		}
	}
	for _, p := range n.parts {
		if strings.Contains(label, p) {
			return true
		}
	}
	return false
}
