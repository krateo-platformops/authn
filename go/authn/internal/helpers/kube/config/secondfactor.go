package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
)

// The ways a sign-in proved who the person is, the values of
// krateo.audit.authentication.methods (the audit library's closed set; a test
// in internal/auditlog pins them to it). Only the last three prove a second
// factor: a password, or a brokered provider that says nothing about a factor,
// does not.
const (
	MethodPassword             = "password"
	MethodOTP                  = "otp"
	MethodSecurityKey          = "security_key"
	MethodExternalIDP          = "external_idp"
	MethodExternalSecondFactor = "external_second_factor"
)

// Methods lists every method a mapping may name.
var Methods = []string{MethodPassword, MethodOTP, MethodSecurityKey, MethodExternalIDP, MethodExternalSecondFactor}

// provesSecondFactor says whether method is one that proves a second factor.
func provesSecondFactor(method string) bool {
	return method == MethodOTP || method == MethodSecurityKey || method == MethodExternalSecondFactor
}

// DefaultSecondFactorClaim is the claim an OIDCConfig's spec.secondFactor
// reads when it names none: the ID token's amr (RFC 8176).
const DefaultSecondFactorClaim = "amr"

// The bounds of an OIDCConfig's spec.secondFactor.methods (the CRD says the
// same): a value is 1 to MaxMethodValueLength characters, because a provider may
// send a URN (ADFS's http://schemas.microsoft.com/claims/multipleauthn), and
// the list holds at most MaxMethods entries.
const (
	MaxMethodValueLength = 256
	MaxMethods           = 16
)

// MethodMapping is one entry of an OIDCConfig's spec.secondFactor.methods:
// what the provider sends in the claim, and the method it stands for.
type MethodMapping struct {
	Value  string
	Method string
}

// SecondFactorMapping is an OIDCConfig's reading of the claim that says how a
// person signed in: which claim, and which of its values stand for which
// method (spec.secondFactor). The zero value, and nil, read nothing.
type SecondFactorMapping struct {
	claim  string
	values []MethodMapping
	// stepUpRecords: a step-up that proves nothing is granted and only
	// recorded (spec.secondFactor.stepUp: Record).
	stepUpRecords bool
}

// NewSecondFactorMapping validates a spec.secondFactor: a claim (empty reads
// DefaultSecondFactorClaim), 1 to MaxMethods entries, each value unique, 1 to
// MaxMethodValueLength characters without whitespace or control characters,
// each method one of Methods, and at least one entry whose method proves a
// second factor (otp, security_key, external_second_factor): a block that can
// never prove one would send every person round for a proof that can't come. The error never names a value from the provider
// (the values are the operator's own configuration, so it may name a position).
func NewSecondFactorMapping(claim string, methods []MethodMapping) (*SecondFactorMapping, error) {
	if claim == "" {
		claim = DefaultSecondFactorClaim
	}
	if strings.TrimSpace(claim) != claim || strings.IndexFunc(claim, unicode.IsControl) >= 0 {
		return nil, errors.New("spec.secondFactor.claim has whitespace at its start or end, or a control character")
	}
	if len(methods) == 0 || len(methods) > MaxMethods {
		return nil, fmt.Errorf("spec.secondFactor.methods must list 1 to %d entries", MaxMethods)
	}
	m := &SecondFactorMapping{claim: claim}
	seen := map[string]bool{}
	for i, e := range methods {
		switch {
		case e.Value == "" || len([]rune(e.Value)) > MaxMethodValueLength:
			return nil, fmt.Errorf("spec.secondFactor.methods entry %d: value must be 1 to %d characters", i+1, MaxMethodValueLength)
		case strings.IndexFunc(e.Value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
			return nil, fmt.Errorf("spec.secondFactor.methods entry %d: value has whitespace or a control character", i+1)
		case seen[e.Value]:
			return nil, fmt.Errorf("spec.secondFactor.methods entry %d: value is listed twice", i+1)
		case !slices.Contains(Methods, e.Method):
			return nil, fmt.Errorf("spec.secondFactor.methods entry %d: method is not one of %s", i+1, strings.Join(Methods, ", "))
		}
		seen[e.Value] = true
		m.values = append(m.values, e)
	}
	if !slices.ContainsFunc(m.values, func(e MethodMapping) bool { return provesSecondFactor(e.Method) }) {
		return nil, errors.New("spec.secondFactor.methods names no method that proves a second factor (otp, security_key or external_second_factor), so no sign-in could")
	}
	return m, nil
}

// SecondFactorFromSpec is NewSecondFactorMapping for an OIDCConfig's
// spec.secondFactor: nil, nil when it is unset (the OIDCConfig proves
// nothing). The CRD's schema says what this checks again, so a refusal here
// is an object that bypassed it.
func SecondFactorFromSpec(spec *oidcv1alpha1.OIDCSecondFactor) (*SecondFactorMapping, error) {
	if spec == nil {
		return nil, nil
	}
	methods := make([]MethodMapping, len(spec.Methods))
	for i, e := range spec.Methods {
		methods[i] = MethodMapping{Value: e.Value, Method: e.Method}
	}
	m, err := NewSecondFactorMapping(spec.Claim, methods)
	if err != nil {
		return nil, err
	}
	switch spec.StepUp {
	case "", oidcv1alpha1.SecondFactorStepUpRequire:
		// An object stored before the field existed requires the proof, as then.
	case oidcv1alpha1.SecondFactorStepUpRecord:
		m.stepUpRecords = true
	default:
		return nil, errors.New("spec.secondFactor.stepUp is neither Require nor Record")
	}
	return m, nil
}

// CanProve says whether the OIDCConfig has a mapping: a valid one always names
// a value that proves a second factor (NewSecondFactorMapping refuses one that
// doesn't), so only then can a sign-in through it satisfy
// secondFactor.requiredGroups.
func (m *SecondFactorMapping) CanProve() bool { return m != nil }

// SecondFactorProof is what one sign-in's validated token says about how the
// person signed in. The zero value is a sign-in that can't say anything (a
// basic, LDAP or OAuth login, an OIDCConfig without spec.secondFactor).
type SecondFactorProof struct {
	// stated is true when the OIDCConfig has a mapping, so the token's claim
	// was read and a missing proof is the person's to supply.
	stated bool
	// methods are the methods the claim's values stand for, each once, in the
	// mapping's order. Values the mapping doesn't list are ignored and never
	// kept.
	methods []string
	// stepUpRecords is the mapping's (spec.secondFactor.stepUp: Record).
	stepUpRecords bool
}

// Read reads the mapping's claim from claims, which the caller took from a
// validated token (an ID token, or on /delegate an access token whose
// signature verified). The claim is read as a set of strings: duplicates
// count once, order doesn't matter. A claim that is missing, null, a single
// string, or a list with anything but strings in it proves nothing: it is
// not an error, the sign-in is simply unproven. A nil mapping yields the
// zero proof.
func (m *SecondFactorMapping) Read(claims map[string]any) SecondFactorProof {
	if m == nil {
		return SecondFactorProof{}
	}
	p := SecondFactorProof{stated: true, stepUpRecords: m.stepUpRecords}
	list, ok := claims[m.claim].([]any)
	if !ok {
		return p
	}
	present := make(map[string]bool, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			// Not a list of strings: nothing in it is trusted.
			return p
		}
		present[s] = true
	}
	for _, e := range m.values {
		if present[e.Value] && !slices.Contains(p.methods, e.Method) {
			p.methods = append(p.methods, e.Method)
		}
	}
	return p
}

// Stated says whether the proof comes from an OIDCConfig with
// spec.secondFactor.
func (p SecondFactorProof) Stated() bool { return p.stated }

// Methods are the methods the sign-in's claim stood for, for the audit record
// (krateo.audit.authentication.methods): a copy, empty when the provider said
// nothing the mapping knows.
func (p SecondFactorProof) Methods() []string { return slices.Clone(p.methods) }

// Proven says whether the sign-in proved a second factor.
func (p SecondFactorProof) Proven() bool { return slices.ContainsFunc(p.methods, provesSecondFactor) }

// StepUpOnlyRecords says whether a step-up that proves nothing is granted all
// the same and only recorded (spec.secondFactor.stepUp: Record). It says nothing
// about secondFactor.requiredGroups, whose holders need the proof either way.
func (p SecondFactorProof) StepUpOnlyRecords() bool { return p.stepUpRecords }

// ValidateRequiredGroup says why e can't be an entry of
// secondFactor.requiredGroups: it is empty, has whitespace around it or a
// control character, is only "/", ends in "/", or starts with `system:` or
// `krateo:` (with or without one leading "/"), which no person's group list
// holds and authn's own markers use. The rest is compared verbatim.
func ValidateRequiredGroup(e string) error {
	switch {
	case e == "":
		return errors.New("is empty")
	case strings.TrimSpace(e) != e:
		return errors.New("has whitespace at its start or end")
	case strings.IndexFunc(e, unicode.IsControl) >= 0:
		return errors.New("has a control character")
	case e == "/":
		return errors.New(`is only "/", which names no group`)
	case strings.HasSuffix(e, "/"):
		return errors.New(`ends in "/": an entry covers the groups below it by itself`)
	}
	if u := Unslash(e); strings.HasPrefix(u, "system:") || strings.HasPrefix(u, "krateo:") {
		return errors.New("starts with system: or krateo:, which are authn's and Kubernetes' own")
	}
	return nil
}

// WithSecondFactor adds secondFactor.requiredGroups to the rule: the group
// names whose holders get a credential only when the sign-in proved a second
// factor. Each entry is verbatim, as groups.reserved's: "/admins" covers
// "/admins" and "/admins/x" (the groups below it, by whole segment), not
// "/admins2" and not "admins". An invalid entry (ValidateRequiredGroup) is an
// error that names its position, never its text: authn refuses to start with
// it.
func (n GroupNames) WithSecondFactor(required []string) (GroupNames, error) {
	n.secondFactor = nil
	for i, e := range required {
		if err := ValidateRequiredGroup(e); err != nil {
			return GroupNames{}, fmt.Errorf("secondFactor.requiredGroups entry %d: %w", i+1, err)
		}
		n.secondFactor = append(n.secondFactor, e)
	}
	return n, nil
}

// SecondFactorGroups says whether any group is listed.
func (n GroupNames) SecondFactorGroups() bool { return len(n.secondFactor) > 0 }

// needsSecondFactor says whether any of user's groups is in
// secondFactor.requiredGroups, or below one. authn's own markers never count.
func (n GroupNames) needsSecondFactor(user userinfo.Info) bool {
	for _, g := range user.GetGroups() {
		if userinfo.IsReserved(g) {
			continue
		}
		for _, e := range n.secondFactor {
			if g == e || strings.HasPrefix(g, e+"/") {
				return true
			}
		}
	}
	return false
}

// checkSecondFactor refuses a person in a listed group whose sign-in did not
// prove a second factor (authn#255). It is the one place the rule is decided,
// and runs on the final groups, after the group-name rules and the provider's
// allowedGroups and before the name guard, on every path that issues a
// credential from a sign-in, only once the password or token was verified:
//   - an OIDC sign-in whose OIDCConfig can state it (spec.secondFactor): 403
//     SecondFactorRequired, the person confirms once more;
//   - every other sign-in (basic, LDAP, OAuth, an OIDCConfig without
//     spec.secondFactor): 403 SignInMethodNotAllowed.
//
// A ServiceAccount mapping is a machine identity with no person's factor to
// prove: it is not a sign-in in this sense and is not checked. The answer
// names no group; the audit record lists them.
func (n GroupNames) checkSecondFactor(strategy storage.Strategy, user userinfo.Info, p SecondFactorProof) error {
	if len(n.secondFactor) == 0 || strategy == storage.StrategyServiceAccount || !n.needsSecondFactor(user) || p.Proven() {
		return nil
	}
	if p.stated {
		return refused(RefusalInsufficientAssurance, status.Refused(status.CauseSecondFactorRequired,
			errors.New("a second factor is required for this identity's groups and the sign-in did not prove one")))
	}
	return refused(RefusalSignInMethodNotAllowed, status.Refused(status.CauseSignInMethodNotAllowed,
		errors.New("this identity's groups require a second factor, which this sign-in method can't prove")))
}

// WithSecondFactorProof gives an issuance the proof of the sign-in it comes
// from: what the validated token said about how the person signed in. Without
// it the sign-in proves nothing.
func WithSecondFactorProof(p SecondFactorProof) IssueOption {
	return func(o *IssueOptions) { o.Proof = p }
}
