package config_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keycloakMapping is the mapping a Keycloak realm needs: the amr values it
// sends and what they stand for.
func keycloakMapping(t *testing.T) *kubeconfig.SecondFactorMapping {
	t.Helper()
	m, err := kubeconfig.NewSecondFactorMapping("", []kubeconfig.MethodMapping{
		{Value: "pwd", Method: "password"},
		{Value: "otp", Method: "otp"},
		{Value: "pop", Method: "security_key"},
		{Value: "brokered", Method: "external_idp"},
		{Value: "brokered-mfa", Method: "external_second_factor"},
	})
	require.NoError(t, err)
	return m
}

// seventeen is 17 valid entries (the first proves one).
func seventeen() []kubeconfig.MethodMapping {
	out := []kubeconfig.MethodMapping{{Value: "v0", Method: "otp"}}
	for i := 1; i < 17; i++ {
		out = append(out, kubeconfig.MethodMapping{Value: fmt.Sprintf("v%d", i), Method: "password"})
	}
	return out
}

func amr(values ...any) map[string]any { return map[string]any{"amr": values} }

func requiring(t *testing.T, groups ...string) kubeconfig.GroupNames {
	t.Helper()
	n, err := kubeconfig.GroupNames{}.WithSecondFactor(groups)
	require.NoError(t, err)
	return n
}

func requireSecondFactor(t *testing.T, err error, refusal kubeconfig.Refusal, cause status.CauseType) {
	t.Helper()
	require.Error(t, err)
	assert.Equal(t, refusal, kubeconfig.RefusalOf(err), "%v", err)
	st := status.FromError(err)
	assert.Equal(t, http.StatusForbidden, st.Code)
	require.NotEmpty(t, st.Details.Causes)
	assert.Equal(t, cause, st.Details.Causes[0].Type)
	assert.NotContains(t, err.Error(), "admins", "the refusal names no group")
}

// What a token's claim proves, one case each: no factor, a one-time code, a
// security key, a brokered provider's factor, and everything that is not a
// proof.
func TestSecondFactorProofReadsTheClaimAsASet(t *testing.T) {
	m := keycloakMapping(t)
	for _, tc := range []struct {
		name    string
		claims  map[string]any
		proven  bool
		methods []string
	}{
		{"no factor, only the password", amr("pwd"), false, []string{"password"}},
		{"a one-time code", amr("pwd", "otp"), true, []string{"password", "otp"}},
		{"a security key", amr("pwd", "pop"), true, []string{"password", "security_key"}},
		{"a brokered provider says nothing about a factor", amr("brokered"), false, []string{"external_idp"}},
		{"a brokered provider's factor", amr("brokered", "brokered-mfa"), true, []string{"external_idp", "external_second_factor"}},
		{"a value twice (a step-up can list one twice)", amr("pwd", "otp", "otp", "pwd"), true, []string{"password", "otp"}},
		{"the order doesn't matter", amr("otp", "pwd"), true, []string{"password", "otp"}},
		{"unknown values are ignored and never kept", amr("pwd", "mfa", "hwk", "otp"), true, []string{"password", "otp"}},
		{"only unknown values", amr("mfa", "hwk"), false, nil},
		{"an empty list (after the methods' maximum age)", amr(), false, nil},
		{"the claim is missing", map[string]any{"sub": "x"}, false, nil},
		{"the claim is null", map[string]any{"amr": nil}, false, nil},
		{"one string instead of a list", map[string]any{"amr": "otp"}, false, nil},
		{"a list holding a non-string", amr("pwd", 1, "otp"), false, nil},
		{"a list of lists", amr([]any{"otp"}), false, nil},
		{"an object", map[string]any{"amr": map[string]any{"otp": true}}, false, nil},
		{"another claim's name", map[string]any{"acr": []any{"otp"}}, false, nil},
		{"a case that doesn't match", amr("OTP"), false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := m.Read(tc.claims)
			assert.True(t, p.Stated())
			assert.Equal(t, tc.proven, p.Proven())
			assert.Equal(t, tc.methods, p.Methods())
		})
	}
	t.Run("no mapping proves nothing and states nothing", func(t *testing.T) {
		var none *kubeconfig.SecondFactorMapping
		p := none.Read(amr("pwd", "otp"))
		assert.False(t, p.Stated())
		assert.False(t, p.Proven())
		assert.Empty(t, p.Methods())
	})
	t.Run("another claim's name", func(t *testing.T) {
		other, err := kubeconfig.NewSecondFactorMapping("auth_methods", []kubeconfig.MethodMapping{{Value: "totp", Method: "otp"}})
		require.NoError(t, err)
		assert.True(t, other.Read(map[string]any{"auth_methods": []any{"totp"}}).Proven())
		assert.False(t, other.Read(amr("totp")).Proven(), "the default claim is not read")
	})
	t.Run("two values for one method are one method", func(t *testing.T) {
		two, err := kubeconfig.NewSecondFactorMapping("", []kubeconfig.MethodMapping{{Value: "otp", Method: "otp"}, {Value: "totp", Method: "otp"}})
		require.NoError(t, err)
		assert.Equal(t, []string{"otp"}, two.Read(amr("otp", "totp")).Methods())
	})
}

func TestSecondFactorMappingValidation(t *testing.T) {
	ok := []kubeconfig.MethodMapping{{Value: "otp", Method: "otp"}}
	for name, tc := range map[string]struct {
		claim   string
		methods []kubeconfig.MethodMapping
	}{
		"none":                   {methods: nil},
		"an empty value":         {methods: []kubeconfig.MethodMapping{{Value: "", Method: "otp"}}},
		"a value with a space":   {methods: []kubeconfig.MethodMapping{{Value: "o tp", Method: "otp"}}},
		"a value with a tab":     {methods: []kubeconfig.MethodMapping{{Value: "o\ttp", Method: "otp"}}},
		"a control character":    {methods: []kubeconfig.MethodMapping{{Value: "o\x07", Method: "otp"}}},
		"a value of 257":         {methods: []kubeconfig.MethodMapping{{Value: strings.Repeat("a", 257), Method: "otp"}}},
		"17 entries":             {methods: seventeen()},
		"only a password":        {methods: []kubeconfig.MethodMapping{{Value: "pwd", Method: "password"}}},
		"no proving method":      {methods: []kubeconfig.MethodMapping{{Value: "pwd", Method: "password"}, {Value: "b", Method: "external_idp"}}},
		"a value twice":          {methods: []kubeconfig.MethodMapping{{Value: "otp", Method: "otp"}, {Value: "otp", Method: "password"}}},
		"an unknown method":      {methods: []kubeconfig.MethodMapping{{Value: "otp", Method: "hardware_key"}}},
		"an empty method":        {methods: []kubeconfig.MethodMapping{{Value: "otp"}}},
		"a claim with a space":   {claim: " amr", methods: ok},
		"a claim with a newline": {claim: "amr\n", methods: ok},
	} {
		_, err := kubeconfig.NewSecondFactorMapping(tc.claim, tc.methods)
		assert.Error(t, err, name)
	}
	_, err := kubeconfig.NewSecondFactorMapping("", []kubeconfig.MethodMapping{{Value: "ok", Method: "otp"}, {Value: "bad value", Method: "otp"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "entry 2")
	assert.NotContains(t, err.Error(), "bad value", "an error names a position, not a value")
	// 256 characters and a URN (ADFS sends one) are accepted, as are 16 entries.
	_, err = kubeconfig.NewSecondFactorMapping("", []kubeconfig.MethodMapping{{Value: strings.Repeat("a", 256), Method: "otp"}})
	assert.NoError(t, err)
	_, err = kubeconfig.NewSecondFactorMapping("", []kubeconfig.MethodMapping{
		{Value: "http://schemas.microsoft.com/claims/multipleauthn", Method: "external_second_factor"}})
	assert.NoError(t, err)
	_, err = kubeconfig.NewSecondFactorMapping("", seventeen()[:16])
	assert.NoError(t, err)
	_, err = kubeconfig.NewSecondFactorMapping("", []kubeconfig.MethodMapping{{Value: "pwd", Method: "password"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "proves a second factor", "a block that can never prove one is invalid")

	t.Run("can it prove", func(t *testing.T) {
		assert.True(t, keycloakMapping(t).CanProve())
		var none *kubeconfig.SecondFactorMapping
		assert.False(t, none.CanProve())
	})
}

func TestRequiredGroupEntries(t *testing.T) {
	for _, good := range []string{"/admins", "admins", "/a/b", "Domain Admins", "kubeadm:x", "x:y", "systemic", "/krateo"} {
		_, err := kubeconfig.GroupNames{}.WithSecondFactor([]string{good})
		assert.NoError(t, err, good)
	}
	for name, bad := range map[string]string{
		"empty": "", "blank": "  ", "leading space": " /admins", "trailing space": "/admins ", "control": "a\x07b",
		"newline": "a\n", "lone slash": "/", "trailing slash": "/admins/", "system": "system:masters",
		"a slashed system": "/system:masters", "krateo": "krateo:loa:2", "a slashed krateo": "/krateo:loa:2",
	} {
		_, err := kubeconfig.GroupNames{}.WithSecondFactor([]string{"/ok", bad})
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "entry 2", name)
		if len(bad) > 2 && strings.TrimSpace(bad) == bad && !strings.ContainsAny(bad, "\x07\n") {
			assert.NotContains(t, err.Error(), bad, "an error names a position, not an entry: "+name)
		}
	}
	n, err := kubeconfig.GroupNames{}.WithSecondFactor(nil)
	require.NoError(t, err)
	assert.False(t, n.SecondFactorGroups())
	n, err = n.WithSecondFactor([]string{"/admins"})
	require.NoError(t, err)
	assert.True(t, n.SecondFactorGroups())
	n, err = n.WithSecondFactor(nil)
	require.NoError(t, err)
	assert.False(t, n.SecondFactorGroups(), "setting the list replaces it")
}

// An entry covers its own group and the groups below it by whole segment,
// verbatim: not a longer name, not the bare form of a full-path group.
func TestSecondFactorListedGroupMatching(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	n := requiring(t, "/admins", "ops")
	for _, tc := range []struct {
		groups []string
		listed bool
	}{
		{[]string{"/admins"}, true},
		{[]string{"devs", "/admins"}, true},
		{[]string{"/admins/x"}, true},
		{[]string{"/admins/x/y"}, true},
		{[]string{"/admins2"}, false},
		{[]string{"/adminsx/y"}, false},
		{[]string{"admins"}, false},
		{[]string{"/team/admins"}, false},
		{[]string{"/Admins"}, false},
		{[]string{"ops"}, true},
		{[]string{"ops/x"}, true},
		{[]string{"/ops"}, false},
		{[]string{"devs"}, false},
		{nil, false},
	} {
		gen := realgen.NewWith(t, n)
		_, err := gen.Generate(storage.StrategyBasic, person("alice", tc.groups...))
		if tc.listed {
			requireSecondFactor(t, err, kubeconfig.RefusalSignInMethodNotAllowed, status.CauseSignInMethodNotAllowed)
			assert.Zero(t, gen.CSRs(), "no certificate was minted: %v", tc.groups)
			assert.Empty(t, gen.Stored())
			continue
		}
		require.NoError(t, err, "%v", tc.groups)
	}
}

// Every sign-in method: a listed person without a proof is refused, and the
// answer says whether the provider could have proven one.
func TestSecondFactorOnEverySignInMethod(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	n := requiring(t, "/admins")
	m := keycloakMapping(t)
	listed := person("alice", "/admins", "/devs")
	ordinary := person("bob", "/devs")

	t.Run("built-in, LDAP and OAuth can't prove one", func(t *testing.T) {
		for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth} {
			gen := realgen.NewWith(t, n)
			_, err := gen.Generate(strategy, listed)
			requireSecondFactor(t, err, kubeconfig.RefusalSignInMethodNotAllowed, status.CauseSignInMethodNotAllowed)
			assert.Zero(t, gen.CSRs(), string(strategy))
			assert.Empty(t, gen.Stored(), string(strategy))
			// Even a proof handed to them proves nothing a method can't state:
			// an unstated proof (the zero value) is all those routes hold.
			_, err = realgen.NewWith(t, n).Generate(strategy, ordinary)
			require.NoError(t, err, "control: an unlisted person signs in by "+string(strategy))
		}
	})
	t.Run("an OIDCConfig without spec.secondFactor proves nothing", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		var none *kubeconfig.SecondFactorMapping
		_, err := gen.Generate(storage.StrategyOIDC, listed, kubeconfig.WithSecondFactorProof(none.Read(amr("pwd", "otp"))))
		requireSecondFactor(t, err, kubeconfig.RefusalSignInMethodNotAllowed, status.CauseSignInMethodNotAllowed)
		assert.Zero(t, gen.CSRs())
	})
	t.Run("an OIDC sign-in whose provider could prove one and didn't", func(t *testing.T) {
		for name, claims := range map[string]map[string]any{
			"password only": amr("pwd"), "no claim": {}, "a string": {"amr": "otp"}, "unknown": amr("mfa"),
			"a brokered provider without a factor": amr("brokered"),
		} {
			gen := realgen.NewWith(t, n)
			issued, err := gen.Generate(storage.StrategyOIDC, listed, kubeconfig.WithSecondFactorProof(m.Read(claims)))
			requireSecondFactor(t, err, kubeconfig.RefusalInsufficientAssurance, status.CauseSecondFactorRequired)
			assert.Zero(t, gen.CSRs(), name)
			assert.Empty(t, gen.Stored(), name)
			assert.NotEmpty(t, issued.Claim, "the record says whose sign-in it was")
		}
	})
	t.Run("an OIDC sign-in that proved one", func(t *testing.T) {
		for name, claims := range map[string]map[string]any{
			"a one-time code": amr("pwd", "otp"), "a security key": amr("pwd", "pop"), "a brokered factor": amr("brokered-mfa"),
		} {
			gen := realgen.NewWith(t, n)
			issued, err := gen.Generate(storage.StrategyOIDC, listed, kubeconfig.WithSecondFactorProof(m.Read(claims)))
			require.NoError(t, err, name)
			assert.Equal(t, 1, gen.CSRs(), name)
			assert.NotEmpty(t, issued.Methods, "the record carries the methods")
			assert.Equal(t, m.Read(claims).Methods(), issued.Methods)
		}
	})
	t.Run("an unlisted person needs no proof", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		issued, err := gen.Generate(storage.StrategyOIDC, ordinary, kubeconfig.WithSecondFactorProof(m.Read(amr("pwd"))))
		require.NoError(t, err)
		assert.Equal(t, []string{"password"}, issued.Methods)
	})
	t.Run("no list, no rule", func(t *testing.T) {
		gen := realgen.NewWith(t, kubeconfig.GroupNames{})
		_, err := gen.Generate(storage.StrategyBasic, listed)
		require.NoError(t, err)
	})
	t.Run("a ServiceAccount mapping is a machine, not a sign-in", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		_, err := gen.Generate(storage.StrategyServiceAccount, listed)
		require.NoError(t, err)
	})
}

// The one place decides in one order: the group-name rules, then the
// provider's allowedGroups, then the second factor, then the name guard.
func TestSecondFactorOrder(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	reserved, err := kubeconfig.NewGroupNames([]string{"/admins/root"}, false)
	require.NoError(t, err)
	n, err := reserved.WithSecondFactor([]string{"/admins"})
	require.NoError(t, err)
	m := keycloakMapping(t)
	unproven := kubeconfig.WithSecondFactorProof(m.Read(amr("pwd")))
	notAllowed := kubeconfig.Admit(func(userinfo.Info) error {
		return kubeconfig.Refused(kubeconfig.RefusalGroupNotAllowed, status.Refused("GroupNotAllowed", assert.AnError))
	})

	t.Run("a reserved group name comes first", func(t *testing.T) {
		_, err := realgen.NewWith(t, n).Generate(storage.StrategyOIDC, person("alice", "/admins/root"), unproven)
		assert.Equal(t, kubeconfig.RefusalReservedGroup, kubeconfig.RefusalOf(err))
	})
	t.Run("then allowedGroups", func(t *testing.T) {
		_, err := realgen.NewWith(t, n).Generate(storage.StrategyOIDC, person("alice", "/admins"), notAllowed, unproven)
		assert.Equal(t, kubeconfig.RefusalGroupNotAllowed, kubeconfig.RefusalOf(err))
	})
	t.Run("then the second factor", func(t *testing.T) {
		_, err := realgen.NewWith(t, n).Generate(storage.StrategyOIDC, person("alice", "/admins"), unproven)
		assert.Equal(t, kubeconfig.RefusalInsufficientAssurance, kubeconfig.RefusalOf(err))
	})
	t.Run("before the name guard", func(t *testing.T) {
		// No username: the guard would refuse it as name_missing.
		_, err := realgen.NewWith(t, n).Generate(storage.StrategyOIDC, person("", "/admins"), unproven)
		assert.Equal(t, kubeconfig.RefusalInsufficientAssurance, kubeconfig.RefusalOf(err))
		_, err = realgen.NewWith(t, n).Generate(storage.StrategyOIDC, person("", "/admins"), kubeconfig.WithSecondFactorProof(m.Read(amr("pwd", "otp"))))
		assert.Equal(t, kubeconfig.RefusalNameMissing, kubeconfig.RefusalOf(err), "control: proven, the guard speaks")
	})
}

func TestSecondFactorOnStepUpAndExchange(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	n := requiring(t, "/admins")
	m := keycloakMapping(t)
	listed := person("alice", "/admins")

	t.Run("step-up", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		up := userinfo.NewStepUpUser(listed, 2)
		_, err := gen.GenerateStepUp(storage.StrategyOIDC, up, 15*time.Minute, kubeconfig.WithSecondFactorProof(m.Read(amr("pwd"))))
		requireSecondFactor(t, err, kubeconfig.RefusalInsufficientAssurance, status.CauseSecondFactorRequired)
		assert.Zero(t, gen.CSRs())
		issued, err := gen.GenerateStepUp(storage.StrategyOIDC, up, 15*time.Minute, kubeconfig.WithSecondFactorProof(m.Read(amr("pwd", "otp"))))
		require.NoError(t, err)
		assert.Equal(t, []string{"password", "otp"}, issued.Methods)
		// The step-up's own marker is never a listed group.
		_, err = realgen.NewWith(t, n).GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("bob", "devs"), 2), 15*time.Minute)
		require.NoError(t, err)
	})
	t.Run("an identity provider's token on /delegate", func(t *testing.T) {
		// Nothing proven: refused before the name is looked at.
		_, err := kubeconfig.VouchForExchange(t.Context(), nil, storage.Naming{}, n, zerolog.Nop(), storage.StrategyOIDC, listed,
			kubeconfig.WithSecondFactorProof(m.Read(amr("pwd"))))
		requireSecondFactor(t, err, kubeconfig.RefusalInsufficientAssurance, status.CauseSecondFactorRequired)
		_, err = kubeconfig.VouchForExchange(t.Context(), nil, storage.Naming{}, n, zerolog.Nop(), storage.StrategyOIDC, listed)
		requireSecondFactor(t, err, kubeconfig.RefusalSignInMethodNotAllowed, status.CauseSignInMethodNotAllowed)
		// Proven: the second factor lets it through, and the next check (here
		// the name lookup the test leaves out) speaks instead.
		_, err = kubeconfig.VouchForExchange(t.Context(), nil, storage.Naming{}, n, zerolog.Nop(), storage.StrategyOIDC, listed,
			kubeconfig.WithSecondFactorProof(m.Read(amr("pwd", "otp"))))
		require.Error(t, err)
		assert.Empty(t, kubeconfig.RefusalOf(err), "not a second-factor refusal: %v", err)
	})
	t.Run("authn's own token is not checked again", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		_, err := gen.GenerateDelegated(storage.StrategyOIDC, userinfo.NewDelegatedUser(listed), "dispatcher", "c", time.Minute)
		require.NoError(t, err)
	})
}
