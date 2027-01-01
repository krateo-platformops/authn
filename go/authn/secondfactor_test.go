package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// authn refuses to start on a list that isn't a JSON array of strings or has
// an invalid entry, naming the entry's position and never its text; an empty
// or absent list is valid (the default) and turns the rule off.
//
// okf-feature: second-factor
func TestLoadSecondFactorGroups(t *testing.T) {
	for _, ok := range []string{"", "  ", "[]", `["/admins"]`, `["/admins","ops","Domain Admins","/a/b"]`} {
		n, err := loadSecondFactorGroups(kubeconfig.GroupNames{}, ok)
		require.NoError(t, err, ok)
		assert.Equal(t, ok != "" && ok != "  " && ok != "[]", n.SecondFactorGroups(), ok)
	}
	for name, bad := range map[string]string{
		"not json": `admins`, "an object": `{"a":1}`, "numbers": `[1]`, "null entry": `[null]`,
		"empty": `["/admins",""]`, "blank": `["/admins","  "]`, "padded": `["/admins"," ops"]`,
		"control": `["/admins","a\u0007b"]`, "lone slash": `["/admins","/"]`, "trailing slash": `["/admins","/ops/"]`,
		"system": `["/admins","system:masters"]`, "krateo": `["/admins","krateo:loa:2"]`, "slashed krateo": `["/admins","/krateo:x"]`,
	} {
		_, err := loadSecondFactorGroups(kubeconfig.GroupNames{}, bad)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), "masters", name)
	}
	_, err := loadSecondFactorGroups(kubeconfig.GroupNames{}, `["/admins","ops/"]`)
	assert.Contains(t, err.Error(), "entry 2")
	// The reserved-group rule stays when the list is added.
	reserved, err := kubeconfig.NewGroupNames([]string{"viewers"}, true)
	require.NoError(t, err)
	both, err := loadSecondFactorGroups(reserved, `["/admins"]`)
	require.NoError(t, err)
	assert.True(t, both.RequireFullPath())
	assert.True(t, both.SecondFactorGroups())
}

// The start-up warning: a list is set and no OIDCConfig can prove a second
// factor. It warns, never stops, and is quiet when one can.
func TestWarnIfNoSecondFactorProof(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	const list = "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs"
	run := func(t *testing.T, code int, items string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != list {
				t.Errorf("unexpected apiserver call: %s", r.URL.Path)
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","items":[` + items + `]}`))
		}))
		t.Cleanup(srv.Close)
		var out bytes.Buffer
		warnIfNoSecondFactorProof(t.Context(), &rest.Config{Host: srv.URL}, zerolog.New(&out))
		return out.String()
	}
	cfg := func(spec string) string {
		return `{"metadata":{"name":"kc","namespace":"krateo-system"},"spec":{"clientID":"c","redirectURI":"r"` + spec + `}}`
	}
	otp := `,"secondFactor":{"methods":[{"value":"otp","method":"otp"}]}`
	pwd := `,"secondFactor":{"methods":[{"value":"pwd","method":"password"},{"value":"b","method":"external_idp"}]}`
	bad := `,"secondFactor":{"methods":[{"value":"o tp","method":"otp"}]}`

	assert.Contains(t, run(t, 200, ""), "no OIDCConfig can prove a second factor", "none at all")
	assert.Contains(t, run(t, 200, cfg("")), "no OIDCConfig can prove", "one without the block")
	assert.Contains(t, run(t, 200, cfg(pwd)), "no OIDCConfig can prove", "a block that names no proving method is invalid")
	assert.Contains(t, run(t, 200, cfg(bad)), "no OIDCConfig can prove", "an invalid block proves nothing")
	assert.Empty(t, run(t, 200, cfg(otp)), "one can")
	assert.Empty(t, run(t, 200, cfg("")+","+cfg(otp)), "one of two can")
	out := run(t, 500, "")
	assert.Contains(t, out, "skipped", "a failed listing is no reason to stop")
	assert.NotContains(t, out, "no OIDCConfig can prove")
	var line map[string]any
	require.NoError(t, json.Unmarshal([]byte(run(t, 200, "")), &line))
	assert.Equal(t, "warn", line["level"])
}

// By default the chart renders nothing new: no key, so no roll, and no rule.
//
// okf-feature: second-factor
func TestChartSecondFactorDefaultsToNothing(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.NotContains(t, configMapData(t, out), "AUTHN_SECOND_FACTOR_REQUIRED_GROUPS")
	out, err = renderChartWith(t, []string{"--set-json", `secondFactor.requiredGroups=[]`})
	require.NoError(t, err, out)
	assert.NotContains(t, configMapData(t, out), "AUTHN_SECOND_FACTOR_REQUIRED_GROUPS")
}

// What the chart renders is what authn loads, entry for entry.
func TestChartSecondFactorRendersWhatAuthnLoads(t *testing.T) {
	out, err := renderChartWith(t, []string{"--set-json", `secondFactor.requiredGroups=["/admins","Domain Admins","a\"b"]`})
	require.NoError(t, err, out)
	data := configMapData(t, out)
	assert.Equal(t, `["/admins","Domain Admins","a\"b"]`, data["AUTHN_SECOND_FACTOR_REQUIRED_GROUPS"])
	n, err := loadSecondFactorGroups(kubeconfig.GroupNames{}, data["AUTHN_SECOND_FACTOR_REQUIRED_GROUPS"].(string))
	require.NoError(t, err)
	assert.True(t, n.SecondFactorGroups())
}

// The schema refuses what authn refuses to start with, and the rest passes.
func TestChartSecondFactorSchemaRefusesABadEntry(t *testing.T) {
	for name, entries := range map[string]string{
		"empty": `[""]`, "blank": `["  "]`, "leading space": `[" /admins"]`, "trailing space": `["/admins "]`,
		"control": `["a\u0007b"]`, "newline": `["a\n"]`, "lone slash": `["/"]`, "trailing slash": `["/admins/"]`,
		"system": `["system:masters"]`, "slashed system": `["/system:masters"]`, "krateo": `["krateo:loa:2"]`, "slashed krateo": `["/krateo:x"]`,
		"not a string": `[1]`, "a good one and a bad one": `["/admins",""]`,
	} {
		out, err := renderChartWith(t, []string{"--set-json", "secondFactor.requiredGroups=" + entries})
		require.Error(t, err, name)
		assert.Contains(t, out, "secondFactor", name)
		_, loadErr := loadSecondFactorGroups(kubeconfig.GroupNames{}, entries)
		assert.Error(t, loadErr, name)
	}
	for _, entries := range []string{`["/admins"]`, `["admins"]`, `["/a/b"]`, `["Domain Admins"]`, `["x:y/z"]`, `["a"]`, `["systemic"]`} {
		out, err := renderChartWith(t, []string{"--set-json", "secondFactor.requiredGroups=" + entries})
		require.NoError(t, err, out)
		_, loadErr := loadSecondFactorGroups(kubeconfig.GroupNames{}, entries)
		assert.NoError(t, loadErr, entries)
	}
	out, err := renderChartWith(t, []string{"--set-json", `secondFactor.other=1`})
	require.Error(t, err, out)
}

// The ConfigMap key is the chart's: env can't set it as well.
func TestChartSecondFactorRefusesTheEnvKey(t *testing.T) {
	out, err := renderChart(t, "env.AUTHN_SECOND_FACTOR_REQUIRED_GROUPS=x")
	require.Error(t, err)
	assert.Contains(t, out, "a ConfigMap can't hold the key twice")
}
