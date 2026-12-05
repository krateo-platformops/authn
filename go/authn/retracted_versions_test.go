package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// chartNameFromYAML returns the `name:` of a Chart.yaml. A chart's published name is that field, not
// the name of the directory holding it, so the directory is never consulted.
func chartNameFromYAML(raw []byte) (string, error) {
	var c struct {
		Name string `json:"name"`
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return "", fmt.Errorf("unparseable Chart.yaml: %w", err)
	}
	if strings.TrimSpace(c.Name) == "" {
		return "", fmt.Errorf("Chart.yaml has no name")
	}
	return c.Name, nil
}

// publishedCharts is the set of charts a release tag publishes: the shared release-oci workflow
// (referenced by .github/workflows/release-oci.yaml) publishes every first-class chart it finds, i.e.
// every helm/*/Chart.yaml here, under the `name:` that file declares.
func publishedCharts(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "helm", "*", "Chart.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no helm/*/Chart.yaml found (%v)", err)
	}
	out := map[string]bool{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		name, err := chartNameFromYAML(raw)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out[name] = true
	}
	return out
}

// Rule names. Each rule is one kind of message validateRetracted can emit. disabledRules lets tests
// switch one off to prove the tests notice (mutation control); production code never sets it. The
// unparseable-document check is not a rule: nothing can be validated without a parsed document.
const (
	ruleAbsent       = "absent"        // the retracted key is missing or null
	ruleBoth         = "both"          // version and versions together
	ruleNeither      = "neither"       // neither version nor versions
	ruleNoCharts     = "no-charts"     // an entry names no chart
	ruleUnknownChart = "unknown-chart" // a chart this repo does not publish
	ruleBlankVersion = "blank-version" // a blank version or versions element
	ruleVersionShape = "version-shape" // a version that is not bare X.Y.Z
	ruleNoUse        = "no-use"        // use is blank
	ruleUseShape     = "use-shape"     // use is not bare X.Y.Z
	ruleUseRetracted = "use-retracted" // use equals a version that is retracted
	ruleDuplicate    = "duplicate"     // the same (chart, version) twice
	ruleNoReason     = "no-reason"     // reason is blank
)

var allRules = []string{ruleAbsent, ruleBoth, ruleNeither, ruleNoCharts, ruleUnknownChart,
	ruleBlankVersion, ruleVersionShape, ruleNoUse, ruleUseShape, ruleUseRetracted, ruleDuplicate, ruleNoReason}

// disabledRules and forceReject are set only by tests (mutation controls).
var (
	disabledRules = map[string]bool{}
	forceReject   bool
)

// authn tags are bare X.Y.Z with no leading v (0.61.0, 0.62.0); that is the shape a pin uses.
var versionShape = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// shapeMessage explains a value that is not X.Y.Z. sigs.k8s.io/yaml turns an unquoted number or bool
// into a string without error, so such a value gets the quoting hint; anything else (v0.1.0, 1.2.3-rc1)
// is a plain tag-format mistake, and quoting would not help.
func shapeMessage(i int, label, v string) string {
	kind := ""
	if _, err := strconv.ParseFloat(v, 64); err == nil {
		kind = "number"
	} else if v == "true" || v == "false" {
		kind = "bool"
	}
	if kind != "" {
		return fmt.Sprintf(`entry %d: %s %q is not a release version X.Y.Z; YAML read it as a %s, so write it quoted, e.g. "0.1.0"`, i, label, v, kind)
	}
	return fmt.Sprintf("entry %d: %s %q is not a release version X.Y.Z (bare, no leading v, no suffix)", i, label, v)
}

type retractedEntry struct {
	Version  string   `json:"version"`
	Versions []string `json:"versions"`
	Charts   []string `json:"charts"`
	Use      string   `json:"use"`
	Reason   string   `json:"reason"`
}

// versionRef is one retracted version of an entry, labelled by where it was written.
type versionRef struct{ label, value string }

func (e retractedEntry) refs() []versionRef {
	var out []versionRef
	if e.Version != "" {
		out = append(out, versionRef{"version", e.Version})
	}
	for k, v := range e.Versions {
		out = append(out, versionRef{fmt.Sprintf("versions[%d]", k), v})
	}
	return out
}

// validateRetracted returns one message per violation of the shape installer's retraction gate reads.
func validateRetracted(raw []byte, published map[string]bool) []string {
	on := func(rule string) bool { return !disabledRules[rule] }
	var doc struct {
		Retracted *[]retractedEntry `json:"retracted"`
	}
	if err := yaml.UnmarshalStrict(raw, &doc); err != nil {
		return []string{fmt.Sprintf("unparseable: %v", err)}
	}
	if doc.Retracted == nil {
		if !on(ruleAbsent) {
			return nil
		}
		return []string{"the retracted key is absent or null; an empty list must be written as `retracted: []`"}
	}
	entries := *doc.Retracted
	var errs []string
	add := func(rule, format string, a ...any) {
		if on(rule) {
			errs = append(errs, fmt.Sprintf(format, a...))
		}
	}
	if forceReject {
		errs = append(errs, "forced rejection (test control)")
	}
	type pair struct{ chart, version string }
	seen := map[pair]int{}
	for i, e := range entries {
		switch {
		case e.Version != "" && len(e.Versions) > 0:
			add(ruleBoth, "entry %d: version and versions are both set; use only one", i)
		case e.Version == "" && len(e.Versions) == 0:
			add(ruleNeither, "entry %d: neither version nor a non-empty versions list is set", i)
		}
		refs := e.refs()
		for _, r := range refs {
			switch {
			case strings.TrimSpace(r.value) == "":
				add(ruleBlankVersion, "entry %d: %s is blank", i, r.label)
			case !versionShape.MatchString(r.value):
				add(ruleVersionShape, "%s", shapeMessage(i, r.label, r.value))
			}
		}
		if len(e.Charts) == 0 {
			add(ruleNoCharts, "entry %d: names no chart", i)
		}
		for _, c := range e.Charts {
			if !published[c] {
				add(ruleUnknownChart, "entry %d: chart %q is not published by this repo", i, c)
			}
		}
		switch {
		case strings.TrimSpace(e.Use) == "":
			add(ruleNoUse, "entry %d: no use", i)
		case !versionShape.MatchString(e.Use):
			add(ruleUseShape, "%s", shapeMessage(i, "use", e.Use))
		default:
			for _, r := range refs {
				if r.value == e.Use {
					add(ruleUseRetracted, "entry %d: use %q is a version this entry retracts", i, e.Use)
				}
			}
			for j, o := range entries {
				if j == i {
					continue
				}
				for _, c := range e.Charts {
					if !contains(o.Charts, c) {
						continue
					}
					for _, r := range o.refs() {
						if r.value == e.Use {
							add(ruleUseRetracted, "entry %d: use %q is retracted for chart %q by entry %d", i, e.Use, c, j)
						}
					}
				}
			}
		}
		for _, c := range e.Charts {
			for _, r := range refs {
				if strings.TrimSpace(r.value) == "" {
					continue
				}
				p := pair{c, r.value}
				if first, ok := seen[p]; ok {
					if first == i {
						add(ruleDuplicate, "entry %d: chart %q version %q is listed twice", i, c, r.value)
					} else {
						add(ruleDuplicate, "entry %d: chart %q version %q is already retracted by entry %d", i, c, r.value, first)
					}
					continue
				}
				seen[p] = i
			}
		}
		// reason: only checked as non-blank. What it must SAY (what was measured, what was inferred,
		// per this file's header) is prose, and no code can enforce that; review does.
		//
		// A retraction withdraws the version, not the change. If the retracted behaviour is also in
		// later versions, those must be retracted too, or `use` must point past them. No code can
		// check this, so the person writing the entry must.
		if strings.TrimSpace(e.Reason) == "" {
			add(ruleNoReason, "entry %d: no reason", i)
		}
	}
	return errs
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// installer's CI reads retracted-versions.yaml per publisher; an absent file is "no information", an
// empty list is "nothing retracted". The file must stay parseable in the shape its reader accepts.
func TestRetractedVersionsFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "retracted-versions.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range validateRetracted(raw, publishedCharts(t)) {
		t.Error(e)
	}
}

func TestRetractedChartNameFromYAML(t *testing.T) {
	if n, err := chartNameFromYAML([]byte("apiVersion: v2\nname: authn-crds\nversion: 1.0.0\n")); err != nil || n != "authn-crds" {
		t.Fatalf("got %q, %v", n, err)
	}
	for _, bad := range []string{"apiVersion: v2\nversion: 1.0.0\n", "name: \"\"\n", "name: ' '\n", "name: [a\n"} {
		if n, err := chartNameFromYAML([]byte(bad)); err == nil {
			t.Errorf("%q: want an error, got name %q", bad, n)
		}
	}
	// the repo's own charts resolve, by name (not directory)
	got := publishedCharts(t)
	if !got["authn"] || !got["authn-crds"] || len(got) != 2 {
		t.Errorf("publishedCharts = %v", got)
	}
}

const retractGood = `
retracted:
  - version: 0.1.0
    charts: [authn]
    use: 0.1.1
    reason: measured
`

type retractCase struct {
	name string
	rule string // the rule this case exercises; empty for an accepted file
	yaml string
	want []string // exact full list of messages; nil means accepted
}

func retractCases() []retractCase {
	r := strings.Replace
	two := retractGood + `  - version: 0.2.0
    charts: [authn]
    use: 0.2.1
    reason: measured
`
	return []retractCase{
		{"empty list", "", "retracted: []\n", nil},
		{"single entry", "", retractGood, nil},
		{"multi-version entry", "", r(retractGood, "version: 0.1.0", "versions: [0.1.0, 0.1.2]", 1) /* use 0.1.1 sits between */, nil},
		{"two charts one entry", "", r(retractGood, "[authn]", "[authn, authn-crds]", 1), nil},
		{"two entries distinct", "", two, nil},
		{"same version other chart", "", two + "  - version: 0.1.0\n    charts: [authn-crds]\n    use: 0.1.1\n    reason: measured\n", nil},

		{"key absent", ruleAbsent, "# nothing\n", []string{"the retracted key is absent or null; an empty list must be written as `retracted: []`"}},
		{"key null", ruleAbsent, "retracted:\n", []string{"the retracted key is absent or null; an empty list must be written as `retracted: []`"}},
		{"not a list", "", "retracted: {}\n", []string{"unparseable: error unmarshaling JSON: while decoding JSON: json: cannot unmarshal object into Go struct field .retracted of type []main.retractedEntry"}},
		{"unknown field", "", r(retractGood, "reason: measured", "reason: measured\n    why: x", 1), []string{`unparseable: error unmarshaling JSON: while decoding JSON: json: unknown field "why"`}},
		{"float version", ruleVersionShape, r(retractGood, "version: 0.1.0", "version: 0.1", 1), []string{`entry 0: version "0.1" is not a release version X.Y.Z; YAML read it as a number, so write it quoted, e.g. "0.1.0"`}},
		{"float use", ruleUseShape, r(retractGood, "use: 0.1.1", "use: 0.2", 1), []string{`entry 0: use "0.2" is not a release version X.Y.Z; YAML read it as a number, so write it quoted, e.g. "0.1.0"`}},
		{"float in versions", ruleVersionShape, r(retractGood, "version: 0.1.0", "versions: [0.1.0, 1.5]", 1), []string{`entry 0: versions[1] "1.5" is not a release version X.Y.Z; YAML read it as a number, so write it quoted, e.g. "0.1.0"`}},
		{"bool use", ruleUseShape, r(retractGood, "use: 0.1.1", "use: false", 1), []string{`entry 0: use "false" is not a release version X.Y.Z; YAML read it as a bool, so write it quoted, e.g. "0.1.0"`}},
		{"bool version", ruleVersionShape, r(retractGood, "version: 0.1.0", "version: true", 1), []string{`entry 0: version "true" is not a release version X.Y.Z; YAML read it as a bool, so write it quoted, e.g. "0.1.0"`}},

		{"version and versions", ruleBoth, r(retractGood, "    charts", "    versions: [0.1.2]\n    charts", 1), []string{"entry 0: version and versions are both set; use only one"}},
		{"neither", ruleNeither, r(retractGood, "  - version: 0.1.0\n    charts", "  - charts", 1), []string{"entry 0: neither version nor a non-empty versions list is set"}},
		{"empty versions", ruleNeither, r(retractGood, "version: 0.1.0", "versions: []", 1), []string{"entry 0: neither version nor a non-empty versions list is set"}},

		{"no charts", ruleNoCharts, r(retractGood, "[authn]", "[]", 1), []string{"entry 0: names no chart"}},
		{"unknown chart", ruleUnknownChart, r(retractGood, "[authn]", "[authn, frontend]", 1), []string{`entry 0: chart "frontend" is not published by this repo`}},

		{"blank element", ruleBlankVersion, r(retractGood, "version: 0.1.0", `versions: ["0.1.0", ""]`, 1), []string{"entry 0: versions[1] is blank"}},
		{"null element", ruleBlankVersion, r(retractGood, "version: 0.1.0", "versions: [0.1.0, null]", 1), []string{"entry 0: versions[1] is blank"}},
		{"whitespace element", ruleBlankVersion, r(retractGood, "version: 0.1.0", `versions: ["0.1.0", "  "]`, 1), []string{"entry 0: versions[1] is blank"}},
		{"leading v", ruleVersionShape, r(retractGood, "version: 0.1.0", "version: v0.1.0", 1), []string{`entry 0: version "v0.1.0" is not a release version X.Y.Z (bare, no leading v, no suffix)`}},
		{"prerelease and four-part", ruleVersionShape, r(retractGood, "version: 0.1.0", `versions: ["0.1.0-rc1", "0.1.0.0"]`, 1), []string{`entry 0: versions[0] "0.1.0-rc1" is not a release version X.Y.Z (bare, no leading v, no suffix)`, `entry 0: versions[1] "0.1.0.0" is not a release version X.Y.Z (bare, no leading v, no suffix)`}},

		{"missing use", ruleNoUse, r(retractGood, "    use: 0.1.1\n", "", 1), []string{"entry 0: no use"}},
		{"use leading v", ruleUseShape, r(retractGood, "use: 0.1.1", "use: v0.1.1", 1), []string{`entry 0: use "v0.1.1" is not a release version X.Y.Z (bare, no leading v, no suffix)`}},
		{"use equals version", ruleUseRetracted, r(retractGood, "use: 0.1.1", "use: 0.1.0", 1), []string{`entry 0: use "0.1.0" is a version this entry retracts`}},
		{"use equals one of versions", ruleUseRetracted, r(retractGood, "version: 0.1.0", "versions: [0.1.0, 0.1.1]", 1), []string{`entry 0: use "0.1.1" is a version this entry retracts`}},
		{"use retracted by other entry", ruleUseRetracted, two + "  - version: 0.3.0\n    charts: [authn]\n    use: 0.1.0\n    reason: measured\n", []string{`entry 2: use "0.1.0" is retracted for chart "authn" by entry 0`}},
		{"use retracted for other chart only", "", two + "  - version: 0.3.0\n    charts: [authn-crds]\n    use: 0.1.0\n    reason: measured\n", nil},

		{"duplicate in versions", ruleDuplicate, r(retractGood, "version: 0.1.0", "versions: [0.1.0, 0.1.0]", 1), []string{`entry 0: chart "authn" version "0.1.0" is listed twice`}},
		{"duplicate chart in charts", ruleDuplicate, r(retractGood, "[authn]", "[authn, authn]", 1), []string{`entry 0: chart "authn" version "0.1.0" is listed twice`}},
		{"duplicate across entries", ruleDuplicate, retractGood + "  - version: 0.1.0\n    charts: [authn]\n    use: 0.1.2\n    reason: measured\n", []string{`entry 1: chart "authn" version "0.1.0" is already retracted by entry 0`}},

		{"missing reason", ruleNoReason, r(retractGood, "    reason: measured\n", "", 1), []string{"entry 0: no reason"}},
		{"blank reason", ruleNoReason, r(retractGood, "reason: measured", `reason: "  "`, 1), []string{"entry 0: no reason"}},
	}
}

var retractPublished = map[string]bool{"authn": true, "authn-crds": true}

// retractCaseOK reports whether the validator, as currently configured, gives exactly the wanted list.
func retractCaseOK(c retractCase) (bool, []string) {
	got := validateRetracted([]byte(c.yaml), retractPublished)
	if len(got) == 0 && len(c.want) == 0 {
		return true, got
	}
	return reflect.DeepEqual(got, c.want), got
}

func TestRetractedVersionsValidator(t *testing.T) {
	for _, c := range retractCases() {
		t.Run(c.name, func(t *testing.T) {
			if ok, got := retractCaseOK(c); !ok {
				t.Fatalf("messages differ\n got: %q\nwant: %q", got, c.want)
			}
		})
	}
}

// Mutation control (a): with any one rule switched off, exactly the cases that exercise that rule fail
// and no others. A rule no case exercises, or a case that survives its rule being disabled, fails here.
func TestRetractedVersionsMutationDisabledRule(t *testing.T) {
	cases := retractCases()
	for _, rule := range allRules {
		t.Run(rule, func(t *testing.T) {
			disabledRules = map[string]bool{rule: true}
			t.Cleanup(func() { disabledRules = map[string]bool{} })
			var want, failed []string
			for _, c := range cases {
				if c.rule == rule {
					want = append(want, c.name)
				}
				if ok, _ := retractCaseOK(c); !ok {
					failed = append(failed, c.name)
				}
			}
			if len(want) == 0 {
				t.Fatalf("no case exercises rule %q", rule)
			}
			sort.Strings(want)
			sort.Strings(failed)
			if !reflect.DeepEqual(want, failed) {
				t.Fatalf("disabling %q: failing cases %q, want exactly %q", rule, failed, want)
			}
		})
	}
}

// Mutation control (b): a validator that rejects everything must fail every accepted case.
func TestRetractedVersionsMutationRejectAll(t *testing.T) {
	forceReject = true
	t.Cleanup(func() { forceReject = false })
	valid := 0
	for _, c := range retractCases() {
		if len(c.want) != 0 {
			continue
		}
		valid++
		if ok, _ := retractCaseOK(c); ok {
			t.Errorf("valid case %q still passes under a reject-everything validator", c.name)
		}
	}
	if valid < 3 {
		t.Fatalf("only %d valid cases", valid)
	}
}
