package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// publishedCharts is the set of charts a release tag publishes: the shared release-oci workflow
// (referenced by .github/workflows/release-oci.yaml) publishes every first-class chart it finds, i.e.
// every helm/*/Chart.yaml here. Reading the directory keeps this list and the release in step.
func publishedCharts(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "helm", "*", "Chart.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no helm/*/Chart.yaml found (%v)", err)
	}
	out := map[string]bool{}
	for _, f := range files {
		out[filepath.Base(filepath.Dir(f))] = true
	}
	return out
}

// validateRetracted returns one message per violation of the shape installer's retraction gate reads.
func validateRetracted(raw []byte, published map[string]bool) []string {
	var doc struct {
		Retracted *[]struct {
			Version  string   `json:"version"`
			Versions []string `json:"versions"`
			Charts   []string `json:"charts"`
			Use      string   `json:"use"`
			Reason   string   `json:"reason"`
		} `json:"retracted"`
	}
	if err := yaml.UnmarshalStrict(raw, &doc); err != nil {
		return []string{fmt.Sprintf("unparseable: %v", err)}
	}
	if doc.Retracted == nil {
		return []string{"the retracted key is absent or null; an empty list must be written as `retracted: []`"}
	}
	var errs []string
	for i, e := range *doc.Retracted {
		if (e.Version == "") == (len(e.Versions) == 0) {
			errs = append(errs, fmt.Sprintf("entry %d: exactly one of version or a non-empty versions list is required", i))
		}
		if len(e.Charts) == 0 {
			errs = append(errs, fmt.Sprintf("entry %d: names no chart", i))
		}
		for _, c := range e.Charts {
			if !published[c] {
				errs = append(errs, fmt.Sprintf("entry %d: chart %q is not published by this repo", i, c))
			}
		}
		if strings.TrimSpace(e.Use) == "" {
			errs = append(errs, fmt.Sprintf("entry %d: no use", i))
		}
		if strings.TrimSpace(e.Reason) == "" {
			errs = append(errs, fmt.Sprintf("entry %d: no reason", i))
		}
	}
	return errs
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

func TestRetractedVersionsValidator(t *testing.T) {
	published := map[string]bool{"authn": true, "authn-crds": true}
	const good = `
retracted:
  - version: 0.1.0
    charts: [authn]
    use: 0.1.1
    reason: measured
`
	cases := []struct {
		name    string
		yaml    string
		wantErr string // substring; empty means accepted
	}{
		{"empty list", "retracted: []\n", ""},
		{"good entry", good, ""},
		{"good versions list", strings.Replace(good, "version: 0.1.0", "versions: [0.1.0, 0.1.2]", 1), ""},
		{"key absent", "# nothing\n", "absent or null"},
		{"key null", "retracted:\n", "absent or null"},
		{"not a list", "retracted: {}\n", "unparseable"},
		{"version and versions", strings.Replace(good, "    charts", "    versions: [0.1.2]\n    charts", 1), "exactly one"},
		{"neither", strings.Replace(good, "  - version: 0.1.0\n    charts", "  - charts", 1), "exactly one"},
		{"empty versions", strings.Replace(good, "version: 0.1.0", "versions: []", 1), "exactly one"},
		{"unknown chart", strings.Replace(good, "[authn]", "[authn, frontend]", 1), "not published"},
		{"no charts", strings.Replace(good, "[authn]", "[]", 1), "names no chart"},
		{"missing use", strings.Replace(good, "    use: 0.1.1\n", "", 1), "no use"},
		{"missing reason", strings.Replace(good, "    reason: measured\n", "", 1), "no reason"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			errs := validateRetracted([]byte(c.yaml), published)
			if c.wantErr == "" {
				if len(errs) != 0 {
					t.Fatalf("want accepted, got %v", errs)
				}
				return
			}
			if !strings.Contains(strings.Join(errs, "\n"), c.wantErr) {
				t.Fatalf("want an error containing %q, got %v", c.wantErr, errs)
			}
		})
	}
}
