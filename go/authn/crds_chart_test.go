package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"
)

// The authn-crds chart ships exactly the CRDs controller-gen generates into
// crds/. CI's drift guard checks crds/ against the Go types only, so a change
// regenerated there but not copied into the chart would ship the old schema,
// and the apiserver would prune the new fields silently.
func TestChartCRDsAreTheGeneratedOnes(t *testing.T) {
	generated, err := filepath.Glob("crds/*.yaml")
	if err != nil || len(generated) == 0 {
		t.Fatalf("no generated CRDs found (%v)", err)
	}
	chart := filepath.Join("..", "..", "helm", "authn-crds", "templates")
	shipped, err := filepath.Glob(filepath.Join(chart, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(shipped) != len(generated) {
		t.Errorf("the chart ships %d CRDs, controller-gen generates %d", len(shipped), len(generated))
	}
	for _, g := range generated {
		want, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(chart, filepath.Base(g)))
		if err != nil {
			t.Errorf("%s is generated but not in the chart: %v", filepath.Base(g), err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s in the chart differs from crds/: copy it after make generate", filepath.Base(g))
		}
	}
}

// Deleting a CRD deletes every object of its kind. Each CRD of the chart is kept
// when the chart's release is uninstalled, so that removing the release never
// removes the users and the sign-in configurations.
func TestChartCRDsAreKeptOnUninstall(t *testing.T) {
	shipped, err := filepath.Glob(filepath.Join("..", "..", "helm", "authn-crds", "templates", "*.yaml"))
	if err != nil || len(shipped) == 0 {
		t.Fatalf("no CRDs in the chart (%v)", err)
	}
	for _, path := range shipped {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var crd struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		}
		if err := yaml.Unmarshal(raw, &crd); err != nil {
			t.Fatal(err)
		}
		if got := crd.Metadata.Annotations["helm.sh/resource-policy"]; got != "keep" {
			t.Errorf("%s: helm.sh/resource-policy = %q, want keep", filepath.Base(path), got)
		}
	}
}

// OIDCConfig spec.listed defaults to true in the schema, so a stored object
// that predates the field is listed.
func TestOIDCConfigListedDefaultsToTrue(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "helm", "authn-crds", "templates", "oidc.authn.krateo.io_oidcconfigs.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema struct {
						Properties struct {
							Spec struct {
								Properties map[string]struct {
									Type    string `json:"type"`
									Default any    `json:"default"`
								} `json:"properties"`
							} `json:"spec"`
						} `json:"properties"`
					} `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	if len(crd.Spec.Versions) == 0 {
		t.Fatal("no versions in the OIDCConfig CRD")
	}
	listed := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties.Spec.Properties["listed"]
	if listed.Type != "boolean" || listed.Default != true {
		t.Errorf("spec.listed = %+v, want a boolean defaulting to true", listed)
	}
}

// OIDCConfig spec.stepUp.sendMaxAge defaults to true in the schema, so a stored
// object that predates the field still sends max_age.
func TestOIDCConfigStepUpSendMaxAgeDefaultsToTrue(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "helm", "authn-crds", "templates", "oidc.authn.krateo.io_oidcconfigs.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	type prop struct {
		Type       string          `json:"type"`
		Default    any             `json:"default"`
		Properties map[string]prop `json:"properties"`
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema prop `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	if len(crd.Spec.Versions) == 0 {
		t.Fatal("no versions in the OIDCConfig CRD")
	}
	f := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"].Properties["stepUp"].Properties["sendMaxAge"]
	if f.Type != "boolean" || f.Default != true {
		t.Errorf("spec.stepUp.sendMaxAge = %+v, want a boolean defaulting to true", f)
	}
}

// OIDCConfig spec.endSessionURL is an optional string in both CRD copies.
func TestOIDCConfigAcceptsEndSessionURL(t *testing.T) {
	for _, path := range []string{
		filepath.Join("crds", "oidc.authn.krateo.io_oidcconfigs.yaml"),
		filepath.Join("..", "..", "helm", "authn-crds", "templates", "oidc.authn.krateo.io_oidcconfigs.yaml"),
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		type prop struct {
			Type       string          `json:"type"`
			Properties map[string]prop `json:"properties"`
			Required   []string        `json:"required"`
		}
		var crd struct {
			Spec struct {
				Versions []struct {
					Schema struct {
						OpenAPIV3Schema prop `json:"openAPIV3Schema"`
					} `json:"schema"`
				} `json:"versions"`
			} `json:"spec"`
		}
		if err := yaml.Unmarshal(raw, &crd); err != nil {
			t.Fatal(err)
		}
		if len(crd.Spec.Versions) == 0 {
			t.Fatalf("%s: no versions", path)
		}
		spec := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"]
		if f, ok := spec.Properties["endSessionURL"]; !ok || f.Type != "string" {
			t.Errorf("%s: spec.endSessionURL = %+v, want a string", path, f)
		}
		if slices.Contains(spec.Required, "endSessionURL") {
			t.Errorf("%s: spec.endSessionURL must be optional", path)
		}
	}
}

// graphics.displayNameKey is an optional string, absent from graphics.required,
// in both CRD copies of every CRD that embeds core.Graphics.
func TestGraphicsDisplayNameKeyIsAnOptionalString(t *testing.T) {
	for _, file := range []string{
		"oidc.authn.krateo.io_oidcconfigs.yaml",
		"ldap.authn.krateo.io_ldapconfigs.yaml",
		"oauth.authn.krateo.io_oauthconfigs.yaml",
	} {
		for _, path := range []string{
			filepath.Join("crds", file),
			filepath.Join("..", "..", "helm", "authn-crds", "templates", file),
		} {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			type prop struct {
				Type       string          `json:"type"`
				Properties map[string]prop `json:"properties"`
				Required   []string        `json:"required"`
			}
			var crd struct {
				Spec struct {
					Versions []struct {
						Schema struct {
							OpenAPIV3Schema prop `json:"openAPIV3Schema"`
						} `json:"schema"`
					} `json:"versions"`
				} `json:"spec"`
			}
			if err := yaml.Unmarshal(raw, &crd); err != nil {
				t.Fatal(err)
			}
			if len(crd.Spec.Versions) == 0 {
				t.Fatalf("%s: no versions", path)
			}
			g := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"].Properties["graphics"]
			if f, ok := g.Properties["displayNameKey"]; !ok || f.Type != "string" {
				t.Errorf("%s: spec.graphics.displayNameKey = %+v, want a string", path, f)
			}
			if slices.Contains(g.Required, "displayNameKey") {
				t.Errorf("%s: spec.graphics.displayNameKey must be optional, required = %v", path, g.Required)
			}
		}
	}
}
