package plugin

import (
	"maps"
	"strings"
	"testing"

	"github.com/illumio/plugger/internal/config"
)

// demoPlugin declares settings in both places a plugin can: the image metadata
// and the manifest. POLL_INTERVAL is in both.
func demoPlugin() *Plugin {
	p := &Plugin{Name: "demo"}
	p.Metadata = &config.ContainerMetadata{Config: []config.ConfigSpec{
		{Name: "POLL_INTERVAL", Type: "int", Default: "3600", Description: "Seconds between runs"},
		{Name: "DRY_RUN", Type: "bool", Default: "true"},
		{Name: "SCOPE", Default: ""},
		{Name: "TOKEN", Type: "secret", Required: true},
		{Name: "REGION", Validation: "^(eu|us)$", Default: "eu"},
	}}
	p.Manifest.Env = []config.EnvVar{
		{Name: "POLL_INTERVAL", Default: "60"},
		{Name: "LOG_LEVEL", Default: "info"},
		{Name: "API_KEY", Secret: true},
	}
	p.EnvOverrides = map[string]string{"TOKEN": "t0ken"}
	return p
}

func TestSettingsMergesMetadataAndManifest(t *testing.T) {
	var names []string
	byName := make(map[string]Setting)
	for _, s := range demoPlugin().Settings() {
		names = append(names, s.Name)
		byName[s.Name] = s
	}
	want := "POLL_INTERVAL DRY_RUN SCOPE TOKEN REGION LOG_LEVEL API_KEY"
	if got := strings.Join(names, " "); got != want {
		t.Fatalf("settings = %s, want %s", got, want)
	}
	if s := byName["POLL_INTERVAL"]; s.Type != "int" || s.Default != "3600" {
		t.Errorf("POLL_INTERVAL should come from the metadata, got %+v", s)
	}
	if !byName["TOKEN"].Secret() || !byName["API_KEY"].Secret() || byName["SCOPE"].Secret() {
		t.Errorf("secret flags wrong: %+v", byName)
	}
	if byName["SCOPE"].Type != "string" {
		t.Errorf("a setting without a type is a string, got %q", byName["SCOPE"].Type)
	}
}

func TestChangeSettingsSetsAndUnsets(t *testing.T) {
	p := demoPlugin()
	p.EnvOverrides["LOG_LEVEL"] = "debug"

	changes, err := p.ChangeSettings(
		map[string]string{"SCOPE": "*", "DRY_RUN": "False", "POLL_INTERVAL": " 900 "},
		[]string{"LOG_LEVEL"},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"TOKEN": "t0ken", "SCOPE": "*", "DRY_RUN": "false", "POLL_INTERVAL": "900"}
	if !maps.Equal(p.EnvOverrides, want) {
		t.Fatalf("overrides = %v, want %v", p.EnvOverrides, want)
	}

	got := make(map[string]SettingChange)
	var order []string
	for _, c := range changes {
		got[c.Name] = c
		order = append(order, c.Name)
	}
	if strings.Join(order, " ") != "DRY_RUN LOG_LEVEL POLL_INTERVAL SCOPE" {
		t.Errorf("changes are not sorted by name: %v", order)
	}
	if c := got["DRY_RUN"]; c.Old != "true" || c.New != "false" || c.Default {
		t.Errorf("DRY_RUN change = %+v", c)
	}
	if c := got["LOG_LEVEL"]; c.Old != "debug" || c.New != "info" || !c.Default {
		t.Errorf("LOG_LEVEL change = %+v", c)
	}
}

func TestChangeSettingsRejectsBadInputAndChangesNothing(t *testing.T) {
	cases := []struct {
		name    string
		set     map[string]string
		unset   []string
		wantErr string
	}{
		{"int", map[string]string{"SCOPE": "*", "POLL_INTERVAL": "soon"}, nil, "whole number"},
		{"bool", map[string]string{"DRY_RUN": "maybe"}, nil, "true or false"},
		{"regex", map[string]string{"REGION": "mars"}, nil, "required format"},
		{"required emptied", map[string]string{"TOKEN": ""}, nil, "required"},
		{"required unset", nil, []string{"TOKEN"}, "required"},
		{"name", map[string]string{"SCOPE ": "*"}, nil, "not a valid setting name"},
		{"set and unset", map[string]string{"SCOPE": "*"}, []string{"SCOPE"}, "both set and unset"},
		{"unset unknown", nil, []string{"NOPE"}, "not set"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := demoPlugin()
			before := maps.Clone(p.EnvOverrides)
			_, err := p.ChangeSettings(tc.set, tc.unset)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
			}
			if !maps.Equal(p.EnvOverrides, before) {
				t.Fatalf("overrides changed despite the error: %v", p.EnvOverrides)
			}
		})
	}
}

// A name the plugin does not declare is kept: install accepts such variables
// too, and they reach the container.
func TestChangeSettingsKeepsUndeclaredNames(t *testing.T) {
	p := demoPlugin()
	changes, err := p.ChangeSettings(map[string]string{"HTTPS_PROXY": "http://proxy:3128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.EnvOverrides["HTTPS_PROXY"] != "http://proxy:3128" || changes[0].Declared {
		t.Fatalf("undeclared name not kept as an extra variable: %v %+v", p.EnvOverrides, changes)
	}
	if _, err := p.ChangeSettings(nil, []string{"HTTPS_PROXY"}); err != nil {
		t.Fatal(err)
	}
	if _, still := p.EnvOverrides["HTTPS_PROXY"]; still {
		t.Fatal("unset did not remove the extra variable")
	}
}

// An explicit empty value overrides a non-empty default; unset goes back to it.
func TestChangeSettingsEmptyValueIsNotUnset(t *testing.T) {
	p := demoPlugin()
	if _, err := p.ChangeSettings(map[string]string{"LOG_LEVEL": ""}, nil); err != nil {
		t.Fatal(err)
	}
	if v, ok := p.EnvOverrides["LOG_LEVEL"]; !ok || v != "" {
		t.Fatalf("LOG_LEVEL override = %q, %v; want an empty override", v, ok)
	}
}
