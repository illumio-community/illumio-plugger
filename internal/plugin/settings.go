package plugin

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Setting is one value an operator can set for a plugin: a config entry from
// the image metadata or an env var from the manifest.
type Setting struct {
	Name        string
	Description string
	Type        string // string, int, bool, secret
	Default     string
	Validation  string // regex pattern
	Required    bool
}

// Secret reports whether the value must not be shown.
func (s Setting) Secret() bool { return s.Type == "secret" }

// Settings lists the settings the plugin declares: metadata config entries
// first (they carry the type and description), then manifest env vars that the
// metadata does not repeat.
func (p *Plugin) Settings() []Setting {
	seen := make(map[string]bool)
	var settings []Setting
	if p.Metadata != nil {
		for _, c := range p.Metadata.Config {
			typ := c.Type
			if typ == "" {
				typ = "string"
			}
			settings = append(settings, Setting{
				Name:        c.Name,
				Description: c.Description,
				Type:        typ,
				Default:     c.Default,
				Validation:  c.Validation,
				Required:    c.Required,
			})
			seen[c.Name] = true
		}
	}
	for _, e := range p.Manifest.Env {
		if seen[e.Name] {
			continue
		}
		typ := "string"
		if e.Secret {
			typ = "secret"
		}
		settings = append(settings, Setting{Name: e.Name, Type: typ, Default: e.Default, Required: e.Required})
	}
	return settings
}

// SettingValue returns the value the plugin runs with: the override if there is
// one, else the default. The second result reports whether it is an override.
func (p *Plugin) SettingValue(s Setting) (string, bool) {
	if v, ok := p.EnvOverrides[s.Name]; ok {
		return v, true
	}
	return s.Default, false
}

// SettingChange is the outcome of ChangeSettings for one name.
type SettingChange struct {
	Name     string
	Old, New string // the value the plugin runs with, before and after
	Secret   bool
	Declared bool // false: not a setting of the plugin, kept as an extra env var
	Default  bool // New is the plugin's default (no override stored)
}

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ChangeSettings stores overrides for the names in set and drops the overrides
// of the names in unset, which puts those back to their default. Every value is
// checked first: on an error nothing is changed. It returns one change per
// name, sorted by name; the caller saves the plugin.
func (p *Plugin) ChangeSettings(set map[string]string, unset []string) ([]SettingChange, error) {
	declared := make(map[string]Setting)
	for _, s := range p.Settings() {
		declared[s.Name] = s
	}

	next := make(map[string]string, len(p.EnvOverrides)+len(set))
	for k, v := range p.EnvOverrides {
		next[k] = v
	}

	names := make([]string, 0, len(set)+len(unset))
	for name, value := range set {
		if !envNamePattern.MatchString(name) {
			return nil, fmt.Errorf("%q is not a valid setting name", name)
		}
		if s, ok := declared[name]; ok {
			checked, err := s.check(value)
			if err != nil {
				return nil, err
			}
			value = checked
		}
		next[name] = value
		names = append(names, name)
	}
	for _, name := range unset {
		if _, both := set[name]; both {
			return nil, fmt.Errorf("%s is both set and unset", name)
		}
		s, isDeclared := declared[name]
		if _, hasOverride := next[name]; !hasOverride && !isDeclared {
			return nil, fmt.Errorf("%s is not set", name)
		}
		if s.Required && s.Default == "" {
			return nil, fmt.Errorf("%s is required and has no default: set a new value instead", name)
		}
		delete(next, name)
		names = append(names, name)
	}
	sort.Strings(names)

	effective := func(overrides map[string]string, name string) string {
		if v, ok := overrides[name]; ok {
			return v
		}
		return declared[name].Default
	}
	changes := make([]SettingChange, 0, len(names))
	for i, name := range names {
		if i > 0 && names[i-1] == name { // unset given twice
			continue
		}
		s, isDeclared := declared[name]
		_, hasOverride := next[name]
		changes = append(changes, SettingChange{
			Name:     name,
			Old:      effective(p.EnvOverrides, name),
			New:      effective(next, name),
			Secret:   s.Secret(),
			Declared: isDeclared,
			Default:  !hasOverride,
		})
	}

	p.EnvOverrides = next
	return changes, nil
}

// check validates a value for the setting and returns it as it is stored.
func (s Setting) check(value string) (string, error) {
	switch s.Type {
	case "int":
		value = strings.TrimSpace(value)
		if _, err := strconv.Atoi(value); err != nil {
			return "", fmt.Errorf("%s must be a whole number, got %q", s.Name, value)
		}
	case "bool":
		b, err := strconv.ParseBool(strings.TrimSpace(value))
		if err != nil {
			return "", fmt.Errorf("%s must be true or false, got %q", s.Name, value)
		}
		value = strconv.FormatBool(b)
	}
	if value == "" && s.Required && s.Default == "" {
		return "", fmt.Errorf("%s is required and cannot be empty", s.Name)
	}
	if s.Validation != "" && value != "" {
		if re, err := regexp.Compile(s.Validation); err == nil && !re.MatchString(value) {
			return "", fmt.Errorf("%s: %q does not match the required format %s", s.Name, value, s.Validation)
		}
	}
	return value, nil
}
