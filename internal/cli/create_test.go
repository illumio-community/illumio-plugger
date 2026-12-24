package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/illumio/plugger/internal/config"
	"gopkg.in/yaml.v3"
)

// scaffoldedMetadata is .plugger/metadata.yaml as .github/scripts/validate-manifests.py
// reads it. info.version is not a field of config.PluginInfo, so it is parsed here.
type scaffoldedMetadata struct {
	Plugger string           `yaml:"plugger"`
	Ports   []map[string]any `yaml:"ports"`
	Config  []struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
		Type        string `yaml:"type"`
	} `yaml:"config"`
	Info struct {
		Title       string `yaml:"title"`
		Version     string `yaml:"version"`
		Description string `yaml:"description"`
	} `yaml:"info"`
}

// lineIndex returns the index of the last line for which match is true, or -1.
func lineIndex(lines []string, match func(string) bool) int {
	found := -1
	for i, l := range lines {
		if match(strings.TrimSpace(l)) {
			found = i
		}
	}
	return found
}

// A plugin scaffolded by `plugger create` must be installable from its image
// and pass the repository's manifest validation without further edits.
func TestScaffoldPluginTemplates(t *testing.T) {
	const name = "acme-sync"
	sources := map[string]string{
		"go":         "main.go",
		"shell":      "entrypoint.sh",
		"python":     "main.py",
		"javascript": "main.js",
	}

	for templateType, source := range sources {
		t.Run(templateType, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), name)
			count, err := scaffoldPlugin(dir, name, templateType)
			if err != nil {
				t.Fatalf("scaffoldPlugin: %v", err)
			}
			if count == 0 {
				t.Fatal("no files written")
			}

			read := func(rel string) string {
				t.Helper()
				data, err := os.ReadFile(filepath.Join(dir, rel))
				if err != nil {
					t.Fatalf("reading %s: %v", rel, err)
				}
				return string(data)
			}

			// Dockerfile: both manifests go into the image, and /data exists
			// and belongs to the plugin user before the image drops root.
			dockerfile := strings.Split(read("Dockerfile"), "\n")
			for _, want := range []string{
				"COPY plugin.yaml /.plugger/plugin.yaml",
				"COPY .plugger/metadata.yaml /.plugger/metadata.yaml",
			} {
				if lineIndex(dockerfile, func(l string) bool { return l == want }) < 0 {
					t.Errorf("Dockerfile has no line %q", want)
				}
			}
			if lineIndex(dockerfile, func(l string) bool {
				return strings.HasPrefix(l, "ENTRYPOINT") || strings.HasPrefix(l, "CMD")
			}) < 0 {
				t.Error("Dockerfile has neither ENTRYPOINT nor CMD")
			}
			user := lineIndex(dockerfile, func(l string) bool { return strings.HasPrefix(l, "USER ") })
			if user >= 0 {
				data := lineIndex(dockerfile, func(l string) bool {
					return strings.HasPrefix(l, "RUN ") && strings.Contains(l, "mkdir -p /data")
				})
				switch {
				case data < 0:
					t.Error("Dockerfile does not create /data")
				case !strings.Contains(dockerfile[data], "chown") || !strings.Contains(dockerfile[data], "/data"):
					t.Errorf("Dockerfile does not chown /data: %q", dockerfile[data])
				case data > user:
					t.Errorf("Dockerfile creates /data (line %d) after USER (line %d): a non-root user cannot", data+1, user+1)
				}
			}

			// plugin.yaml loads and carries the plugin's name.
			manifest, err := config.LoadManifest(filepath.Join(dir, "plugin.yaml"))
			if err != nil {
				t.Fatalf("plugin.yaml: %v", err)
			}
			if manifest.Name != name || manifest.Image != name+":latest" {
				t.Errorf("plugin.yaml name=%q image=%q, want %q and %q", manifest.Name, manifest.Image, name, name+":latest")
			}

			// .plugger/metadata.yaml parses and has what validate-manifests.py requires.
			raw := read(filepath.Join(".plugger", "metadata.yaml"))
			if _, err := config.ParseMetadata([]byte(raw)); err != nil {
				t.Fatalf("metadata.yaml: %v", err)
			}
			var md scaffoldedMetadata
			if err := yaml.Unmarshal([]byte(raw), &md); err != nil {
				t.Fatalf("metadata.yaml: %v", err)
			}
			if md.Plugger == "" {
				t.Error("metadata.yaml: plugger is empty")
			}
			if md.Info.Title == "" || md.Info.Description == "" {
				t.Errorf("metadata.yaml: info.title=%q info.description=%q, both are required", md.Info.Title, md.Info.Description)
			}
			if md.Info.Version == "" {
				t.Error("metadata.yaml: info.version is missing")
			} else if md.Info.Version != manifest.Version {
				t.Errorf("metadata.yaml: info.version=%q, plugin.yaml version=%q", md.Info.Version, manifest.Version)
			}
			for i, p := range md.Ports {
				for _, key := range []string{"port", "protocol"} {
					if _, ok := p[key]; !ok {
						t.Errorf("metadata.yaml: ports[%d] has no %s", i, key)
					}
				}
			}
			described := make(map[string]bool)
			for i, c := range md.Config {
				if c.Name == "" || c.Description == "" {
					t.Errorf("metadata.yaml: config[%d] name=%q description=%q, both are required", i, c.Name, c.Description)
				}
				switch c.Type {
				case "", "string", "int", "bool", "secret":
				default:
					t.Errorf("metadata.yaml: config[%d] (%s) has invalid type %q", i, c.Name, c.Type)
				}
				described[c.Name] = true
			}
			declared := make(map[string]string)
			for _, e := range manifest.Env {
				declared[e.Name] = e.Default
				if !described[e.Name] {
					t.Errorf("%s is in plugin.yaml env but not in metadata.yaml config", e.Name)
				}
			}

			// Plugger injects neither variable: a template whose code reads one
			// has to declare it, and must not declare one its code ignores.
			code := read(source)
			for variable, wantDefault := range map[string]string{
				"PLUGIN_MODE":         "daemon",
				"PCE_TLS_SKIP_VERIFY": "true",
			} {
				def, isDeclared := declared[variable]
				reads := strings.Contains(code, variable)
				switch {
				case reads && !isDeclared:
					t.Errorf("%s reads %s but plugin.yaml does not declare it", source, variable)
				case !reads && isDeclared:
					t.Errorf("plugin.yaml declares %s but %s does not read it", variable, source)
				case isDeclared && def != wantDefault:
					t.Errorf("plugin.yaml: %s default=%q, want %q", variable, def, wantDefault)
				}
			}

			if templateType == "python" && strings.Contains(code, "verify=False") {
				t.Error("main.py hardcodes verify=False instead of reading PCE_TLS_SKIP_VERIFY")
			}

			// No template leftovers.
			err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if strings.HasSuffix(path, ".tmpl") {
					t.Errorf("%s still has the .tmpl suffix", path)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestScaffoldPluginUnknownTemplate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme-sync")
	if _, err := scaffoldPlugin(dir, "acme-sync", "rust"); err == nil {
		t.Fatal("expected an error for an unknown template type")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("an unknown template type must not create %s", dir)
	}
}
