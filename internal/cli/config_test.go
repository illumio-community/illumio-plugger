package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/illumio/plugger/internal/config"
	"github.com/illumio/plugger/internal/plugin"
)

// installDemo points the global app at a throwaway store holding one plugin.
func installDemo(t *testing.T, mode string, state plugin.State) {
	t.Helper()
	dir := withTempApp(t)
	app.Store = plugin.NewStore(dir)

	p := &plugin.Plugin{Name: "demo", Enabled: true, State: state}
	p.Manifest.Name = "demo"
	p.Manifest.Schedule.Mode = mode
	p.Metadata = &config.ContainerMetadata{Config: []config.ConfigSpec{
		{Name: "SCOPE_LABELS"},
		{Name: "DRY_RUN", Type: "bool", Default: "true"},
		{Name: "POLL_INTERVAL", Type: "int", Default: "3600"},
		{Name: "TOKEN", Type: "secret"},
	}}
	if err := app.Store.Put(p); err != nil {
		t.Fatal(err)
	}
}

func runConfig(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newConfigCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	return out.String(), err
}

func storedOverrides(t *testing.T) map[string]string {
	t.Helper()
	p, err := app.Store.Get("demo")
	if err != nil {
		t.Fatal(err)
	}
	return p.EnvOverrides
}

func TestConfigSetStoresTheSettings(t *testing.T) {
	installDemo(t, "daemon", plugin.StateRunning)

	out, err := runConfig(t, "demo", "SCOPE_LABELS=env=prod,app=web", "POLL_INTERVAL=900")
	if err != nil {
		t.Fatal(err)
	}
	got := storedOverrides(t)
	// Only the first "=" separates name and value.
	if got["SCOPE_LABELS"] != "env=prod,app=web" || got["POLL_INTERVAL"] != "900" || len(got) != 2 {
		t.Fatalf("stored overrides = %v", got)
	}
	for _, want := range []string{
		"SCOPE_LABELS: (empty) -> env=prod,app=web",
		"POLL_INTERVAL: 3600 -> 900",
		"To apply: plugger restart demo",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestConfigUnsetGoesBackToTheDefault(t *testing.T) {
	installDemo(t, "cron", plugin.StateInstalled)
	if _, err := runConfig(t, "demo", "POLL_INTERVAL=900", "DRY_RUN=false"); err != nil {
		t.Fatal(err)
	}

	out, err := runConfig(t, "demo", "--unset", "POLL_INTERVAL")
	if err != nil {
		t.Fatal(err)
	}
	got := storedOverrides(t)
	if _, still := got["POLL_INTERVAL"]; still || got["DRY_RUN"] != "false" {
		t.Fatalf("stored overrides = %v", got)
	}
	if !strings.Contains(out, "POLL_INTERVAL: 900 -> 3600 (default)") || !strings.Contains(out, "on its next run") {
		t.Errorf("unexpected output:\n%s", out)
	}
}

func TestConfigListMasksSecrets(t *testing.T) {
	installDemo(t, "daemon", plugin.StateStopped)
	if _, err := runConfig(t, "demo", "TOKEN=s3cret", "SCOPE_LABELS=*", "HTTPS_PROXY=http://user:pw@proxy"); err != nil {
		t.Fatal(err)
	}

	out, err := runConfig(t, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "s3cret") || strings.Contains(out, "user:pw") {
		t.Fatalf("listing shows a secret:\n%s", out)
	}
	fields := make(map[string][]string)
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) >= 3 {
			fields[f[0]] = f[1:]
		}
	}
	for name, want := range map[string]string{
		"SCOPE_LABELS":  "* set",
		"DRY_RUN":       "true default",
		"POLL_INTERVAL": "3600 default",
		"TOKEN":         "*** set",
		"HTTPS_PROXY":   "*** set (extra variable)",
	} {
		if got := strings.Join(fields[name], " "); got != want {
			t.Errorf("%s row = %q, want %q\n%s", name, got, want, out)
		}
	}
}

func TestConfigRejectsBadInputAndStoresNothing(t *testing.T) {
	cases := map[string][]string{
		"expected KEY=VALUE":    {"demo", "SCOPE_LABELS"},
		"given twice":           {"demo", "DRY_RUN=true", "DRY_RUN=false"},
		"must be a whole":       {"demo", "SCOPE_LABELS=*", "POLL_INTERVAL=often"},
		"must be true or false": {"demo", "DRY_RUN=off-ish"},
		"--restart needs":       {"demo", "--restart"},
		"not found":             {"other", "DRY_RUN=false"},
	}
	for wantErr, args := range cases {
		t.Run(wantErr, func(t *testing.T) {
			installDemo(t, "daemon", plugin.StateRunning)
			_, err := runConfig(t, args...)
			if err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Fatalf("error = %v, want one containing %q", err, wantErr)
			}
			if got := storedOverrides(t); len(got) != 0 {
				t.Fatalf("stored overrides = %v, want none", got)
			}
		})
	}
}

// Setting a value it already has changes nothing and asks for no restart.
func TestConfigSameValueIsNotAChange(t *testing.T) {
	installDemo(t, "daemon", plugin.StateRunning)
	if _, err := runConfig(t, "demo", "SCOPE_LABELS=*"); err != nil {
		t.Fatal(err)
	}
	out, err := runConfig(t, "demo", "SCOPE_LABELS=*")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "SCOPE_LABELS: already *") || strings.Contains(out, "To apply") {
		t.Errorf("unexpected output:\n%s", out)
	}
}
