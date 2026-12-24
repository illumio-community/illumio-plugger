package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The documented PLUGGER_* variables override the file, also for keys the
// file does not mention (a secret kept out of it).
func TestEnvironmentOverridesConfigFile(t *testing.T) {
	path := writeConfig(t, "pce:\n  host: from-file\n  port: 443\nlogging:\n  level: info\n")
	t.Setenv("PLUGGER_PCE_HOST", "from-env")
	t.Setenv("PLUGGER_PCE_APISECRET", "s3cret")
	t.Setenv("PLUGGER_LOGGING_LEVEL", "debug")
	t.Setenv("PLUGGER_PLUGGER_AUTH_MASTERKEY", "pk_master_env")
	t.Setenv("PLUGGER_PLUGGER_TLS_ENABLED", "true")

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PCE.Host != "from-env" {
		t.Errorf("pce.host = %q, want the PLUGGER_PCE_HOST value", cfg.PCE.Host)
	}
	if cfg.PCE.APISecret != "s3cret" {
		t.Errorf("pce.apiSecret = %q, want the PLUGGER_PCE_APISECRET value", cfg.PCE.APISecret)
	}
	if cfg.Logging.Level != "debug" {
		t.Errorf("logging.level = %q, want debug", cfg.Logging.Level)
	}
	if cfg.Plugger.Auth.MasterKey != "pk_master_env" {
		t.Errorf("plugger.auth.masterKey = %q, want the env value", cfg.Plugger.Auth.MasterKey)
	}
	if !cfg.Plugger.TLS.Enabled {
		t.Error("plugger.tls.enabled is false, want true from the environment")
	}
	if cfg.PCE.Port != 443 {
		t.Errorf("pce.port = %d, want 443 from the file", cfg.PCE.Port)
	}
}

// Variables that plugger sets inside plugin containers must not be read as
// config keys by a plugger started from such an environment.
func TestUnrelatedPluggerVariablesAreIgnored(t *testing.T) {
	path := writeConfig(t, "pce:\n  host: from-file\n")
	t.Setenv("PLUGGER_URL", "http://host.docker.internal:8800")
	t.Setenv("PLUGGER_PLUGIN_NAME", "demo")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PCE.Host != "from-file" {
		t.Errorf("pce.host = %q, want from-file", cfg.PCE.Host)
	}
}

// "~" in a path means the home directory, as the examples in the docs use it.
func TestHomeDirectoryIsExpandedInPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := writeConfig(t, "plugger:\n  dataDir: ~/.plugger-test\n  tls:\n    certFile: ~/tls/cert.pem\n    keyFile: /abs/key.pem\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".plugger-test"); cfg.Plugger.DataDir != want {
		t.Errorf("dataDir = %q, want %q", cfg.Plugger.DataDir, want)
	}
	if want := filepath.Join(home, "tls", "cert.pem"); cfg.Plugger.TLS.CertFile != want {
		t.Errorf("certFile = %q, want %q", cfg.Plugger.TLS.CertFile, want)
	}
	if cfg.Plugger.TLS.KeyFile != "/abs/key.pem" {
		t.Errorf("keyFile = %q, want it unchanged", cfg.Plugger.TLS.KeyFile)
	}
}
