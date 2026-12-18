package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const sampleConfig = `# Plugger configuration
pce:
  host: old.example.com # the lab PCE
  port: 8443
  orgId: 1
  apiKey: api_old
  apiSecret: old-secret
  tlsSkipVerify: true

plugger:
  dataDir: /var/lib/plugger
  network: plugger-net
  # webhookToken: ""
  auth:
    enabled: true
    masterKey: mk_keep_me
    keys:
      - key: pk_soc
        name: soc
        dashboard: true
        access: read
        plugins:
          traffic-reporter: write
  outputs:
    - name: slack-alerts
      type: slack
      webhook: https://hooks.example.com/services/T0/B0/xyz

logging:
  level: debug
`

func load(t *testing.T, path string) Config {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("config no longer parses: %v\n%s", err, data)
	}
	return cfg
}

// Saving the PCE connection must change those five values and nothing else:
// the same file holds the dashboard keys and the output channels.
func TestUpdatePCE_ChangesOnlyThePCEConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(sampleConfig), 0644); err != nil {
		t.Fatal(err)
	}
	before := load(t, path)

	err := UpdatePCE(path, PCEConfig{Host: "new.example.com", Port: 443, OrgID: 7, APIKey: "api_new", APISecret: "0123"})
	if err != nil {
		t.Fatal(err)
	}

	after := load(t, path)
	want := PCEConfig{Host: "new.example.com", Port: 443, OrgID: 7, APIKey: "api_new", APISecret: "0123", TLSSkipVerify: true}
	if after.PCE != want {
		t.Errorf("pce = %+v, want %+v", after.PCE, want)
	}
	if after.Plugger.Auth.MasterKey != "mk_keep_me" || len(after.Plugger.Auth.Keys) != 1 ||
		after.Plugger.Auth.Keys[0].Plugins["traffic-reporter"] != "write" || !after.Plugger.Auth.Enabled {
		t.Errorf("auth section changed: %+v", after.Plugger.Auth)
	}
	if len(after.Plugger.Outputs) != 1 || after.Plugger.Outputs[0].Webhook != before.Plugger.Outputs[0].Webhook {
		t.Errorf("outputs changed: %+v", after.Plugger.Outputs)
	}
	if after.Plugger.DataDir != before.Plugger.DataDir || after.Logging != before.Logging {
		t.Error("unrelated settings changed")
	}

	raw, _ := os.ReadFile(path)
	for _, comment := range []string{"# Plugger configuration", "# the lab PCE", `# webhookToken: ""`} {
		if !strings.Contains(string(raw), comment) {
			t.Errorf("comment %q was lost", comment)
		}
	}
	if strings.Contains(string(raw), "old-secret") || strings.Contains(string(raw), "api_old") {
		t.Error("old credentials are still in the file")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Errorf("config mode = %o, want 600 (it holds secrets)", info.Mode().Perm())
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("temporary file left behind")
	}
}

func TestUpdatePCE_CreatesTheFileAndTheSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.yaml")
	pce := PCEConfig{Host: "pce.example.com", Port: 8443, OrgID: 1, APIKey: "api_1", APISecret: "s"}
	if err := UpdatePCE(path, pce); err != nil {
		t.Fatal(err)
	}
	if got := load(t, path).PCE; got != pce {
		t.Errorf("pce = %+v, want %+v", got, pce)
	}

	bare := filepath.Join(t.TempDir(), "bare.yaml")
	os.WriteFile(bare, []byte("logging:\n  level: info\n"), 0600)
	if err := UpdatePCE(bare, pce); err != nil {
		t.Fatal(err)
	}
	cfg := load(t, bare)
	if cfg.PCE != pce || cfg.Logging.Level != "info" {
		t.Errorf("config = %+v", cfg)
	}
}

func TestUpdatePCE_RefusesAFileItCannotParse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	broken := "pce:\n  host: [unclosed\n"
	os.WriteFile(path, []byte(broken), 0600)
	if err := UpdatePCE(path, PCEConfig{Host: "x", Port: 1, OrgID: 1}); err == nil {
		t.Fatal("expected an error for a broken config file")
	}
	if raw, _ := os.ReadFile(path); string(raw) != broken {
		t.Error("a file that could not be parsed was overwritten")
	}
}

func TestParsePCEAddress(t *testing.T) {
	cases := []struct {
		in       string
		port     int
		host     string
		wantPort int
		wantErr  bool
	}{
		{"pce.example.com", 8443, "pce.example.com", 8443, false},
		{"  pce.example.com  ", 443, "pce.example.com", 443, false},
		{"pce.example.com:9443", 8443, "pce.example.com", 9443, false},
		{"https://pce.example.com:8443/#/workloads", 443, "pce.example.com", 8443, false},
		{"https://pce.example.com/", 443, "pce.example.com", 443, false},
		{"pce.example.com/api/v2", 8443, "pce.example.com", 8443, false},
		{"10.0.0.5", 8443, "10.0.0.5", 8443, false},
		{"[2001:db8::1]:8443", 443, "2001:db8::1", 8443, false},
		{"2001:db8::1", 8443, "2001:db8::1", 8443, false},
		{"", 8443, "", 0, true},
		{"pce example.com", 8443, "", 0, true},
		{"pce.example.com", 0, "", 0, true},
		{"pce.example.com:99999", 8443, "", 0, true},
		{"user:pw@evil.example.com", 8443, "", 0, true},
		{"-bad-.example.com", 8443, "", 0, true},
	}
	for _, c := range cases {
		host, port, err := ParsePCEAddress(c.in, c.port)
		if (err != nil) != c.wantErr {
			t.Errorf("ParsePCEAddress(%q, %d) error = %v, wantErr %v", c.in, c.port, err, c.wantErr)
			continue
		}
		if !c.wantErr && (host != c.host || port != c.wantPort) {
			t.Errorf("ParsePCEAddress(%q, %d) = %q, %d; want %q, %d", c.in, c.port, host, port, c.host, c.wantPort)
		}
	}
}
