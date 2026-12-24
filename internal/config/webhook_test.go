package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Without a configured token plugger makes one, once, and every process that
// reads the same data directory gets the same one: the daemon that checks it
// and the CLI that starts a container with it.
func TestEffectiveWebhookTokenIsGeneratedOnceAndShared(t *testing.T) {
	dir := t.TempDir()
	a := &Config{}
	a.Plugger.DataDir = dir
	first := a.EffectiveWebhookToken()
	if len(first) < 32 {
		t.Fatalf("generated token %q is too short", first)
	}

	b := &Config{}
	b.Plugger.DataDir = dir
	if second := b.EffectiveWebhookToken(); second != first {
		t.Fatalf("a second process got %q, want the same token %q", second, first)
	}

	info, err := os.Stat(filepath.Join(dir, "webhook.token"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("token file mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestConfiguredWebhookTokenWins(t *testing.T) {
	c := &Config{}
	c.Plugger.DataDir = t.TempDir()
	c.Plugger.WebhookToken = "configured"
	if got := c.EffectiveWebhookToken(); got != "configured" {
		t.Fatalf("token = %q, want the configured one", got)
	}
	if _, err := os.Stat(filepath.Join(c.Plugger.DataDir, "webhook.token")); err == nil {
		t.Error("a token file was written although a token is configured")
	}
}
