package config

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// EffectiveWebhookToken is the token plugins sign their calls to plugger with:
// plugger.webhookToken from the config, or a generated one that is kept in the
// data directory. It is kept in a file because two processes need the same
// value: the daemon checks it, and both the daemon and the CLI ("plugger
// start") hand it to containers.
func (c *Config) EffectiveWebhookToken() string {
	if c.Plugger.WebhookToken != "" {
		return c.Plugger.WebhookToken
	}
	path := filepath.Join(c.Plugger.DataDir, "webhook.token")
	if token := readToken(path); token != "" {
		return token
	}

	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	token := hex.EncodeToString(buf)
	// O_EXCL: if another process wrote the file in the meantime, use its token.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if existing := readToken(path); existing != "" {
			return existing
		}
		return token // data directory not writable: good for this process only
	}
	defer f.Close()
	f.WriteString(token + "\n")
	return token
}

func readToken(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
