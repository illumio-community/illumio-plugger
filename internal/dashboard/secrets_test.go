package dashboard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/illumio/plugger/internal/config"
	"github.com/illumio/plugger/internal/plugin"
)

const secretValue = "s3cr3t-token-value"

func secretPlugin(t *testing.T, h *Handler) {
	t.Helper()
	p := &plugin.Plugin{Name: "demo", EnvOverrides: map[string]string{
		"POLL_INTERVAL": "30", "TOKEN": secretValue, "EXTRA_UNDECLARED": "also-" + secretValue,
	}}
	p.Manifest.Name = "demo"
	p.Manifest.Env = []config.EnvVar{{Name: "POLL_INTERVAL", Default: "60"}, {Name: "TOKEN", Secret: true}}
	if err := h.deps.Store.Put(p); err != nil {
		t.Fatal(err)
	}
}

// A saved secret is never sent back: not in the JSON API, not in the HTML of
// the settings pages.
func TestSecretsAreNotSentToTheBrowserOrTheAPI(t *testing.T) {
	h := newTestHandler(t, stubRuntime{})
	secretPlugin(t, h)
	mux := h.Routes()

	for _, path := range []string{"/api/plugins", "/api/plugins/demo", "/config", "/plugins/demo"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d", path, rec.Code)
			continue
		}
		if strings.Contains(rec.Body.String(), secretValue) {
			t.Errorf("GET %s contains the secret value", path)
		}
	}

	// A declared, non-secret setting is still readable through the API.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/plugins/demo", nil))
	if !strings.Contains(rec.Body.String(), `"POLL_INTERVAL":"30"`) {
		t.Errorf("GET /api/plugins/demo lost the non-secret setting: %s", rec.Body)
	}
	// And the store itself is untouched by the masking.
	if got, _ := h.deps.Store.Get("demo"); got.EnvOverrides["TOKEN"] != secretValue {
		t.Fatalf("stored secret = %q, masking must not change the store", got.EnvOverrides["TOKEN"])
	}
}

// The secret field comes back empty, so saving the form with it left empty
// must keep the saved secret; typing a new value replaces it.
func TestSavingSettingsKeepsASecretLeftEmpty(t *testing.T) {
	post := func(h *Handler, path string, form url.Values) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.Routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s = %d %s", path, rec.Code, rec.Body)
		}
	}
	stored := func(h *Handler) map[string]string {
		p, err := h.deps.Store.Get("demo")
		if err != nil {
			t.Fatal(err)
		}
		return p.EnvOverrides
	}

	t.Run("plugin page", func(t *testing.T) {
		h := newTestHandler(t, stubRuntime{})
		secretPlugin(t, h)
		post(h, "/api/plugins/demo/config", url.Values{"env_POLL_INTERVAL": {"45"}, "env_TOKEN": {""}})
		if got := stored(h); got["TOKEN"] != secretValue || got["POLL_INTERVAL"] != "45" {
			t.Fatalf("after saving with the secret left empty: %v", got)
		}
		post(h, "/api/plugins/demo/config", url.Values{"env_POLL_INTERVAL": {"45"}, "env_TOKEN": {"new-value"}})
		if got := stored(h); got["TOKEN"] != "new-value" {
			t.Fatalf("after typing a new secret: TOKEN = %q", got["TOKEN"])
		}
	})

	t.Run("all-plugins page", func(t *testing.T) {
		h := newTestHandler(t, stubRuntime{})
		secretPlugin(t, h)
		post(h, "/config", url.Values{"action": {"save"}, "demo::POLL_INTERVAL": {"45"}, "demo::TOKEN": {""}})
		if got := stored(h); got["TOKEN"] != secretValue || got["POLL_INTERVAL"] != "45" {
			t.Fatalf("after saving with the secret left empty: %v", got)
		}
	})
}
