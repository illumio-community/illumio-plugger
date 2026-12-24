package dashboard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/illumio/plugger/internal/config"
	"github.com/illumio/plugger/internal/reports"
)

func newOutputsHandler(t *testing.T) *Handler {
	t.Helper()
	cfg := &config.Config{}
	cfg.Plugger.DataDir = t.TempDir()
	h := NewHandler(nil, nil, cfg, nil)
	t.Cleanup(h.StopReports)
	return h
}

func outputCount(t *testing.T, h *Handler) int {
	t.Helper()
	if r := h.router(); r != nil {
		return r.OutputCount()
	}
	return 0
}

// Outputs added after plugger started (CLI "plugger output add", or a config
// edit) take effect on a reload, without stopping plugger.
func TestReloadOutputsPicksUpOutputsAddedAfterStart(t *testing.T) {
	h := newOutputsHandler(t)
	if err := h.ReloadOutputs(); err != nil {
		t.Fatal(err)
	}
	if n := outputCount(t, h); n != 0 {
		t.Fatalf("outputs at start = %d, want 0", n)
	}

	store := reports.NewOutputStore(h.deps.Config.Plugger.DataDir)
	if err := store.Add(config.OutputConfig{Name: "soc", Type: "slack", Webhook: "https://hooks.example/x", DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if err := h.ReloadOutputs(); err != nil {
		t.Fatal(err)
	}
	if n := outputCount(t, h); n != 1 {
		t.Fatalf("outputs after reload = %d, want 1", n)
	}

	if err := store.Remove("soc"); err != nil {
		t.Fatal(err)
	}
	if err := h.ReloadOutputs(); err != nil {
		t.Fatal(err)
	}
	if n := outputCount(t, h); n != 0 {
		t.Fatalf("outputs after removing the last one = %d, want 0", n)
	}
}

// An output added on the Reports page works at once: it can be tested and
// receives reports without a restart.
func TestOutputAddedFromTheDashboardIsLiveAtOnce(t *testing.T) {
	h := newOutputsHandler(t)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/outputs/add", h.handleOutputAdd)
	mux.HandleFunc("DELETE /api/outputs/{name}", h.handleOutputRemove)

	form := url.Values{"name": {"soc"}, "type": {"slack"}, "webhook": {"https://hooks.example/x"}, "dry_run": {"true"}}
	req := httptest.NewRequest(http.MethodPost, "/api/outputs/add", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	if n := outputCount(t, h); n != 1 {
		t.Fatalf("outputs after adding from the dashboard = %d, want 1", n)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/outputs/soc", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
	if n := outputCount(t, h); n != 0 {
		t.Fatalf("outputs after removing from the dashboard = %d, want 0", n)
	}
}
