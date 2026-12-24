package dashboard

import (
	"context"
	"encoding/json"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/illumio/plugger/internal/config"
	"github.com/illumio/plugger/internal/container"
	"github.com/illumio/plugger/internal/lifecycle"
	"github.com/illumio/plugger/internal/plugin"
	"github.com/illumio/plugger/internal/reports"
)

// Restarter lets the dashboard hand a restart back to the scheduler that owns a
// plugin's container lifecycle, instead of racing it. Implemented in run.go over
// the live scheduler set.
type Restarter interface {
	// TriggerRestart asks the scheduler managing name to restart it (reloading
	// the manifest from the store). Returns false if no scheduler owns it.
	TriggerRestart(name string) bool
}

// Handler serves the dashboard web UI and API.
type Handler struct {
	deps      *lifecycle.Deps
	logger    *slog.Logger
	tmpl      *template.Template
	events    *EventRegistry
	reports   atomic.Pointer[reports.Router] // swapped on reload; read through router()
	restarter Restarter
	metrics   *MetricsCollector

	configPath string // config file the settings page edits
	reloader   func() // daemon reload: re-read the config, restart all plugins
}

// NewHandler creates a new dashboard handler.
func NewHandler(store *plugin.Store, rt container.Runtime, cfg *config.Config, logger *slog.Logger) *Handler {
	return &Handler{
		deps: &lifecycle.Deps{
			Store:   store,
			Runtime: rt,
			Config:  cfg,
		},
		logger: logger,
		tmpl:   parseTemplates(),
	}
}

// SetEventRegistry attaches the event registry to the handler for webhook support.
func (h *Handler) SetEventRegistry(r *EventRegistry) {
	h.events = r
}

// SetReportRouter attaches the report routing system.
func (h *Handler) SetReportRouter(r *reports.Router) {
	h.reports.Store(r)
}

// router is the current report router, nil when no output is configured.
func (h *Handler) router() *reports.Router {
	return h.reports.Load()
}

// ReloadOutputs builds the report router again from the outputs in the config
// and in the output store, and puts it in place of the current one. It is
// called at start, on a reload, and when an output is added or removed on the
// Reports page. On an error the current router stays.
func (h *Handler) ReloadOutputs() error {
	stored, _ := reports.NewOutputStore(h.deps.Config.Plugger.DataDir).List()
	outputs := reports.MergeWithConfig(h.deps.Config.Plugger.Outputs, stored)

	var next *reports.Router
	if len(outputs) > 0 {
		r, err := reports.NewRouter(outputs)
		if err != nil {
			return err
		}
		next = r
	}
	if old := h.reports.Swap(next); old != nil {
		old.Stop() // sends what its digests still hold
	}
	slog.Info("outputs loaded", "outputs", len(outputs))
	return nil
}

// StopReports stops the report router at shutdown.
func (h *Handler) StopReports() {
	if old := h.reports.Swap(nil); old != nil {
		old.Stop()
	}
}

// SetRestarter attaches the scheduler-backed restart trigger.
func (h *Handler) SetRestarter(r Restarter) {
	h.restarter = r
}

// StartMetrics creates the runtime-metrics collector and begins sampling until
// ctx is cancelled. Call it once, before serving, if metrics are wanted.
func (h *Handler) StartMetrics(ctx context.Context) {
	h.metrics = newMetricsCollector(h)
	h.metrics.Start(ctx)
}

// Routes returns the HTTP mux with all dashboard routes registered.
func (h *Handler) Routes() *http.ServeMux {
	mux := http.NewServeMux()

	// Static assets
	mux.HandleFunc("GET /logo.png", h.handleLogo)
	mux.HandleFunc("GET /logo.svg", h.handleLogoSVG)

	// Customer branding assets
	brandDir := filepath.Join(h.deps.Config.Plugger.DataDir, "brand")
	mux.Handle("/brand/", http.StripPrefix("/brand/", http.FileServer(http.Dir(brandDir))))

	// HTML pages
	mux.HandleFunc("GET /{$}", h.handleIndex)
	mux.HandleFunc("GET /plugins/{name}", h.handlePluginDetail)

	// JSON API
	mux.HandleFunc("GET /api/plugins", h.handleAPIListPlugins)
	mux.HandleFunc("GET /api/plugins/{name}", h.handleAPIGetPlugin)

	// Actions (return HTML fragments for htmx)
	mux.HandleFunc("POST /api/plugins/{name}/start", h.handleStartPlugin)
	mux.HandleFunc("POST /api/plugins/{name}/stop", h.handleStopPlugin)
	mux.HandleFunc("POST /api/plugins/{name}/restart", h.handleRestartPlugin)
	mux.HandleFunc("POST /api/plugins/{name}/uninstall", h.handleUninstallPlugin)

	// Config editing (per-plugin)
	mux.HandleFunc("POST /api/plugins/{name}/config", h.handleSaveConfig)

	// Global settings (PCE connection)
	mux.HandleFunc("GET /settings", h.handleSettingsPage)
	mux.HandleFunc("POST /settings/pce", h.handleSavePCE)

	// Unified config page (all plugins)
	mux.HandleFunc("GET /config", h.handleConfigAll)
	mux.HandleFunc("POST /config", h.handleSaveConfigAll)

	// SSE log stream
	mux.HandleFunc("GET /api/plugins/{name}/logs", h.handleLogs)

	// Log download for issue filing
	mux.HandleFunc("GET /api/plugins/{name}/logs/download", h.handleLogDownload)

	// Runtime metrics
	mux.HandleFunc("GET /metrics", h.handleMetricsPage)
	mux.HandleFunc("GET /api/metrics", h.handleAPIMetrics)
	mux.HandleFunc("GET /api/metrics/{name}", h.handleAPIPluginMetrics)

	// Registry
	mux.HandleFunc("GET /registry", h.handleRegistryPage)
	mux.HandleFunc("GET /api/registry", h.handleAPIRegistry)
	mux.HandleFunc("POST /api/registry/install", h.handleAPIRegistryInstall)

	// Reports
	mux.HandleFunc("POST /api/reports/publish", h.handleReportPublish)
	mux.HandleFunc("POST /api/reports/test/{name}", h.handleReportTest)
	mux.HandleFunc("GET /api/reports", h.handleReportList)
	mux.HandleFunc("GET /api/reports/stats", h.handleReportStats)
	mux.HandleFunc("GET /reports", h.handleReportsPage)
	mux.HandleFunc("POST /api/outputs/add", h.handleOutputAdd)
	mux.HandleFunc("DELETE /api/outputs/{name}", h.handleOutputRemove)

	// Update check
	mux.HandleFunc("GET /api/plugins/updates", h.handleCheckUpdates)
	mux.HandleFunc("POST /api/plugins/update-all", h.handleUpdateAll)
	mux.HandleFunc("POST /api/plugins/{name}/update", h.handleUpdatePlugin)

	// Event webhook
	mux.HandleFunc("POST /api/events/trigger", h.handleEventTrigger)
	mux.HandleFunc("GET /api/events/stats", h.handleEventStats)

	// Reverse proxy to plugin UIs — handle all HTTP methods
	mux.Handle("/plugins/{name}/ui/", http.HandlerFunc(h.handlePluginProxy))

	// Health check — always unauthenticated
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})

	return mux
}

// WrappedRoutes returns the route handler wrapped with auth middleware if enabled.
// Callers should use this instead of Routes() to get the fully configured handler.
func (h *Handler) WrappedRoutes() http.Handler {
	mux := h.Routes()

	if h.deps.Config.Plugger.Auth.Enabled {
		auth := NewAuthMiddleware(&h.deps.Config.Plugger.Auth)
		auth.SetWebhookToken(h.deps.Config.EffectiveWebhookToken())
		mux.HandleFunc("GET /login", auth.HandleLogin)
		mux.HandleFunc("POST /login", auth.HandleLogin)
		mux.HandleFunc("POST /api/auth/logout", auth.HandleLogout)
		return auth.Wrap(mux)
	}

	return mux
}

// handleIndex renders the plugin list page.
func (h *Handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	plugins, err := h.deps.Store.List()
	if err != nil {
		h.serverError(w, "listing plugins", err)
		return
	}

	updates := updatesByName(loadUpdateCache(h.deps.Config.Plugger.DataDir))

	data := map[string]any{
		"Plugins": plugins,
		"Updates": updates,
		"Access":  h.accessLevels(plugins),
	}

	h.render(w, "layout.html", "plugins.html", data)
}

// handlePluginDetail renders the plugin detail page.
func (h *Handler) handlePluginDetail(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")

	p, err := h.deps.Store.Get(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// If fragment=status, return just the status fragment for htmx polling
	if r.URL.Query().Get("fragment") == "status" {
		t, err := template.New("").Funcs(funcMap).ParseFS(templateFS, "templates/plugin_detail.html")
		if err == nil {
			t.ExecuteTemplate(w, "plugin_status_fragment", p)
		}
		return
	}

	// Fetch README — try homepage first, fallback to well-known GitHub path
	readmeContent := ""
	homepage := ""
	if p.Metadata != nil && p.Metadata.Info != nil {
		homepage = p.Metadata.Info.Homepage
	}
	if homepage == "" {
		homepage = "https://github.com/illumio-community/illumio-plugger/tree/main/" + name
	}
	readmeContent = fetchReadme(name, homepage)

	data := map[string]any{
		"Plugin": p,
		"Readme": readmeContent,
		"Access": h.accessLevels([]*plugin.Plugin{p})[p.Name],
	}

	h.render(w, "layout.html", "plugin_detail.html", data)
}

// handleAPIListPlugins returns JSON list of all plugins.
func (h *Handler) handleAPIListPlugins(w http.ResponseWriter, r *http.Request) {
	plugins, err := h.deps.Store.List()
	if err != nil {
		h.serverError(w, "listing plugins", err)
		return
	}
	masked := make([]*plugin.Plugin, len(plugins))
	for i, p := range plugins {
		masked[i] = withoutSecrets(p)
	}
	h.json(w, http.StatusOK, masked)
}

// withoutSecrets is the plugin as the API shows it: the value of a secret
// setting, and of anything the plugin does not declare (plugger cannot tell
// what it is), is replaced by "***". The stored plugin is not changed.
func withoutSecrets(p *plugin.Plugin) *plugin.Plugin {
	if len(p.EnvOverrides) == 0 {
		return p
	}
	shown := make(map[string]bool)
	for _, s := range p.Settings() {
		shown[s.Name] = !s.Secret()
	}
	out := *p
	out.EnvOverrides = make(map[string]string, len(p.EnvOverrides))
	for name, value := range p.EnvOverrides {
		if shown[name] || value == "" {
			out.EnvOverrides[name] = value
		} else {
			out.EnvOverrides[name] = "***"
		}
	}
	return &out
}

// handleAPIGetPlugin returns JSON detail of a single plugin.
func (h *Handler) handleAPIGetPlugin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, err := h.deps.Store.Get(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h.json(w, http.StatusOK, withoutSecrets(p))
}

// render parses and executes templates fresh for each request.
func (h *Handler) render(w http.ResponseWriter, layout, page string, data any) {
	t, err := template.New("").Funcs(funcMap).ParseFS(templateFS, "templates/"+layout, "templates/"+page, "templates/plugin_row.html", "templates/plugin_config.html")
	if err != nil {
		h.serverError(w, "parsing templates", err)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, layout, data); err != nil {
		h.logger.Error("rendering template", "error", err)
	}
}

func (h *Handler) json(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// fetchReadme tries to get the plugin README from GitHub.
func fetchReadme(name, homepage string) string {
	// Convert GitHub tree URL to raw URL
	// https://github.com/illumio-community/illumio-plugger/tree/main/pce-health-monitor
	// → https://raw.githubusercontent.com/illumio-community/illumio-plugger/main/pce-health-monitor/README.md
	rawURL := ""
	if strings.Contains(homepage, "github.com") && strings.Contains(homepage, "/tree/") {
		rawURL = strings.Replace(homepage, "github.com", "raw.githubusercontent.com", 1)
		rawURL = strings.Replace(rawURL, "/tree/", "/", 1)
		rawURL += "/README.md"
	}
	if rawURL == "" {
		return ""
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil || resp.StatusCode != 200 {
		return ""
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return ""
	}
	return string(data)
}

func (h *Handler) serverError(w http.ResponseWriter, action string, err error) {
	h.logger.Error(action, "error", err)
	http.Error(w, "Internal server error", http.StatusInternalServerError)
}
