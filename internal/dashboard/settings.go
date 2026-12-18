package dashboard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/illumio/plugger/internal/config"
)

// settingsMu serializes writes of the config file from the settings page.
var settingsMu sync.Mutex

// SetConfigPath tells the dashboard which config file the settings page edits.
func (h *Handler) SetConfigPath(path string) {
	h.configPath = path
}

// SetReloader attaches the daemon's reload (re-read the config file, restart
// every plugin). Without it the settings page saves and leaves restarts to the
// operator.
func (h *Handler) SetReloader(fn func()) {
	h.reloader = fn
}

// settingsView is what the settings page renders. It never carries the API secret.
type settingsView struct {
	Host       string
	Port       int
	OrgID      int
	APIKey     string
	HasSecret  bool
	SkipVerify bool

	ConfigPath  string
	DataDir     string
	AuthEnabled bool
	Daemon      bool

	Message string
	Error   string
}

func (h *Handler) settingsView(pce config.PCEConfig) settingsView {
	cfg := h.deps.Config
	return settingsView{
		Host:        pce.Host,
		Port:        pce.Port,
		OrgID:       pce.OrgID,
		APIKey:      pce.APIKey,
		HasSecret:   cfg.PCE.APISecret != "",
		SkipVerify:  cfg.PCE.TLSSkipVerify,
		ConfigPath:  h.configPath,
		DataDir:     cfg.Plugger.DataDir,
		AuthEnabled: cfg.Plugger.Auth.Enabled,
		Daemon:      h.reloader != nil,
	}
}

func (h *Handler) handleSettingsPage(w http.ResponseWriter, r *http.Request) {
	h.render(w, "layout.html", "settings.html", h.settingsView(h.deps.Config.PCE))
}

// handleSavePCE tests or saves the PCE connection entered on the settings page.
func (h *Handler) handleSavePCE(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "Cross-site request refused", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}

	current := h.deps.Config.PCE
	entered := config.PCEConfig{
		Host:   strings.TrimSpace(r.FormValue("host")),
		APIKey: strings.TrimSpace(r.FormValue("api_key")),
	}
	entered.Port, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	entered.OrgID, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("org_id")))

	pce, problem := resolvePCE(current, entered, strings.TrimSpace(r.FormValue("api_secret")))
	if problem != "" {
		view := h.settingsView(entered)
		view.Error = problem
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "layout.html", "settings.html", view)
		return
	}

	view := h.settingsView(pce)
	switch r.FormValue("action") {
	case "test":
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if ok, msg := testPCEConnection(ctx, pce); ok {
			view.Message = msg + " Nothing was saved."
		} else {
			view.Error = msg + " Nothing was saved."
		}
	default:
		if h.configPath == "" {
			view.Error = "This dashboard does not know its config file, so the settings cannot be saved here."
			break
		}
		settingsMu.Lock()
		err := config.UpdatePCE(h.configPath, pce)
		if err == nil {
			h.deps.Config.PCE = pce
		}
		settingsMu.Unlock()
		if err != nil {
			h.logger.Error("saving PCE settings", "error", err)
			view.Error = "Could not save: " + err.Error()
			break
		}
		h.logger.Info("PCE settings updated from the dashboard",
			"host", pce.Host, "port", pce.Port, "org", pce.OrgID)
		view = h.settingsView(pce)
		if h.reloader != nil {
			h.reloader()
			view.Message = "Saved. All plugins are restarting with the new PCE connection."
		} else {
			view.Message = "Saved. Restart the running plugins to apply the new PCE connection."
		}
	}
	h.render(w, "layout.html", "settings.html", view)
}

// resolvePCE validates the entered connection and decides which secret goes
// with it. A blank secret keeps the stored one only while host and API key are
// unchanged: the stored secret is never sent to a host, or paired with a key,
// that it was not entered for. The second result is what is wrong with the
// input, in words for the page; it is empty when the connection is usable.
func resolvePCE(current, entered config.PCEConfig, secret string) (config.PCEConfig, string) {
	host, port, err := config.ParsePCEAddress(entered.Host, entered.Port)
	if err != nil {
		return entered, err.Error() + "."
	}
	pce := current
	pce.Host, pce.Port, pce.OrgID, pce.APIKey = host, port, entered.OrgID, entered.APIKey
	if pce.OrgID < 1 {
		return pce, "Org ID must be a positive number."
	}
	if pce.APIKey == "" {
		return pce, "API key is required."
	}
	switch {
	case secret != "":
		pce.APISecret = secret
	case current.APISecret != "" && strings.EqualFold(host, current.Host) && pce.APIKey == current.APIKey:
		pce.APISecret = current.APISecret
	default:
		return pce, "Enter the API secret. It is needed whenever the PCE host or the API key changes."
	}
	return pce, ""
}

// testPCEConnection makes one authenticated, read-only call to the PCE and says
// in plain words how it went.
func testPCEConnection(ctx context.Context, pce config.PCEConfig) (bool, string) {
	target := url.URL{
		Scheme:   "https",
		Host:     net.JoinHostPort(pce.Host, strconv.Itoa(pce.Port)),
		Path:     fmt.Sprintf("/api/v2/orgs/%d/labels", pce.OrgID),
		RawQuery: "max_results=1",
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return false, "The PCE address is not valid."
	}
	req.SetBasicAuth(pce.APIKey, pce.APISecret)
	req.Header.Set("Accept", "application/json")

	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: pce.TLSSkipVerify, MinVersion: tls.VersionTLS12},
		},
		// The credentials are for this PCE only: never follow it elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return false, "The PCE answered, but its TLS certificate could not be verified: " + certErr.Err.Error() + "."
		}
		return false, fmt.Sprintf("Could not reach %s: %s.", target.Host, shortNetError(err))
	}
	defer resp.Body.Close()

	where := fmt.Sprintf("%s, org %d", target.Host, pce.OrgID)
	switch {
	case resp.StatusCode == http.StatusOK:
		return true, "Connected to " + where + "."
	case resp.StatusCode == http.StatusUnauthorized:
		return false, "The PCE at " + target.Host + " rejected the API key or secret (HTTP 401)."
	case resp.StatusCode == http.StatusForbidden:
		return false, fmt.Sprintf("The API key is valid but may not read org %d (HTTP 403).", pce.OrgID)
	case resp.StatusCode == http.StatusNotFound:
		return false, fmt.Sprintf("%s answered, but org %d was not found (HTTP 404).", target.Host, pce.OrgID)
	default:
		return false, fmt.Sprintf("%s answered with HTTP %d.", target.Host, resp.StatusCode)
	}
}

// shortNetError drops the request URL that net/http wraps around an error.
func shortNetError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return err.Error()
}

// sameOrigin reports whether a state-changing request comes from the dashboard
// itself. A browser sends Origin on cross-site form posts, so a page on another
// site cannot change the settings through a visitor's browser.
func sameOrigin(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		return err == nil && u.Host == r.Host
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		return true
	}
	return false
}
