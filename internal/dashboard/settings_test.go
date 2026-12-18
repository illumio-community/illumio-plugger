package dashboard

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/illumio/plugger/internal/config"
)

const storedSecret = "s3cr3t-stored-value"

func settingsHandler(t *testing.T) (*Handler, string, *int) {
	t.Helper()
	h := newTestHandler(t, stubRuntime{})
	h.deps.Config.PCE = config.PCEConfig{Host: "old.example.com", Port: 8443, OrgID: 1,
		APIKey: "api_old", APISecret: storedSecret, TLSSkipVerify: true}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := config.UpdatePCE(path, h.deps.Config.PCE); err != nil {
		t.Fatal(err)
	}
	h.SetConfigPath(path)
	reloads := 0
	h.SetReloader(func() { reloads++ })
	return h, path, &reloads
}

func postSettings(h *Handler, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/settings/pce", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.Routes().ServeHTTP(rec, req)
	return rec
}

func form(host, port, org, key, secret, action string) url.Values {
	return url.Values{"host": {host}, "port": {port}, "org_id": {org}, "api_key": {key},
		"api_secret": {secret}, "action": {action}}
}

func fileContains(t *testing.T, path, s string) bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(raw), s)
}

func TestSettingsPage_ShowsTheConnectionButNeverTheSecret(t *testing.T) {
	h, _, _ := settingsHandler(t)
	rec := httptest.NewRecorder()
	h.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`value="old.example.com"`, `value="8443"`, `value="api_old"`,
		"Stored. Leave empty to keep it", "Save and restart plugins", `href="/settings"`} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing %q", want)
		}
	}
	if strings.Contains(body, storedSecret) {
		t.Error("the stored API secret is in the page")
	}
}

func TestSavePCE_NewHostAndKeysAreWrittenAndPluginsReload(t *testing.T) {
	h, path, reloads := settingsHandler(t)
	rec := postSettings(h, form("https://new.example.com:443/", "8443", "7", "api_new", "new-secret", "save"), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	want := config.PCEConfig{Host: "new.example.com", Port: 443, OrgID: 7, APIKey: "api_new",
		APISecret: "new-secret", TLSSkipVerify: true}
	if h.deps.Config.PCE != want {
		t.Errorf("in-memory pce = %+v, want %+v", h.deps.Config.PCE, want)
	}
	if !fileContains(t, path, `host: "new.example.com"`) || !fileContains(t, path, "new-secret") ||
		fileContains(t, path, storedSecret) {
		t.Error("config file does not hold exactly the new connection")
	}
	if *reloads != 1 {
		t.Errorf("reloads = %d, want 1", *reloads)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "All plugins are restarting") {
		t.Error("no confirmation shown")
	}
	if strings.Contains(body, "new-secret") {
		t.Error("the secret just entered is echoed back")
	}
}

func TestSavePCE_BlankSecretIsKeptOnlyForTheSameHostAndKey(t *testing.T) {
	h, path, reloads := settingsHandler(t)

	// org changes, host and key stay: the stored secret stays with them
	rec := postSettings(h, form("old.example.com", "8443", "3", "api_old", "", "save"), nil)
	if rec.Code != http.StatusOK || h.deps.Config.PCE.OrgID != 3 || h.deps.Config.PCE.APISecret != storedSecret {
		t.Fatalf("org change with blank secret: status %d, pce %+v", rec.Code, h.deps.Config.PCE)
	}

	// a new host, or a new key, must come with its own secret
	for _, f := range []url.Values{
		form("attacker.example.net", "8443", "3", "api_old", "", "save"),
		form("old.example.com", "8443", "3", "api_other", "", "save"),
		form("attacker.example.net", "8443", "3", "api_old", "", "test"),
	} {
		rec := postSettings(h, f, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%v: status = %d, want 400", f, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "Enter the API secret") {
			t.Errorf("%v: no explanation shown", f)
		}
	}
	if h.deps.Config.PCE.Host != "old.example.com" || h.deps.Config.PCE.APIKey != "api_old" {
		t.Errorf("a refused change was applied: %+v", h.deps.Config.PCE)
	}
	if fileContains(t, path, "attacker") || fileContains(t, path, "api_other") {
		t.Error("a refused change reached the config file")
	}
	if *reloads != 1 {
		t.Errorf("reloads = %d, want 1 (only the accepted save)", *reloads)
	}
}

func TestSavePCE_InvalidInputIsRefused(t *testing.T) {
	h, _, reloads := settingsHandler(t)
	for name, f := range map[string]url.Values{
		"no host":   form("", "8443", "1", "api_old", "x", "save"),
		"bad host":  form("pce example", "8443", "1", "api_old", "x", "save"),
		"bad port":  form("old.example.com", "0", "1", "api_old", "x", "save"),
		"bad org":   form("old.example.com", "8443", "0", "api_old", "x", "save"),
		"no key":    form("old.example.com", "8443", "1", "", "x", "save"),
		"html host": form(`"><script>alert(1)</script>`, "8443", "1", "api_old", "x", "save"),
	} {
		rec := postSettings(h, f, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "<script>alert(1)</script>") {
			t.Errorf("%s: input reflected without escaping", name)
		}
	}
	if *reloads != 0 || h.deps.Config.PCE.Host != "old.example.com" {
		t.Error("invalid input changed the configuration")
	}
}

func TestSavePCE_CrossSiteRequestsAreRefused(t *testing.T) {
	h, _, reloads := settingsHandler(t)
	f := form("evil.example.net", "8443", "1", "api_evil", "evil", "save")
	for name, headers := range map[string]map[string]string{
		"other origin":     {"Origin": "https://evil.example.net"},
		"cross-site fetch": {"Sec-Fetch-Site": "cross-site"},
	} {
		if rec := postSettings(h, f, headers); rec.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", name, rec.Code)
		}
	}
	if *reloads != 0 || h.deps.Config.PCE.Host != "old.example.com" {
		t.Error("a cross-site request changed the configuration")
	}
	// the dashboard's own form (same origin) is accepted
	rec := postSettings(h, form("old.example.com", "8443", "2", "api_old", "", "save"),
		map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"})
	if rec.Code != http.StatusOK || h.deps.Config.PCE.OrgID != 2 {
		t.Errorf("same-origin save: status %d, org %d", rec.Code, h.deps.Config.PCE.OrgID)
	}
}

// The test button calls the PCE with what was entered and saves nothing.
func TestTestPCE_ReportsWhatThePCEAnswers(t *testing.T) {
	var gotUser, gotPass, gotPath string
	status := http.StatusOK
	pce := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, _ = r.BasicAuth()
		gotPath = r.URL.RequestURI()
		if status == http.StatusFound {
			http.Redirect(w, r, "https://elsewhere.example.net/", status)
			return
		}
		w.WriteHeader(status)
		w.Write([]byte("[]"))
	}))
	defer pce.Close()
	host, portStr, _ := net.SplitHostPort(pce.Listener.Addr().String())

	h, path, reloads := settingsHandler(t)
	f := form(host, portStr, "9", "api_new", "entered-secret", "test")

	rec := postSettings(h, f, nil)
	if !strings.Contains(rec.Body.String(), "Connected to "+net.JoinHostPort(host, portStr)+", org 9") {
		t.Errorf("no success message: %s", rec.Body.String())
	}
	if gotUser != "api_new" || gotPass != "entered-secret" || gotPath != "/api/v2/orgs/9/labels?max_results=1" {
		t.Errorf("PCE got user=%q pass=%q path=%q", gotUser, gotPass, gotPath)
	}

	for code, want := range map[int]string{
		http.StatusUnauthorized: "rejected the API key or secret",
		http.StatusForbidden:    "may not read org 9",
		http.StatusNotFound:     "org 9 was not found",
		http.StatusBadGateway:   "answered with HTTP 502",
		http.StatusFound:        "answered with HTTP 302", // a redirect is not followed with the credentials
	} {
		status = code
		if body := postSettings(h, f, nil).Body.String(); !strings.Contains(body, want) {
			t.Errorf("HTTP %d: message %q not shown", code, want)
		}
	}

	if *reloads != 0 || h.deps.Config.PCE.Host != "old.example.com" || fileContains(t, path, "api_new") {
		t.Error("a connection test changed the configuration")
	}

	// certificate verification is honoured when pce.tlsSkipVerify is off
	h.deps.Config.PCE.TLSSkipVerify = false
	status = http.StatusOK
	if body := postSettings(h, f, nil).Body.String(); !strings.Contains(body, "certificate could not be verified") {
		t.Errorf("unverifiable certificate not reported: %s", body)
	}

	// an unreachable PCE is reported, without the secret
	closed := strconv.Itoa(freePort(t))
	body := postSettings(h, form("127.0.0.1", closed, "9", "api_new", "entered-secret", "test"), nil).Body.String()
	if !strings.Contains(body, "Could not reach 127.0.0.1:"+closed) || strings.Contains(body, "entered-secret") {
		t.Errorf("unreachable PCE: %s", body)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestSavePCE_WithoutADaemonAsksForARestart(t *testing.T) {
	h, _, _ := settingsHandler(t)
	h.SetReloader(nil)
	rec := postSettings(h, form("old.example.com", "8443", "5", "api_old", "", "save"), nil)
	if !strings.Contains(rec.Body.String(), "Restart the running plugins") || h.deps.Config.PCE.OrgID != 5 {
		t.Errorf("standalone dashboard save: %s", rec.Body.String())
	}
}

// With sign-in on, reading the settings takes dashboard access and changing
// them takes a write key.
func TestSettings_ChangingThemTakesAWriteKey(t *testing.T) {
	h, _, reloads := settingsHandler(t)
	auth := NewAuthMiddleware(&config.AuthConfig{
		Enabled:   true,
		MasterKey: "mk_master",
		Keys: []config.APIKeyConfig{
			{Key: "pk_reader", Name: "reader", Access: "read", Dashboard: true},
			{Key: "pk_writer", Name: "writer", Access: "write", Dashboard: true},
			{Key: "pk_scoped", Name: "scoped", Dashboard: true, Plugins: map[string]string{"traffic-reporter": "write"}},
			{Key: "pk_headless", Name: "headless", Access: "write", Dashboard: false},
		},
	})
	wrapped := auth.Wrap(h.Routes())
	do := func(method, key string) int {
		var req *http.Request
		if method == http.MethodPost {
			req = httptest.NewRequest(method, "/settings/pce",
				strings.NewReader(form("old.example.com", "8443", "4", "api_old", "", "save").Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req = httptest.NewRequest(method, "/settings", nil)
		}
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		return rec.Code
	}

	for key, want := range map[string]int{"pk_reader": 403, "pk_scoped": 403, "pk_headless": 403, "": 303} {
		if got := do(http.MethodPost, key); got != want {
			t.Errorf("POST with %q: status = %d, want %d", key, got, want)
		}
	}
	if *reloads != 0 || h.deps.Config.PCE.OrgID != 1 {
		t.Fatal("a key without write access changed the settings")
	}
	if got := do(http.MethodGet, "pk_reader"); got != http.StatusOK {
		t.Errorf("GET with a read key: status = %d, want 200", got)
	}
	for _, key := range []string{"pk_writer", "mk_master"} {
		if got := do(http.MethodPost, key); got != http.StatusOK {
			t.Errorf("POST with %q: status = %d, want 200", key, got)
		}
	}
	if *reloads != 2 || h.deps.Config.PCE.OrgID != 4 {
		t.Errorf("write keys: reloads = %d, org = %d", *reloads, h.deps.Config.PCE.OrgID)
	}
}
