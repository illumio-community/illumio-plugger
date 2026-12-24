package dashboard

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/illumio/plugger/internal/config"
)

func scopeAuth() (*AuthMiddleware, map[string]int, http.Handler) {
	auth := NewAuthMiddleware(&config.AuthConfig{
		Enabled:   true,
		MasterKey: "mk_master",
		Keys: []config.APIKeyConfig{
			{Key: "pk_reader", Name: "reader", Access: "read", Dashboard: true},
			{Key: "pk_writer", Name: "writer", Access: "write", Dashboard: true},
		},
	})
	auth.SetWebhookToken("whk_token")
	calls := map[string]int{}
	mux := http.NewServeMux()
	for _, route := range []string{
		"POST /api/reports/publish", "POST /api/events/trigger", "POST /config",
		"POST /api/registry/install", "POST /api/outputs/add", "DELETE /api/outputs/{name}",
		"POST /api/reports/test/{name}", "POST /api/auth/logout", "GET /reports", "GET /api/reports",
	} {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) { calls[r.Method+" "+r.URL.Path]++ })
	}
	return auth, calls, auth.Wrap(mux)
}

func status(h http.Handler, method, path, bearer string) int {
	req := httptest.NewRequest(method, path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// Plugins sign their reports with the webhook token, which is not an API key.
// With sign-in on, those calls must still arrive; the token opens nothing else.
func TestWebhookTokenOpensThePluginEndpointsOnly(t *testing.T) {
	_, calls, h := scopeAuth()

	for _, path := range []string{"/api/reports/publish", "/api/events/trigger"} {
		if got := status(h, http.MethodPost, path, "whk_token"); got != 200 {
			t.Errorf("POST %s with the webhook token = %d, want 200", path, got)
		}
		if got := status(h, http.MethodPost, path, "wrong"); got != 401 {
			t.Errorf("POST %s with a wrong token = %d, want 401", path, got)
		}
		if got := status(h, http.MethodPost, path, ""); got != 401 {
			t.Errorf("POST %s without a token = %d, want 401", path, got)
		}
	}
	if got := status(h, http.MethodPost, "/api/events/trigger?token=whk_token", ""); got != 200 {
		t.Errorf("POST /api/events/trigger with ?token= = %d, want 200", got)
	}
	if calls["POST /api/reports/publish"] != 1 {
		t.Errorf("report handler ran %d times, want 1", calls["POST /api/reports/publish"])
	}

	if got := status(h, http.MethodGet, "/api/reports", "whk_token"); got != 401 {
		t.Errorf("GET /api/reports with the webhook token = %d, want 401", got)
	}
	// A page (not an API call) sends whoever is not signed in to the login form.
	if got := status(h, http.MethodPost, "/config", "whk_token"); got != http.StatusSeeOther {
		t.Errorf("POST /config with the webhook token = %d, want a redirect to the login", got)
	}
}

// A read key may look at the dashboard. Changing something that is not one
// plugin's own (all-plugin settings, registry installs, outputs) takes a write key.
func TestDashboardWideChangesTakeAWriteKey(t *testing.T) {
	_, calls, h := scopeAuth()
	changes := [][2]string{
		{http.MethodPost, "/config"},
		{http.MethodPost, "/api/registry/install"},
		{http.MethodPost, "/api/outputs/add"},
		{http.MethodDelete, "/api/outputs/soc"},
		{http.MethodPost, "/api/reports/test/soc"},
	}
	for _, c := range changes {
		if got := status(h, c[0], c[1], "pk_reader"); got != 403 {
			t.Errorf("%s %s with a read key = %d, want 403", c[0], c[1], got)
		}
		if calls[c[0]+" "+c[1]] != 0 {
			t.Errorf("%s %s was carried out with a read key", c[0], c[1])
		}
		if got := status(h, c[0], c[1], "pk_writer"); got != 200 {
			t.Errorf("%s %s with a write key = %d, want 200", c[0], c[1], got)
		}
		if got := status(h, c[0], c[1], "mk_master"); got != 200 {
			t.Errorf("%s %s with the master key = %d, want 200", c[0], c[1], got)
		}
	}

	// Reading, signing out and publishing a report stay open to a read key.
	for _, c := range [][2]string{
		{http.MethodGet, "/reports"}, {http.MethodPost, "/api/auth/logout"}, {http.MethodPost, "/api/reports/publish"},
	} {
		if got := status(h, c[0], c[1], "pk_reader"); got != 200 {
			t.Errorf("%s %s with a read key = %d, want 200", c[0], c[1], got)
		}
	}
}
