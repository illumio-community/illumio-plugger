package cli

import (
	"encoding/json"
	"net"
	"net/http"
	"testing"

	"github.com/illumio/plugger/internal/config"
	"github.com/illumio/plugger/internal/dashboard"
)

// "plugger output test" must reach a dashboard that serves HTTPS with the
// certificate plugger init generated, and one that asks for a key.
func TestOutputTestReachesATLSDashboardWithAuthentication(t *testing.T) {
	dataDir := t.TempDir()
	cert, key, err := config.GenerateSelfSignedCert(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/reports/test/{name}", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		json.NewEncoder(w).Encode(map[string]string{"status": "delivered"})
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go dashboard.ServeTLS(ln, cert, key, mux)

	cfg := &config.Config{}
	cfg.Plugger.DataDir = dataDir
	cfg.Plugger.TLS.Enabled = true
	cfg.Plugger.Auth.Enabled = true
	cfg.Plugger.Auth.MasterKey = "pk_master_test"

	status, errMsg, err := sendTestRequest(cfg, ln.Addr().String(), "soc-slack")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if status != "delivered" || errMsg != "" {
		t.Fatalf("status=%q error=%q, want delivered", status, errMsg)
	}
	if gotAuth != "Bearer pk_master_test" {
		t.Fatalf("Authorization = %q, want the master key", gotAuth)
	}
}

func TestDashboardURLFollowsTheTLSSetting(t *testing.T) {
	cfg := &config.Config{}
	if got := dashboardURL(cfg, "127.0.0.1:8800", "/x"); got != "http://127.0.0.1:8800/x" {
		t.Errorf("TLS off: %s", got)
	}
	cfg.Plugger.TLS.Enabled = true
	if got := dashboardURL(cfg, "127.0.0.1:8800", "/x"); got != "https://127.0.0.1:8800/x" {
		t.Errorf("TLS on: %s", got)
	}
}
