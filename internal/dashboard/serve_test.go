package dashboard

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/illumio/plugger/internal/config"
)

// startTLS serves handler the way "plugger run" does with TLS on, and returns
// the host:port it listens on.
func startTLS(t *testing.T, handler http.Handler) string {
	t.Helper()
	cert, key, err := config.GenerateSelfSignedCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go ServeTLS(ln, cert, key, handler)
	return ln.Addr().String()
}

func noRedirectClient() *http.Client {
	return &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Plugin containers are given a plain-HTTP PLUGGER_URL. With TLS on, the calls
// plugins make must still arrive; everything else on plain HTTP is sent to HTTPS.
func TestTLSPortStillTakesPluginCallsOverPlainHTTP(t *testing.T) {
	var published, stopped atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/reports/publish", func(w http.ResponseWriter, r *http.Request) {
		published.Add(1)
		io.WriteString(w, `{"status":"accepted"}`)
	})
	mux.HandleFunc("POST /api/events/trigger", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"status":"ok"}`) })
	mux.HandleFunc("POST /api/plugins/demo/stop", func(w http.ResponseWriter, r *http.Request) { stopped.Add(1) })
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "dashboard") })
	addr := startTLS(t, mux)
	client := noRedirectClient()

	// HTTPS serves everything.
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("https GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "dashboard" {
		t.Fatalf("https GET / = %d %q, want 200 dashboard", resp.StatusCode, body)
	}

	// HTTP/2 stays available, as it was with ListenAndServeTLS.
	h2 := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}}
	resp, err = h2.Get("https://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("https GET /healthz over HTTP/2: %v", err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("protocol = %s, want HTTP/2", resp.Proto)
	}

	// Plain HTTP: what plugins call is served.
	for _, path := range []string{"/api/reports/publish", "/api/events/trigger"} {
		resp, err = client.Post("http://"+addr+path, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("http POST %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("http POST %s = %d, want 200", path, resp.StatusCode)
		}
	}
	if published.Load() != 1 {
		t.Fatalf("the report handler ran %d times, want 1", published.Load())
	}
	resp, err = client.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("http GET /healthz = %d, want 200", resp.StatusCode)
	}

	// Plain HTTP: the dashboard is redirected to HTTPS.
	resp, err = client.Get("http://" + addr + "/?x=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if want := "https://" + addr + "/?x=1"; resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != want {
		t.Fatalf("http GET / = %d Location %q, want 307 to %s", resp.StatusCode, resp.Header.Get("Location"), want)
	}

	// Plain HTTP: an action is not carried out.
	resp, err = client.Post("http://"+addr+"/api/plugins/demo/stop", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if stopped.Load() != 0 {
		t.Fatal("a plugin action was carried out over plain HTTP")
	}
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("http POST of an action = %d, want a redirect to HTTPS", resp.StatusCode)
	}
}

// A client that connects and says nothing must not hold up the others.
func TestSilentConnectionDoesNotBlockTheListener(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	addr := startTLS(t, mux)

	silent, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	resp, err := noRedirectClient().Get("https://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("https request while another connection is silent: %v", err)
	}
	resp.Body.Close()
}
