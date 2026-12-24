package dashboard

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// plainHTTPPaths are the calls plugin containers make to plugger. Containers
// are given PLUGGER_URL as plain http://, and they cannot be asked to trust a
// self-signed certificate, so these stay reachable without TLS on the same
// port. Both have their own token check; neither reads anything back.
var plainHTTPPaths = map[string]bool{
	"POST /api/reports/publish": true,
	"POST /api/events/trigger":  true,
	"GET /healthz":              true,
}

// ServeTLS serves handler over HTTPS on ln. A connection that does not start a
// TLS handshake is answered as plain HTTP: the plugin calls in plainHTTPPaths
// are served, everything else is redirected to https://.
func ServeTLS(ln net.Listener, certFile, keyFile string, handler http.Handler) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	split := newSplitListener(ln)
	go split.run()

	plain := &http.Server{
		Handler:           plainHandler(handler),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go plain.Serve(split.plain)

	secure := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		},
	}
	// ServeTLS (not Serve over a tls.Listener) keeps HTTP/2 on.
	return secure.ServeTLS(split.secure, "", "")
}

func plainHandler(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if plainHTTPPaths[r.Method+" "+r.URL.Path] {
			handler.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	})
}

// splitListener hands each accepted connection to one of two listeners,
// depending on whether its first byte opens a TLS handshake.
type splitListener struct {
	net.Listener
	secure *chanListener
	plain  *chanListener
}

func newSplitListener(ln net.Listener) *splitListener {
	done := make(chan struct{})
	var once sync.Once
	closeAll := func() error {
		once.Do(func() { close(done) })
		return ln.Close()
	}
	return &splitListener{
		Listener: ln,
		secure:   &chanListener{conns: make(chan net.Conn), done: done, addr: ln.Addr(), close: closeAll},
		plain:    &chanListener{conns: make(chan net.Conn), done: done, addr: ln.Addr(), close: closeAll},
	}
}

// tlsHandshakeRecord is the first byte of every TLS connection.
const tlsHandshakeRecord = 0x16

func (s *splitListener) run() {
	defer s.secure.close()
	for {
		conn, err := s.Listener.Accept()
		if err != nil {
			return
		}
		// Look at the first byte off the accept loop: a client that connects
		// and sends nothing must not hold up the others.
		go func() {
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReader(conn)
			first, err := br.Peek(1)
			if err != nil {
				conn.Close()
				return
			}
			conn.SetReadDeadline(time.Time{})
			target := s.plain
			if first[0] == tlsHandshakeRecord {
				target = s.secure
			}
			select {
			case target.conns <- &peekedConn{Conn: conn, r: br}:
			case <-target.done:
				conn.Close()
			}
		}()
	}
}

// peekedConn reads through the buffer that already holds the first byte.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// chanListener is a net.Listener fed from a channel.
type chanListener struct {
	conns chan net.Conn
	done  chan struct{}
	addr  net.Addr
	close func() error
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, errors.New("listener closed")
	}
}

func (l *chanListener) Close() error   { return l.close() }
func (l *chanListener) Addr() net.Addr { return l.addr }
