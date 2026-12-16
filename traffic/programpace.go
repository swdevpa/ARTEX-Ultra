package traffic

import (
	"crypto/subtle"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// PacePath is the request path of the pace service: a sandbox egress proxy
// asks it for one slot of the programme rate before it opens a raw TCP
// connection (SOCKS5) to a target, so raw connections and HTTP requests share
// one ceiling across every task. The proxy sends the capture token in
// PaceTokenHeader and the target host in the "host" query parameter.
const (
	PacePath        = "/v1/pace"
	PaceTokenHeader = "X-Artex-Capture-Token"
)

// paceHandler answers a pace request once the target policy's limiter admits
// it: 204 at once for a host outside the policy, 204 after the wait for one
// under it, 403 for a host a programme profile excludes, 401 without the
// capture token, 503 on shutdown.
func (t *Traffic) paceHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PacePath || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		token := r.Header.Get(PaceTokenHeader)
		if t.captureToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(t.captureToken)) != 1 {
			http.Error(w, "capture token required", http.StatusUnauthorized)
			return
		}
		host := strings.TrimSpace(r.URL.Query().Get("host"))
		if host == "" {
			http.Error(w, "host required", http.StatusBadRequest)
			return
		}
		p := t.target.Load()
		if p != nil && p.prog != nil {
			if out, why := p.prog.OutOfScopeHost(host); out {
				http.Error(w, why, http.StatusForbidden)
				return
			}
		}
		if !p.applies(host) || p.limiter == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !p.limiter.wait(t.closed) {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// StartPace serves the pace service on addr until Close. It is meant for the
// capture network only: compose publishes no port for it.
func (t *Traffic) StartPace(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: t.paceHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if t.closed != nil {
			<-t.closed
			_ = srv.Close()
		}
	}()
	slog.Info("[traffic] pace service for raw task connections", "addr", addr)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
