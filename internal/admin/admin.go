// Package admin serves /healthz, /readyz and /metrics.
package admin

import (
	"fmt"
	"net/http"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/server"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// Handler builds the admin mux. Metrics use the Prometheus text exposition
// format, written by hand to avoid a heavy dependency.
func Handler(store *core.Store[*config.Config], srv *server.Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if store.Load() == nil || !srv.Ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		var ver uint64
		if s := store.Load(); s != nil {
			ver = s.Version
		}
		m := func(name, typ, help string, v any) {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %v\n", name, help, name, typ, name, v)
		}
		m("diameter_dra_connections_accepted_total", "counter", "Accepted peer connections.", srv.Stats.Accepted.Load())
		m("diameter_dra_connections_active", "gauge", "Currently open peer connections.", srv.Stats.Active.Load())
		m("diameter_dra_messages_received_total", "counter", "Framed Diameter messages received.", srv.Stats.Messages.Load())
		m("diameter_dra_frame_errors_total", "counter", "Invalid frames received.", srv.Stats.FrameErrs.Load())
		m("diameter_dra_connections_rejected_total", "counter", "Peers refused by the allowlist.", srv.Stats.Rejected.Load())
		m("diameter_dra_connections_overflow_total", "counter", "Connections refused by the connection cap.", srv.Stats.Overflow.Load())
		m("diameter_dra_config_version", "gauge", "Current config snapshot version.", ver)
		m("diameter_dra_config_reload_errors_total", "counter", "Rejected config updates.", store.Errors())
	})
	return mux
}

// NewServer returns an http.Server with conservative timeouts.
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
}
