package admin

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/server"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

func get(h http.Handler, path string) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec.Code, rec.Body.String()
}

func TestEndpoints(t *testing.T) {
	store := core.NewStore[*config.Config]()
	srv := server.New(slog.New(slog.NewTextHandler(io.Discard, nil)), store)
	h := Handler(store, srv)

	if c, _ := get(h, "/healthz"); c != 200 {
		t.Fatalf("healthz %d", c)
	}
	if c, _ := get(h, "/readyz"); c != 503 {
		t.Fatalf("readyz before start %d", c)
	}

	cfg := &config.Config{Diameter: config.Diameter{
		OriginHost: "dra.example.org", OriginRealm: "example.org",
		Listeners: []config.Listener{{Name: "t", Transport: "tcp", Addresses: []string{"127.0.0.1"}, Port: 0}},
	}}
	if _, err := store.Update(cfg, []byte("x")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if c, _ := get(h, "/readyz"); c != 200 {
		t.Fatalf("readyz after start %d", c)
	}
	_, body := get(h, "/metrics")
	if !strings.Contains(body, "diameter_dra_config_version 1") {
		t.Fatalf("metrics: %s", body)
	}
	cancel()
	srv.Close()
	if c, _ := get(h, "/readyz"); c != 503 {
		t.Fatalf("readyz after close %d", c)
	}
}
