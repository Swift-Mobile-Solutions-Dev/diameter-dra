// Command diameter-dra is an S6a/S6d Diameter Routing Agent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/admin"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/peer"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/router"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/security"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/server"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/yamlprovider"
	corepeer "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "diameter-dra:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("diameter-dra", flag.ContinueOnError)
	path := fs.String("config", "configs/example.yaml", "path to YAML configuration")
	validate := fs.Bool("validate", false, "validate the configuration and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *validate {
		raw, err := os.ReadFile(*path)
		if err != nil {
			return err
		}
		c, err := config.Parse(raw)
		if err != nil {
			return err
		}
		if err := c.Validate(); err != nil {
			return err
		}
		fmt.Println("configuration OK")
		return nil
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The provider reloads on SIGHUP and file changes (incl. ConfigMap swaps),
	// keeping the last-known-good snapshot on any error.
	store := core.NewStore[*config.Config]()
	prov := yamlprovider.New(*path, store, config.Parse, yamlprovider.WithLogger(log))
	if err := prov.Start(ctx); err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	snap := store.Load()

	rt := snap.Value.Diameter.Routing
	registry := corepeer.NewRegistry()
	met := metrics.New()
	met.Peers = registry.List
	rtr := router.New(router.Options{
		Guard:      security.New(),
		Metrics:    met,
		LocalHost:  snap.Value.Diameter.OriginHost,
		LocalRealm: snap.Value.Diameter.OriginRealm,
		Source: func() *config.Config {
			if s := store.Load(); s != nil {
				return s.Value
			}
			return nil
		},
		TTL:        rt.TransactionTTL,
		MaxPending: rt.MaxPending,
		BindingTTL: rt.BindingTTL,
		Log:        log,
	})
	go rtr.Run(ctx)
	mgr := peer.NewManager(peer.Config{
		Local:     peer.LocalFromConfig(snap.Value),
		Authorize: peer.StoreAuthorizer(store),
		Registry:  registry,
		Handler:   rtr.HandleSession,
		Log:       log,
	})
	met.Pending = rtr.Pending
	rtr.SetDirectory(router.ManagerDirectory(mgr))
	srv := server.New(log, store)
	srv.SetPeerManager(mgr)
	if err := srv.Start(ctx, snap.Value); err != nil {
		return err
	}

	var httpSrv *http.Server
	if addr := snap.Value.Admin.Listen; addr != "" {
		httpSrv = admin.NewServer(addr, admin.Handler(store, srv,
			admin.WithMetrics(met), admin.WithRouteLookup(rtr.Lookup)))
		go func() {
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("admin server failed", "err", err)
			}
		}()
	}
	log.Info("diameter-dra started", "config_version", snap.Version)

	<-ctx.Done()
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if httpSrv != nil {
		_ = httpSrv.Shutdown(sctx)
	}
	srv.Close()
	return nil
}
