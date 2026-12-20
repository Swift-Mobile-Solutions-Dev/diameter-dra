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
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/connector"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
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
	// ctx is deliberately not tied to the termination signals: shutdown is a
	// staged drain (see drain below) and peers must keep running meanwhile.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)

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
		// Transactions waiting on a peer that just disconnected are rerouted
		// (or failed fast) instead of waiting for the transaction TTL.
		OnClose: func(s *peer.Session) { rtr.PeerDown(s.Name()) },
		Log:     log,
	})
	met.Pending = rtr.Pending
	met.Overload = rtr.OverloadedPeers
	met.LocalOverloaded = rtr.LocalOverloaded
	rtr.SetDirectory(router.ManagerDirectory(mgr))
	srv := server.New(log, store)
	srv.SetPeerManager(mgr)
	if err := srv.Start(ctx, snap.Value); err != nil {
		return err
	}

	// Outbound peers: dial what diameter.outbound_peers lists and reconcile on
	// every config reload. Its context is separate so the drain can stop it
	// (sending DPR) before the rest of the daemon goes away.
	cctx, stopOutbound := context.WithCancel(ctx)
	defer stopOutbound()
	conn := connector.New(cctx, mgr.Connect, log)
	connDone := make(chan struct{})
	go func() {
		defer close(connDone)
		conn.Run(cctx, func() *config.Config {
			if s := store.Load(); s != nil {
				return s.Value
			}
			return nil
		})
	}()

	// SIGHUP also re-reads TLS material (the lazy stat check would pick up
	// rotations anyway; this makes it immediate). Failures keep the old certs.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-hup:
				if err := srv.ReloadTLS(); err != nil {
					log.Error("tls reload failed", "err", err)
				}
				if err := conn.ReloadTLS(); err != nil {
					log.Error("outbound tls reload failed", "err", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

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

	sig := <-sigs
	log.Info("shutting down", "signal", sig.String())
	go func() { // a second signal aborts the drain
		<-sigs
		log.Warn("second signal, exiting immediately")
		os.Exit(1)
	}()
	drainTimeout := config.DefaultDrainTimeout
	if s := store.Load(); s != nil && s.Value.Diameter.DrainTimeout > 0 {
		drainTimeout = s.Value.Diameter.DrainTimeout
	}
	gracefulShutdown(log, shutdownSteps{
		NotReady: srv.BeginDrain,
		Drain:    rtr.Drain,
		SetBusy:  func() { mgr.SetDisconnectCause(diameter.DisconnectBusy) },
		StopOutbound: func() {
			stopOutbound()
			<-connDone
			conn.Close()
		},
		StopInbound: srv.Close,
	}, drainTimeout)
	// The admin endpoint stays up through the drain so /readyz reports it.
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	if httpSrv != nil {
		_ = httpSrv.Shutdown(sctx)
	}
	cancel()
	return nil
}
