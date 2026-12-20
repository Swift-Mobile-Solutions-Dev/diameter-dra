// Package server owns the Diameter listeners and per-connection read loops.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
)

// Stats are lock-free counters exported via /metrics.
type Stats struct {
	Accepted  atomic.Uint64
	Active    atomic.Int64
	Messages  atomic.Uint64
	FrameErrs atomic.Uint64
}

// Server runs the configured listeners.
type Server struct {
	log       *slog.Logger
	Stats     Stats
	mu        sync.Mutex
	listeners []*transport.Listener
	wg        sync.WaitGroup
	ready     atomic.Bool
}

// New returns a Server.
func New(log *slog.Logger) *Server { return &Server{log: log} }

// Ready reports whether all listeners are bound.
func (s *Server) Ready() bool { return s.ready.Load() }

// Start binds every listener in cfg and begins accepting. It returns an error
// (closing anything already bound) if any listener fails.
func (s *Server) Start(ctx context.Context, cfg *config.Config) error {
	for _, l := range cfg.Diameter.Listeners {
		ln, err := s.bind(cfg, l)
		if err != nil {
			s.Close()
			return fmt.Errorf("listener %q: %w", l.Name, err)
		}
		s.mu.Lock()
		s.listeners = append(s.listeners, ln)
		s.mu.Unlock()
		s.log.Info("listening", "name", l.Name, "transport", l.Transport, "addr", ln.Addr().String())
		s.wg.Add(1)
		go s.accept(ctx, l.Name, ln)
	}
	s.ready.Store(true)
	return nil
}

func (s *Server) bind(cfg *config.Config, l config.Listener) (*transport.Listener, error) {
	switch strings.ToLower(l.Transport) {
	case "tcp":
		return transport.ListenTCP(net.JoinHostPort(l.Addresses[0], strconv.Itoa(l.Port)))
	case "tls":
		var tc *tls.Config
		tc, err := transport.ServerTLSConfig(transport.TLSFiles{
			CertFile: cfg.Diameter.TLS.CertFile, KeyFile: cfg.Diameter.TLS.KeyFile, CAFile: cfg.Diameter.TLS.ClientCAFile,
		})
		if err != nil {
			return nil, err
		}
		return transport.ListenTLS(net.JoinHostPort(l.Addresses[0], strconv.Itoa(l.Port)), tc)
	case "sctp":
		return transport.ListenSCTP(l.Addresses, l.Port)
	}
	return nil, fmt.Errorf("unknown transport %q", l.Transport)
}

func (s *Server) accept(ctx context.Context, name string, ln *transport.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				s.log.Error("accept failed", "listener", name, "err", err)
			}
			return
		}
		s.Stats.Accepted.Add(1)
		s.Stats.Active.Add(1)
		s.wg.Add(1)
		go s.serve(ctx, name, c)
	}
}

// serve reads framed messages until the peer closes or ctx ends. Peer state
// machines and routing are layered on top in later work.
func (s *Server) serve(ctx context.Context, name string, c *transport.Conn) {
	defer s.wg.Done()
	defer s.Stats.Active.Add(-1)
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	for {
		if _, err := c.ReadMessage(); err != nil {
			if errors.Is(err, transport.ErrFrame) {
				s.Stats.FrameErrs.Add(1)
				s.log.Warn("invalid frame, closing", "listener", name, "remote", c.RemoteAddr().String())
			} else if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				s.log.Debug("read ended", "listener", name, "err", err)
			}
			return
		}
		s.Stats.Messages.Add(1)
	}
}

// Close stops all listeners and waits for connection handlers to exit.
func (s *Server) Close() {
	s.ready.Store(false)
	s.mu.Lock()
	ls := s.listeners
	s.listeners = nil
	s.mu.Unlock()
	for _, l := range ls {
		_ = l.Close()
	}
	s.wg.Wait()
}
