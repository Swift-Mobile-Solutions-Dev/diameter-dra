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
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/peer"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// Stats are lock-free counters exported via /metrics.
type Stats struct {
	Accepted  atomic.Uint64
	Active    atomic.Int64
	Messages  atomic.Uint64
	FrameErrs atomic.Uint64
	Rejected  atomic.Uint64 // peers refused by the allowlist
	Overflow  atomic.Uint64 // connections refused by the connection cap
}

// Server runs the configured listeners.
type Server struct {
	log       *slog.Logger
	Stats     Stats
	mu        sync.Mutex
	listeners []*transport.Listener
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	ready     atomic.Bool
	store     *core.Store[*config.Config]
	limits    config.Limits
	sem       chan struct{}
	allow     atomic.Pointer[allowCache]
	peers     atomic.Pointer[peer.Manager]
	tlsr      *transport.TLSReloader // guarded by mu
}

// allowCache memoises the compiled allowlist for one config snapshot so the
// accept path stays cheap while following hot reloads.
type allowCache struct {
	snap *core.Snapshot[*config.Config]
	list *allowlist.List
}

// New returns a Server. The allowlist is read from store on every accepted
// connection, so it follows hot reload; a nil store or empty snapshot denies
// every peer (fail closed).
func New(log *slog.Logger, store *core.Store[*config.Config]) *Server {
	return &Server{log: log, store: store}
}

// allowed reports whether every address of the peer is in the allowlist.
func (s *Server) allowed(c *transport.Conn) bool {
	if s.store == nil {
		return false
	}
	snap := s.store.Load()
	if snap == nil || snap.Value == nil {
		return false
	}
	ac := s.allow.Load()
	if ac == nil || ac.snap != snap {
		l, err := allowlist.New(allowlist.Spec{CIDRs: snap.Value.Allowlist.CIDRs})
		if err != nil {
			return false
		}
		ac = &allowCache{snap: snap, list: l}
		s.allow.Store(ac)
	}
	addrs := c.RemoteAddrs()
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !ac.list.AllowAddr(a) {
			return false
		}
	}
	return true
}

// SetPeerManager makes accepted connections run the RFC 6733 peer state
// machine (CER/CEA, watchdog, DPR/DPA) instead of a bare read loop. Without a
// manager, connections that pass the address allowlist are only framed.
func (s *Server) SetPeerManager(m *peer.Manager) { s.peers.Store(m) }

// Addrs returns the bound address of every listener, in configuration order.
func (s *Server) Addrs() []net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]net.Addr, 0, len(s.listeners))
	for _, l := range s.listeners {
		out = append(out, l.Addr())
	}
	return out
}

// Ready reports whether all listeners are bound.
func (s *Server) Ready() bool { return s.ready.Load() }

// Start binds every listener in cfg and begins accepting. It returns an error
// (closing anything already bound) if any listener fails.
func (s *Server) Start(ctx context.Context, cfg *config.Config) error {
	s.limits = cfg.Diameter.Limits.WithDefaults()
	s.sem = make(chan struct{}, s.limits.MaxConnections)
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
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
		rl, err := s.tlsReloader(cfg)
		if err != nil {
			return nil, err
		}
		return transport.ListenTLS(net.JoinHostPort(l.Addresses[0], strconv.Itoa(l.Port)), rl.ServerConfig())
	case "sctp":
		return transport.ListenSCTP(l.Addresses, l.Port)
	}
	return nil, fmt.Errorf("unknown transport %q", l.Transport)
}

// tlsReloader returns the shared reloadable TLS material for tls listeners. It
// follows the live config snapshot (so changed paths are honoured) and falls
// back to cfg when no store is attached.
func (s *Server) tlsReloader(cfg *config.Config) (*transport.TLSReloader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlsr != nil {
		return s.tlsr, nil
	}
	r, err := transport.NewTLSReloader(func() transport.TLSFiles {
		c := cfg
		if s.store != nil {
			if sn := s.store.Load(); sn != nil && sn.Value != nil {
				c = sn.Value
			}
		}
		t := c.Diameter.TLS
		return transport.TLSFiles{CertFile: t.CertFile, KeyFile: t.KeyFile, CAFile: t.ClientCAFile}
	})
	if err != nil {
		return nil, err
	}
	r.OnError = func(err error) { s.log.Error("tls reload failed, keeping previous certificate", "err", err) }
	s.tlsr = r
	return r, nil
}

// ReloadTLS re-reads the server certificate, key and client CA now (SIGHUP).
// Established connections are unaffected; failures keep the previous material.
func (s *Server) ReloadTLS() error {
	s.mu.Lock()
	r := s.tlsr
	s.mu.Unlock()
	if r == nil {
		return nil
	}
	if err := r.Reload(); err != nil {
		return err
	}
	s.log.Info("tls material reloaded")
	return nil
}

// BeginDrain marks the server not ready (/readyz fails) while listeners and
// peer connections stay up so in-flight transactions can finish.
func (s *Server) BeginDrain() { s.ready.Store(false) }

func (s *Server) accept(ctx context.Context, name string, ln *transport.Listener) {
	defer s.wg.Done()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient failure (EMFILE, ECONNABORTED, ...): back off and retry.
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			s.log.Error("accept failed, retrying", "listener", name, "err", err, "delay", delay)
			select {
			case <-time.After(delay):
				continue
			case <-ctx.Done():
				return
			}
		}
		delay = 0
		if !s.allowed(c) {
			s.Stats.Rejected.Add(1)
			s.log.Warn("peer not in allowlist, closing", "listener", name, "remote", c.RemoteAddr().String())
			_ = c.Close()
			continue
		}
		select {
		case s.sem <- struct{}{}:
		default:
			s.Stats.Overflow.Add(1)
			s.log.Warn("connection limit reached, closing", "listener", name, "remote", c.RemoteAddr().String())
			_ = c.Close()
			continue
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
	defer func() { <-s.sem }()
	defer s.Stats.Active.Add(-1)
	defer c.Close()
	// With a peer manager, shutdown is graceful (DPR/DPA) and driven by ctx
	// inside Serve; otherwise ctx cancellation closes the connection.
	stop := context.AfterFunc(ctx, func() {
		if s.peers.Load() == nil {
			_ = c.Close()
		}
	})
	defer stop()
	// tls.Listen handshakes lazily on first I/O; bound it explicitly.
	if tc, ok := c.NetConn().(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(s.limits.HandshakeTimeout))
		if err := tc.HandshakeContext(ctx); err != nil {
			s.log.Debug("tls handshake failed", "listener", name, "err", err)
			return
		}
		_ = tc.SetDeadline(time.Time{})
	}
	if pm := s.peers.Load(); pm != nil {
		if err := pm.Serve(ctx, c); err != nil && ctx.Err() == nil {
			s.log.Warn("peer session ended", "listener", name, "remote", c.RemoteAddr().String(), "err", err)
		}
		return
	}
	for {
		if _, err := c.ReadMessageTimeout(s.limits.IdleTimeout, s.limits.FrameTimeout); err != nil {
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
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel() // closes every tracked connection via context.AfterFunc
	}
	for _, l := range ls {
		_ = l.Close()
	}
	s.wg.Wait()
}
