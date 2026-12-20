// Package connector dials the outbound peers named in diameter.outbound_peers
// and keeps the set of running dialers in step with hot-reloaded config.
package connector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
)

// Defaults.
const (
	DialTimeout  = 5 * time.Second        // per address attempt (tcp/tls) or per association (sctp)
	PollInterval = 500 * time.Millisecond // how often Run checks for a new config snapshot
)

// ConnectFunc maintains one outbound connection until ctx is cancelled. It
// matches peer.Manager.Connect.
type ConnectFunc func(ctx context.Context, name string, dial func(context.Context) (*transport.Conn, error))

type runner struct {
	spec   config.OutboundPeer
	cancel context.CancelFunc
	done   chan struct{}
	tls    *tlsHolder
}

// Connector owns one Connect loop per configured outbound peer.
type Connector struct {
	connect ConnectFunc
	log     *slog.Logger

	mu      sync.Mutex
	ctx     context.Context
	runners map[string]*runner
	closed  bool
	wg      sync.WaitGroup
}

// New returns a Connector whose loops run under ctx. connect is normally
// (*peer.Manager).Connect.
func New(ctx context.Context, connect ConnectFunc, log *slog.Logger) *Connector {
	if log == nil {
		log = slog.Default()
	}
	return &Connector{connect: connect, log: log, ctx: ctx, runners: map[string]*runner{}}
}

// Reconcile makes the running dialers match cfg: new peers are started,
// removed peers are stopped (the manager sends DPR before the loop returns),
// and peers whose settings changed are restarted. Unchanged peers keep their
// established connection.
func (c *Connector) Reconcile(cfg *config.Config) {
	want := map[string]config.OutboundPeer{}
	if cfg != nil {
		for _, p := range cfg.Diameter.Outbound {
			want[p.Peer] = p
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	var stopping []*runner
	for name, r := range c.runners {
		if spec, ok := want[name]; !ok || !reflect.DeepEqual(spec, r.spec) {
			r.cancel()
			stopping = append(stopping, r)
			delete(c.runners, name)
			c.log.Info("outbound peer stopped", "peer", name)
		}
	}
	for name, spec := range want {
		if _, ok := c.runners[name]; ok {
			continue
		}
		// A restarted peer must not overlap its predecessor: both would race
		// the CER election for the same Origin-Host.
		for _, r := range stopping {
			if r.spec.Peer == name {
				<-r.done
			}
		}
		c.start(name, spec)
	}
}

func (c *Connector) start(name string, spec config.OutboundPeer) {
	ctx, cancel := context.WithCancel(c.ctx)
	r := &runner{spec: spec, cancel: cancel, done: make(chan struct{}), tls: &tlsHolder{spec: spec}}
	c.runners[name] = r
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer close(r.done)
		c.connect(ctx, name, dialerFor(spec, r.tls))
	}()
	c.log.Info("outbound peer started", "peer", name, "transport", spec.Transport, "addresses", spec.Addresses, "port", spec.Port)
}

// Peers returns the names of the outbound peers currently managed.
func (c *Connector) Peers() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.runners))
	for n := range c.runners {
		out = append(out, n)
	}
	return out
}

// ReloadTLS re-reads the client certificate material of every tls peer (SIGHUP).
func (c *Connector) ReloadTLS() error {
	c.mu.Lock()
	hs := make([]*tlsHolder, 0, len(c.runners))
	for _, r := range c.runners {
		hs = append(hs, r.tls)
	}
	c.mu.Unlock()
	var errs []error
	for _, h := range hs {
		errs = append(errs, h.reload())
	}
	return errors.Join(errs...)
}

// Run reconciles against source whenever it returns a new snapshot, until ctx
// ends. It reconciles once immediately.
func (c *Connector) Run(ctx context.Context, source func() *config.Config) {
	var last *config.Config
	t := time.NewTicker(PollInterval)
	defer t.Stop()
	for {
		if cfg := source(); cfg != nil && cfg != last {
			last = cfg
			c.Reconcile(cfg)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Close stops every dialer and waits for them to finish. The caller cancels
// the context given to New first when it wants peers to see a DPR; Close only
// guarantees that no loop is left running.
func (c *Connector) Close() {
	c.mu.Lock()
	c.closed = true
	for name, r := range c.runners {
		r.cancel()
		delete(c.runners, name)
	}
	c.mu.Unlock()
	c.wg.Wait()
}

// tlsHolder lazily builds the per-peer TLS reloader so a missing key file only
// fails the dial (and is retried with backoff) rather than the whole config.
type tlsHolder struct {
	spec config.OutboundPeer
	mu   sync.Mutex
	r    *transport.TLSReloader
}

func (h *tlsHolder) get() (*transport.TLSReloader, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.r == nil {
		t := h.spec.TLS
		r, err := transport.NewTLSReloader(func() transport.TLSFiles {
			return transport.TLSFiles{CertFile: t.CertFile, KeyFile: t.KeyFile, CAFile: t.CAFile}
		})
		if err != nil {
			return nil, err
		}
		h.r = r
	}
	return h.r, nil
}

func (h *tlsHolder) reload() error {
	h.mu.Lock()
	r := h.r
	h.mu.Unlock()
	if r == nil {
		return nil
	}
	return r.Reload()
}

// dialerFor builds the dial function for spec.
func dialerFor(spec config.OutboundPeer, h *tlsHolder) func(context.Context) (*transport.Conn, error) {
	switch strings.ToLower(spec.Transport) {
	case "sctp":
		return func(ctx context.Context) (*transport.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, DialTimeout)
			defer cancel()
			return transport.DialSCTP(ctx, spec.LocalAddresses, spec.Addresses, spec.Port)
		}
	case "tls":
		return func(ctx context.Context) (*transport.Conn, error) {
			rl, err := h.get()
			if err != nil {
				return nil, err
			}
			return dialOrdered(ctx, spec, func(ctx context.Context, addr, host string) (*transport.Conn, error) {
				name := spec.TLS.ServerName
				if name == "" {
					name = host
				}
				cfg, err := rl.ClientConfig(name)
				if err != nil {
					return nil, err
				}
				return transport.DialTLS(ctx, addr, cfg)
			})
		}
	default:
		return func(ctx context.Context) (*transport.Conn, error) {
			return dialOrdered(ctx, spec, func(ctx context.Context, addr, _ string) (*transport.Conn, error) {
				return transport.DialTCP(ctx, addr)
			})
		}
	}
}

// dialOrdered tries each address in order and returns the first connection.
func dialOrdered(ctx context.Context, spec config.OutboundPeer, dial func(ctx context.Context, addr, host string) (*transport.Conn, error)) (*transport.Conn, error) {
	var errs []error
	for _, host := range spec.Addresses {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		actx, cancel := context.WithTimeout(ctx, DialTimeout)
		c, err := dial(actx, net.JoinHostPort(host, strconv.Itoa(spec.Port)), host)
		cancel()
		if err == nil {
			return c, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", host, err))
	}
	return nil, errors.Join(errs...)
}
