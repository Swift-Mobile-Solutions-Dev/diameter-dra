package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// start runs a server on an ephemeral loopback TCP port with the given
// allowlist and limits, returning it and its address.
func start(t *testing.T, cidrs []string, lim config.Limits) (*Server, string) {
	t.Helper()
	return startTransport(t, "tcp", cidrs, lim)
}

func startTransport(t *testing.T, tr string, cidrs []string, lim config.Limits) (*Server, string) {
	t.Helper()
	cfg := &config.Config{Diameter: config.Diameter{
		OriginHost: "dra.example.org", OriginRealm: "example.org", Limits: lim,
		Listeners: []config.Listener{{Name: "t", Transport: tr, Addresses: []string{"127.0.0.1"}, Port: 0}},
	}}
	cfg.Allowlist.CIDRs = cidrs
	store := core.NewStore[*config.Config]()
	if _, err := store.Update(cfg, []byte("x")); err != nil {
		t.Fatal(err)
	}
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), store)
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); srv.Close() })
	return srv, srv.Addrs()[0].String()
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func validFrame(t *testing.T) []byte {
	t.Helper()
	m := &diameter.Message{
		Header: diameter.Header{Flags: diameter.FlagRequest, Code: 257, HopByHop: 1, EndToEnd: 2},
		AVPs:   []diameter.AVP{diameter.NewUTF8String(diameter.AVPSessionID, diameter.AVPFlagMandatory, 0, "s;1;2")},
	}
	raw, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// expectClosed asserts the server closes c (read returns EOF/reset, not a timeout).
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected connection to be closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection was not closed by server")
	}
}

func TestValidFrameAndActive(t *testing.T) {
	srv, addr := start(t, []string{"127.0.0.0/8"}, config.Limits{})
	c := dial(t, addr)
	if _, err := c.Write(validFrame(t)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "message counted", func() bool { return srv.Stats.Messages.Load() == 1 })
	if got := srv.Stats.Active.Load(); got != 1 {
		t.Fatalf("active=%d want 1", got)
	}
	_ = c.Close()
	eventually(t, "active back to 0", func() bool { return srv.Stats.Active.Load() == 0 })
	if srv.Stats.FrameErrs.Load() != 0 {
		t.Fatal("unexpected frame error")
	}
}

func TestInvalidFrameCloses(t *testing.T) {
	srv, addr := start(t, []string{"127.0.0.0/8"}, config.Limits{})
	c := dial(t, addr)
	bad := make([]byte, diameter.HeaderLen) // version 0 is invalid
	if _, err := c.Write(bad); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	eventually(t, "frame error counted", func() bool { return srv.Stats.FrameErrs.Load() == 1 })
	eventually(t, "active back to 0", func() bool { return srv.Stats.Active.Load() == 0 })
	if srv.Stats.Messages.Load() != 0 {
		t.Fatal("invalid frame counted as message")
	}
}

func TestAllowlistRejects(t *testing.T) {
	srv, addr := start(t, []string{"198.51.100.0/24"}, config.Limits{})
	c := dial(t, addr)
	_, _ = c.Write(validFrame(t))
	expectClosed(t, c)
	eventually(t, "rejection counted", func() bool { return srv.Stats.Rejected.Load() == 1 })
	if srv.Stats.Accepted.Load() != 0 || srv.Stats.Messages.Load() != 0 {
		t.Fatal("rejected peer was served")
	}
}

func TestEmptyAllowlistDeniesAll(t *testing.T) {
	srv, addr := start(t, nil, config.Limits{})
	c := dial(t, addr)
	expectClosed(t, c)
	eventually(t, "rejection counted", func() bool { return srv.Stats.Rejected.Load() == 1 })
}

func TestIdleTimeoutClosesStalledConn(t *testing.T) {
	srv, addr := start(t, []string{"127.0.0.0/8"}, config.Limits{IdleTimeout: 100 * time.Millisecond})
	c := dial(t, addr)
	eventually(t, "accepted", func() bool { return srv.Stats.Active.Load() == 1 })
	expectClosed(t, c)
	eventually(t, "active back to 0", func() bool { return srv.Stats.Active.Load() == 0 })
}

func TestFrameTimeoutClosesSlowHeader(t *testing.T) {
	srv, addr := start(t, []string{"127.0.0.0/8"}, config.Limits{IdleTimeout: time.Minute, FrameTimeout: 100 * time.Millisecond})
	c := dial(t, addr)
	if _, err := c.Write([]byte{1}); err != nil { // one header byte, then stall
		t.Fatal(err)
	}
	expectClosed(t, c)
	eventually(t, "active back to 0", func() bool { return srv.Stats.Active.Load() == 0 })
}

// flakyListener fails Accept once with a temporary error, then serves conns.
type flakyListener struct {
	net.Listener
	mu     sync.Mutex
	failed bool
}

type tempErr struct{}

func (tempErr) Error() string   { return "too many open files" }
func (tempErr) Timeout() bool   { return false }
func (tempErr) Temporary() bool { return true }

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	first := !l.failed
	l.failed = true
	l.mu.Unlock()
	if first {
		return nil, tempErr{}
	}
	return l.Listener.Accept()
}

func TestAcceptSurvivesTemporaryError(t *testing.T) {
	cfg := &config.Config{Diameter: config.Diameter{OriginHost: "dra.example.org", OriginRealm: "example.org"}}
	cfg.Allowlist.CIDRs = []string{"127.0.0.0/8"}
	store := core.NewStore[*config.Config]()
	if _, err := store.Update(cfg, []byte("x")); err != nil {
		t.Fatal(err)
	}
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), store)
	srv.limits = config.Limits{}.WithDefaults()
	srv.sem = make(chan struct{}, srv.limits.MaxConnections)
	nl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := transport.NewListener(&flakyListener{Listener: nl})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.wg.Add(1)
	go srv.accept(ctx, "flaky", ln)
	c := dial(t, nl.Addr().String())
	if _, err := c.Write(validFrame(t)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "message after temporary error", func() bool { return srv.Stats.Messages.Load() == 1 })
	cancel()
	_ = ln.Close()
	srv.wg.Wait()
}

func TestCloseDoesNotWaitForIdleTimeout(t *testing.T) {
	cfg := &config.Config{Diameter: config.Diameter{
		OriginHost: "dra.example.org", OriginRealm: "example.org",
		Limits:    config.Limits{IdleTimeout: time.Minute},
		Listeners: []config.Listener{{Name: "t", Transport: "tcp", Addresses: []string{"127.0.0.1"}}},
	}}
	cfg.Allowlist.CIDRs = []string{"127.0.0.0/8"}
	store := core.NewStore[*config.Config]()
	if _, err := store.Update(cfg, []byte("x")); err != nil {
		t.Fatal(err)
	}
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), store)
	if err := srv.Start(context.Background(), cfg); err != nil { // never cancelled
		t.Fatal(err)
	}
	dial(t, srv.Addrs()[0].String())
	eventually(t, "accepted", func() bool { return srv.Stats.Active.Load() == 1 })
	done := make(chan struct{})
	go func() { srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked on idle connection")
	}
}

func TestMaxConnections(t *testing.T) {
	srv, addr := start(t, []string{"127.0.0.0/8"}, config.Limits{MaxConnections: 1})
	c1 := dial(t, addr)
	eventually(t, "first accepted", func() bool { return srv.Stats.Active.Load() == 1 })
	c2 := dial(t, addr)
	expectClosed(t, c2)
	eventually(t, "overflow counted", func() bool { return srv.Stats.Overflow.Load() == 1 })
	_ = c1.Close()
	eventually(t, "slot released", func() bool { return srv.Stats.Active.Load() == 0 })
	c3 := dial(t, addr)
	if _, err := c3.Write(validFrame(t)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "message after release", func() bool { return srv.Stats.Messages.Load() == 1 })
}
