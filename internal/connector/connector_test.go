package connector

import (
	"context"
	"net"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
)

type recorder struct {
	mu      sync.Mutex
	started []string
	live    map[string]int
	dials   map[string]func(context.Context) (*transport.Conn, error)
}

func newRecorder() *recorder {
	return &recorder{live: map[string]int{}, dials: map[string]func(context.Context) (*transport.Conn, error){}}
}

func (r *recorder) connect(ctx context.Context, name string, dial func(context.Context) (*transport.Conn, error)) {
	r.mu.Lock()
	r.started = append(r.started, name)
	r.live[name]++
	if r.live[name] > 1 {
		panic("overlapping dialers for " + name)
	}
	r.dials[name] = dial
	r.mu.Unlock()
	<-ctx.Done()
	r.mu.Lock()
	r.live[name]--
	r.mu.Unlock()
}

func (r *recorder) startedCount(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, s := range r.started {
		if s == name {
			n++
		}
	}
	return n
}

func cfgWith(peers ...config.OutboundPeer) *config.Config {
	c := &config.Config{}
	c.Diameter.Outbound = peers
	return c
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestReconcileStartsStopsRestarts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := newRecorder()
	c := New(ctx, rec.connect, nil)

	a := config.OutboundPeer{Peer: "hss-a", Transport: "sctp", Addresses: []string{"192.0.2.1", "198.51.100.1"}, Port: 3868}
	b := config.OutboundPeer{Peer: "hss-b", Transport: "tcp", Addresses: []string{"192.0.2.2"}, Port: 3868}
	c.Reconcile(cfgWith(a, b))
	waitFor(t, func() bool { return rec.startedCount("hss-a") == 1 && rec.startedCount("hss-b") == 1 })

	// Unchanged config: nothing restarts.
	c.Reconcile(cfgWith(a, b))
	time.Sleep(20 * time.Millisecond)
	if rec.startedCount("hss-a") != 1 || rec.startedCount("hss-b") != 1 {
		t.Fatal("unchanged peers were restarted")
	}

	// Changed spec restarts only that peer (and never overlaps the old loop).
	a2 := a
	a2.Addresses = []string{"192.0.2.1", "198.51.100.1", "203.0.113.1"}
	c.Reconcile(cfgWith(a2, b))
	waitFor(t, func() bool { return rec.startedCount("hss-a") == 2 })
	if rec.startedCount("hss-b") != 1 {
		t.Fatal("untouched peer restarted")
	}

	// Removing a peer stops its loop.
	c.Reconcile(cfgWith(a2))
	waitFor(t, func() bool { rec.mu.Lock(); defer rec.mu.Unlock(); return rec.live["hss-b"] == 0 })
	got := c.Peers()
	sort.Strings(got)
	if len(got) != 1 || got[0] != "hss-a" {
		t.Fatalf("peers = %v", got)
	}

	// A nil snapshot or an empty list removes everything.
	c.Reconcile(nil)
	waitFor(t, func() bool { rec.mu.Lock(); defer rec.mu.Unlock(); return rec.live["hss-a"] == 0 })
	c.Close()
	c.Reconcile(cfgWith(a)) // closed: no-op
	if rec.startedCount("hss-a") != 2 {
		t.Fatal("started after Close")
	}
}

func TestRunFollowsSnapshots(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rec := newRecorder()
	c := New(ctx, rec.connect, nil)
	var mu sync.Mutex
	cur := cfgWith(config.OutboundPeer{Peer: "one", Transport: "tcp", Addresses: []string{"192.0.2.1"}, Port: 1})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx, func() *config.Config { mu.Lock(); defer mu.Unlock(); return cur })
	}()
	waitFor(t, func() bool { return rec.startedCount("one") == 1 })
	mu.Lock()
	cur = cfgWith(config.OutboundPeer{Peer: "two", Transport: "tcp", Addresses: []string{"192.0.2.2"}, Port: 1})
	mu.Unlock()
	waitFor(t, func() bool { return rec.startedCount("two") == 1 })
	cancel()
	<-done
	c.Close()
}

func TestTCPOrderedFailover(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	spec := config.OutboundPeer{Peer: "x", Transport: "tcp", Port: port,
		Addresses: []string{"127.0.0.2", "127.0.0.1"}} // first address has no listener
	dial := dialerFor(spec, &tlsHolder{spec: spec})
	c, err := dial(context.Background())
	if err != nil {
		t.Fatalf("failover dial: %v", err)
	}
	c.Close()

	spec.Addresses = []string{"127.0.0.2", "127.0.0.3"}
	if _, err := dialerFor(spec, &tlsHolder{spec: spec})(context.Background()); err == nil {
		t.Fatal("want error when every address fails")
	}
}

func TestTLSDialFailsWithoutMaterial(t *testing.T) {
	spec := config.OutboundPeer{Peer: "x", Transport: "tls", Port: 1, Addresses: []string{"127.0.0.1"},
		TLS: config.ClientTLS{CertFile: "/nonexistent.pem", KeyFile: "/nonexistent.key"}}
	h := &tlsHolder{spec: spec}
	if _, err := dialerFor(spec, h)(context.Background()); err == nil {
		t.Fatal("want error for missing client certificate")
	}
	if err := h.reload(); err != nil { // nothing loaded yet: reload is a no-op
		t.Fatal(err)
	}
}

func TestDialOrderedHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	spec := config.OutboundPeer{Addresses: []string{"127.0.0.1"}, Port: 1}
	if _, err := dialOrdered(ctx, spec, nil); err == nil {
		t.Fatal("want context error")
	}
}
