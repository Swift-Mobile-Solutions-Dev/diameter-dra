package server

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
)

// TestSCTPServeTimeouts drives Server.serve over SCTP, which has no native
// read deadlines, so idle and frame timeouts rely on the watchdog fallback.
func TestSCTPServeTimeouts(t *testing.T) {
	probe, err := transport.ListenSCTP([]string{"127.0.0.1"}, 0)
	if err != nil {
		t.Skipf("SCTP unavailable: %v", err)
	}
	_ = probe.Close()

	lim := config.Limits{IdleTimeout: 400 * time.Millisecond, FrameTimeout: 400 * time.Millisecond}
	srv, addr := startTransport(t, "sctp", []string{"127.0.0.0/8"}, lim)
	_, portStr, err := net.SplitHostPort(addr[strings.LastIndex(addr, "/")+1:])
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Bind the client to loopback: an unbound SCTP peer advertises every local
	// address, and the allowlist requires all peer addresses to be allowed.
	dialS := func() *transport.Conn {
		c, err := transport.DialSCTP(ctx, []string{"127.0.0.1"}, []string{"127.0.0.1"}, port)
		if err != nil {
			t.Skipf("SCTP dial failed: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	// Valid frames are received; the watchdog from one read must not kill the
	// next (sleep is shorter than idle, so conn must stay open).
	c := dialS()
	if err := c.WriteMessage(validFrame(t)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "sctp message counted", func() bool { return srv.Stats.Messages.Load() == 1 })
	time.Sleep(200 * time.Millisecond)
	if err := c.WriteMessage(validFrame(t)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "second sctp message", func() bool { return srv.Stats.Messages.Load() == 2 })

	// Idle peer is cut off.
	eventually(t, "idle sctp conn closed", func() bool { return srv.Stats.Active.Load() == 0 })

	// Peer stalled mid-frame is cut off.
	c2 := dialS()
	if err := c2.WriteMessage(validFrame(t)[:4]); err != nil {
		t.Fatal(err)
	}
	eventually(t, "stalled sctp conn active", func() bool { return srv.Stats.Active.Load() == 1 })
	eventually(t, "stalled sctp conn closed", func() bool { return srv.Stats.Active.Load() == 0 })
}
