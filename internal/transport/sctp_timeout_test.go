package transport

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// sctpPair dials the listener and returns the (client, server) conns.
func sctpPair(t *testing.T, ctx context.Context, l *Listener, port int) (*Conn, *Conn) {
	t.Helper()
	cc, err := DialSCTP(ctx, nil, []string{"127.0.0.1"}, port)
	if err != nil {
		t.Skipf("SCTP dial failed: %v", err)
	}
	sc, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
	return cc, sc
}

// TestSCTPReadMessageTimeout verifies the watchdog fallback: SCTP conns do not
// support read deadlines, yet idle and frame timeouts must still apply.
func TestSCTPReadMessageTimeout(t *testing.T) {
	l, err := ListenSCTP([]string{"127.0.0.1"}, 0)
	if err != nil {
		t.Skipf("SCTP unavailable: %v", err)
	}
	defer l.Close()
	_, portStr, _ := net.SplitHostPort(lastHostPort(l.Addr().String()))
	port, _ := net.LookupPort("tcp", portStr)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Valid frames are received, and the watchdog is stopped after each phase.
	cc, sc := sctpPair(t, ctx, l, port)
	if err := cc.Write(testMsg(7)); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.ReadMessageTimeout(500*time.Millisecond, 500*time.Millisecond); err != nil {
		t.Fatalf("valid frame: %v", err)
	}
	time.Sleep(700 * time.Millisecond) // past both timeouts
	if err := cc.Write(testMsg(8)); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.ReadMessageTimeout(500*time.Millisecond, 500*time.Millisecond); err != nil {
		t.Fatalf("second frame: %v", err)
	}

	// Idle peer is cut off.
	_, sc2 := sctpPair(t, ctx, l, port)
	if _, err := sc2.ReadMessageTimeout(200*time.Millisecond, time.Second); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("idle: got %v, want deadline exceeded", err)
	}

	// Peer stalled mid-frame is cut off.
	cc3, sc3 := sctpPair(t, ctx, l, port)
	if err := cc3.WriteMessage(make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if _, err := sc3.ReadMessageTimeout(time.Second, 200*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("frame: got %v, want deadline exceeded", err)
	}
}
