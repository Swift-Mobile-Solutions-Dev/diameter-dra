package peer

import (
	"context"
	"sync"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
)

// recordingPeer completes CER/CEA as the HSS, then reports the first
// Disconnect-Peer-Request it receives (answering it) on dprs.
func recordingPeer(c *transport.Conn, dprs chan<- *diameter.Message) {
	req, err := c.Read()
	if err != nil {
		return
	}
	if err := c.Write(NewCEA(req, hssCaps, diameter.ResultSuccess)); err != nil {
		return
	}
	for {
		m, err := c.Read()
		if err != nil {
			return
		}
		if m.Header.IsRequest() && m.Header.Code == diameter.CmdDisconnectPeer {
			dprs <- m
			_ = c.Write(diameter.NewAnswer(m, diameter.ResultSuccess, hssHost, hssRealm))
			return
		}
	}
}

func TestShutdownDPRCarriesConfiguredCause(t *testing.T) {
	for name, tc := range map[string]struct {
		set  bool
		want uint32
	}{
		"default rebooting": {false, diameter.DisconnectRebooting},
		"busy after drain":  {true, diameter.DisconnectBusy},
	} {
		dra, _ := newMgr(t, draCaps, hssRealm, "hss-1", nil)
		if tc.set {
			dra.SetDisconnectCause(diameter.DisconnectBusy)
		}
		dprs := make(chan *diameter.Message, 1)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			dra.Connect(ctx, "hss-1", func(context.Context) (*transport.Conn, error) {
				c, s := pipePair()
				go recordingPeer(s, dprs)
				return c, nil
			})
			close(done)
		}()
		eventually(t, name+": session open", func() bool { _, ok := dra.Session(hssHost); return ok })
		cancel()
		dpr := <-dprs
		<-done
		a, ok := dpr.Find(diameter.AVPDisconnectCause, 0)
		if !ok {
			t.Fatalf("%s: DPR without Disconnect-Cause", name)
		}
		if got, _ := a.Unsigned32(); got != tc.want {
			t.Errorf("%s: cause = %d, want %d", name, got, tc.want)
		}
	}
}

func TestOnCloseFiresWhenSessionEnds(t *testing.T) {
	var mu sync.Mutex
	var closed []string
	dra, _ := newMgr(t, draCaps, hssRealm, "hss-1", func(c *Config) {
		c.OnClose = func(s *Session) { mu.Lock(); closed = append(closed, s.Name()); mu.Unlock() }
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peerConn := make(chan *transport.Conn, 1)
	go dra.Connect(ctx, "hss-1", func(context.Context) (*transport.Conn, error) {
		c, s := pipePair()
		peerConn <- s
		go silentPeer(t, s)
		return c, nil
	})
	eventually(t, "session open", func() bool { _, ok := dra.Session(hssHost); return ok })
	(<-peerConn).Close() // the connection drops while the session is open
	eventually(t, "OnClose", func() bool { mu.Lock(); defer mu.Unlock(); return len(closed) >= 1 })
	mu.Lock()
	defer mu.Unlock()
	if closed[0] != "hss-1" {
		t.Fatalf("OnClose peer = %q", closed[0])
	}
}
