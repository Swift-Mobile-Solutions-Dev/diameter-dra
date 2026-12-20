package e2e

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/peer"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
)

// listenHSS starts a simulated HSS that accepts connections (the DRA dials
// it). Each accepted, handshaken connection is delivered on the channel.
func listenHSS(t *testing.T, host, realm string, handler func(*diameter.Message) *diameter.Message) (int, <-chan *simPeer) {
	t.Helper()
	ln, err := transport.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	out := make(chan *simPeer, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cer, err := readTimeout(c, 3*time.Second)
			if err != nil {
				_ = c.Close()
				continue
			}
			caps := peer.S6aCapabilities(host, realm, netip.MustParseAddr("127.0.0.1"))
			if err := c.Write(peer.NewCEA(cer, caps, diameter.ResultSuccess)); err != nil {
				_ = c.Close()
				continue
			}
			p := &simPeer{t: t, Host: host, Realm: realm, conn: c, handler: handler,
				waiting: map[uint32]chan *diameter.Message{}, closed: make(chan struct{})}
			go p.readLoop()
			t.Cleanup(p.Close)
			out <- p
		}
	}()
	return port, out
}

func outboundConfig(diamPort, adminPort, hssPort int, outbound bool) string {
	cfg := configYAML(diamPort, adminPort, []string{"00101:hss-a"}, "")
	if outbound {
		cfg = "diameter:\n  outbound_peers:\n    - peer: hss-a\n      transport: tcp\n      addresses: [127.0.0.1]\n" +
			fmt.Sprintf("      port: %d\n", hssPort) + cfg[len("diameter:\n"):]
	}
	return cfg
}

func TestOutboundPeerDialedAndReconciledOnReload(t *testing.T) {
	hssPort, accepted := listenHSS(t, hssAHost, hssARealm, hssHandler(hssAHost, hssARealm))
	d := startDRA(t, func(diamPort, adminPort int) string { return outboundConfig(diamPort, adminPort, hssPort, true) })

	var hss *simPeer
	select {
	case hss = <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatalf("DRA never dialed the configured outbound peer:\n%s", d.logs.String())
	}
	mme, rc, err := dialPeer(t, d.DiamAddr, mmeHost, mmeRealm)
	if err != nil || rc != diameter.ResultSuccess {
		t.Fatalf("MME CER: rc=%d err=%v", rc, err)
	}
	ans := mustRequest(t, mme, mmeRequest(diameter.CmdAuthenticationInfo, imsiA))
	if resultOf(ans) != diameter.ResultSuccess || len(hss.Received()) != 1 {
		t.Fatalf("AIR via outbound peer: result %d, hss saw %d", resultOf(ans), len(hss.Received()))
	}

	// Hot reload without the outbound entry: the DRA disconnects (DPR) and
	// stops redialing.
	d.writeConfig(outboundConfig(d.diamPort, d.adminPort, hssPort, false))
	eventually(t, "outbound peer to be disconnected after reload", func() bool { return !hss.Alive() })
	select {
	case <-accepted:
		t.Fatal("DRA redialed a removed outbound peer")
	case <-time.After(2500 * time.Millisecond):
	}
}

func TestSIGTERMDrainsInFlightTransactions(t *testing.T) {
	top := startTopology(t, defaultRoutes, "")
	started := make(chan struct{})
	var once sync.Once
	top.HSSA.handler = func(req *diameter.Message) *diameter.Message {
		once.Do(func() { close(started) })
		time.Sleep(1500 * time.Millisecond)
		return diameter.NewAnswer(req, diameter.ResultSuccess, hssAHost, hssARealm)
	}

	type res struct {
		ans *diameter.Message
		err error
	}
	first := make(chan res, 1)
	go func() {
		a, err := top.MME.Request(mmeRequest(diameter.CmdAuthenticationInfo, imsiA))
		first <- res{a, err}
	}()
	<-started

	if err := top.DRA.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	eventually(t, "/readyz to fail while draining", func() bool {
		code, _ := top.DRA.get("/readyz")
		return code == http.StatusServiceUnavailable
	})
	// New requests are refused with TOO_BUSY while the drain runs.
	busy, err := top.MME.Request(mmeRequest(diameter.CmdAuthenticationInfo, imsiB))
	if err != nil || resultOf(busy) != diameter.ResultTooBusy {
		t.Fatalf("request during drain: %v %v", resultOf(busy), err)
	}
	// The in-flight transaction still completes.
	r := <-first
	if r.err != nil || resultOf(r.ans) != diameter.ResultSuccess {
		t.Fatalf("in-flight transaction lost during drain: %v %v", r.err, r.ans)
	}
	select {
	case <-top.DRA.exited:
	case <-time.After(10 * time.Second):
		t.Fatalf("DRA did not exit after drain:\n%s", top.DRA.logs.String())
	}
	// Peers were told to disconnect (DPR) before the process exited.
	eventually(t, "peers to see DPR", func() bool { return !top.HSSB.Alive() && !top.MME.Alive() })
}
