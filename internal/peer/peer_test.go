package peer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	corepeer "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

const (
	draHost   = "dra01.epc.mnc001.mcc001.3gppnetwork.org"
	draRealm  = "epc.mnc001.mcc001.3gppnetwork.org"
	hssHost   = "hss01.epc.mnc099.mcc999.3gppnetwork.org"
	hssRealm  = "epc.mnc099.mcc999.3gppnetwork.org"
	evilRealm = "evil.example.net"
)

var (
	draCaps = S6aCapabilities(draHost, draRealm, netip.MustParseAddr("192.0.2.10"))
	hssCaps = S6aCapabilities(hssHost, hssRealm, netip.MustParseAddr("203.0.113.10"))
	quiet   = slog.New(slog.NewTextHandler(io.Discard, nil))
)

func authFor(t *testing.T, realm, name string) Authorizer {
	t.Helper()
	l, err := allowlist.New(allowlist.Spec{Realms: []string{realm}})
	if err != nil {
		t.Fatal(err)
	}
	host := draHost
	if realm == hssRealm {
		host = hssHost
	}
	return NewAuthorizer(l, []core.Peer{{Name: name, Realm: realm, Address: host + ":3868"}})
}

func newMgr(t *testing.T, local Capabilities, peerRealm, peerName string, mut func(*Config)) (*Manager, *corepeer.Registry) {
	t.Helper()
	reg := corepeer.NewRegistry()
	cfg := Config{
		Local: local, Authorize: authFor(t, peerRealm, peerName), Registry: reg, Log: quiet,
		Tw: 30 * time.Millisecond, HandshakeTimeout: time.Second, DPRTimeout: time.Second,
		BackoffMin: 5 * time.Millisecond, BackoffMax: 20 * time.Millisecond,
	}
	if mut != nil {
		mut(&cfg)
	}
	return NewManager(cfg), reg
}

func pipePair() (*transport.Conn, *transport.Conn) {
	a, b := net.Pipe()
	return transport.NewConn(a), transport.NewConn(b)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// serverDialer returns a dial func that connects each attempt to hss.Serve.
func serverDialer(hss *Manager, ctx context.Context, wg *sync.WaitGroup, dials *atomic.Int32) func(context.Context) (*transport.Conn, error) {
	return func(context.Context) (*transport.Conn, error) {
		dials.Add(1)
		c, s := pipePair()
		wg.Add(1)
		go func() { defer wg.Done(); _ = hss.Serve(ctx, s) }()
		return c, nil
	}
}

func TestHandshakeWatchdogAndGracefulDisconnect(t *testing.T) {
	dra, draReg := newMgr(t, draCaps, hssRealm, "hss-1", nil)
	hss, hssReg := newMgr(t, hssCaps, draRealm, "dra-1", nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()

	var wg sync.WaitGroup
	var dials atomic.Int32
	done := make(chan struct{})
	go func() {
		dra.Connect(ctx, "hss-1", serverDialer(hss, srvCtx, &wg, &dials))
		close(done)
	}()

	eventually(t, "both peers up", func() bool { return draReg.IsUp("hss-1") && hssReg.IsUp("dra-1") })
	s, ok := dra.Session(hssHost)
	if !ok {
		t.Fatal("no session for hss")
	}
	if got := s.Remote(); got.Realm != hssRealm || !CommonApp(got, draCaps) || got.ProductName != "diameter-dra" {
		t.Fatalf("unexpected remote caps: %+v", got)
	}

	// Watchdog traffic flows both ways and RTT is published.
	eventually(t, "RTT observed", func() bool {
		i, _ := draReg.Get("hss-1")
		return i.RTT > 0 && i.State == corepeer.Up
	})

	// Removing the peer sends DPR; the far side answers DPA and goes Down.
	cancel()
	<-done
	eventually(t, "hss sees DPR and goes down", func() bool { return !hssReg.IsUp("dra-1") })
	if draReg.IsUp("hss-1") {
		t.Fatal("dra peer should be down after shutdown")
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 1 dial, got %d", dials.Load())
	}
	srvCancel()
	wg.Wait()
}

// silentPeer completes CER/CEA as the HSS and then ignores everything.
func silentPeer(t *testing.T, c *transport.Conn) {
	t.Helper()
	req, err := c.Read()
	if err != nil {
		return
	}
	if err := c.Write(NewCEA(req, hssCaps, diameter.ResultSuccess)); err != nil {
		return
	}
	for {
		if _, err := c.Read(); err != nil {
			return
		}
	}
}

func TestWatchdogTimeoutFailoverAndReconnect(t *testing.T) {
	dra, reg := newMgr(t, draCaps, hssRealm, "hss-1", func(c *Config) { c.MaxMissed = 2 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var dials atomic.Int32
	var sawDegraded atomic.Bool
	go func() {
		for ctx.Err() == nil {
			if i, ok := reg.Get("hss-1"); ok && i.State == corepeer.Degraded {
				sawDegraded.Store(true)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	done := make(chan struct{})
	go func() {
		dra.Connect(ctx, "hss-1", func(context.Context) (*transport.Conn, error) {
			dials.Add(1)
			c, s := pipePair()
			go silentPeer(t, s)
			return c, nil
		})
		close(done)
	}()
	eventually(t, "reconnect after watchdog failure", func() bool { return dials.Load() >= 3 })
	cancel()
	<-done
	if i, _ := reg.Get("hss-1"); i.Restarts < 2 {
		t.Fatalf("expected restarts recorded, got %d", i.Restarts)
	}
	if !sawDegraded.Load() {
		t.Fatal("peer never reported Degraded before failover")
	}
}

func TestWatchdogErrorReturned(t *testing.T) {
	dra, _ := newMgr(t, draCaps, hssRealm, "hss-1", nil)
	c, s := pipePair()
	go silentPeer(t, s)
	sess, err := dra.initiateHandshake(c, "hss-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := dra.run(context.Background(), sess); !errors.Is(err, ErrWatchdog) {
		t.Fatalf("got %v, want ErrWatchdog", err)
	}
}

func TestDialFailureBacksOffAndRetries(t *testing.T) {
	dra, _ := newMgr(t, draCaps, hssRealm, "hss-1", nil)
	ctx, cancel := context.WithCancel(context.Background())
	var dials atomic.Int32
	done := make(chan struct{})
	go func() {
		dra.Connect(ctx, "hss-1", func(context.Context) (*transport.Conn, error) {
			dials.Add(1)
			return nil, errors.New("connection refused")
		})
		close(done)
	}()
	eventually(t, "repeated dials", func() bool { return dials.Load() >= 3 })
	cancel()
	<-done
}

func TestUnknownPeerRejected(t *testing.T) {
	cases := map[string]Capabilities{
		"unknown realm": S6aCapabilities("x.evil.example.net", evilRealm, netip.MustParseAddr("198.51.100.7")),
	}
	for name, caps := range cases {
		t.Run(name, func(t *testing.T) {
			hss, reg := newMgr(t, hssCaps, draRealm, "dra-1", nil)
			c, s := pipePair()
			errc := make(chan error, 1)
			go func() { errc <- hss.Serve(context.Background(), s) }()
			if err := c.Write(NewCER(caps, 1, 2)); err != nil {
				t.Fatal(err)
			}
			ans, err := c.Read()
			if err != nil {
				t.Fatal(err)
			}
			rc, _ := resultCode(ans)
			if rc != diameter.ResultUnknownPeer || !ans.Header.IsError() || ans.Header.HopByHop != 1 || ans.Header.EndToEnd != 2 {
				t.Fatalf("want E-bit 3010 echoing ids, got rc=%d hdr=%+v", rc, ans.Header)
			}
			if err := <-errc; !errors.Is(err, ErrUnknownPeer) {
				t.Fatalf("Serve err = %v", err)
			}
			if hss.Rejected.Load() != 1 {
				t.Fatal("rejection not counted")
			}
			if reg.IsUp("dra-1") || len(reg.List()) != 0 {
				t.Fatal("unknown peer must not appear in registry")
			}
		})
	}
}

func TestNonCERFirstMessageRejected(t *testing.T) {
	hss, _ := newMgr(t, hssCaps, draRealm, "dra-1", nil)
	c, s := pipePair()
	errc := make(chan error, 1)
	go func() { errc <- hss.Serve(context.Background(), s) }()
	if err := c.Write(NewDWR(draCaps, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; !errors.Is(err, ErrUnexpectedMessage) {
		t.Fatalf("got %v", err)
	}
}

func TestNoCommonApplication(t *testing.T) {
	hss, _ := newMgr(t, hssCaps, draRealm, "dra-1", nil)
	c, s := pipePair()
	go func() { _ = hss.Serve(context.Background(), s) }()
	other := draCaps
	other.AuthApps = []uint32{4} // Diameter credit control only
	if err := c.Write(NewCER(other, 1, 1)); err != nil {
		t.Fatal(err)
	}
	ans, err := c.Read()
	if err != nil {
		t.Fatal(err)
	}
	if rc, _ := resultCode(ans); rc != diameter.ResultNoCommonApp {
		t.Fatalf("rc=%d want 5010", rc)
	}
	if ans.Header.IsError() {
		t.Fatal("E bit must be clear for 5xxx (RFC 6733 §7.1.5)")
	}
}

func TestCERMissingAVP(t *testing.T) {
	hss, _ := newMgr(t, hssCaps, draRealm, "dra-1", nil)
	c, s := pipePair()
	go func() { _ = hss.Serve(context.Background(), s) }()
	cer := NewCER(draCaps, 1, 1)
	cer.AVPs = cer.AVPs[:2] // only Origin-Host/Realm
	_ = c.Write(cer)
	ans, err := c.Read()
	if err != nil {
		t.Fatal(err)
	}
	if rc, _ := resultCode(ans); rc != diameter.ResultMissingAVP {
		t.Fatalf("rc=%d want 5005", rc)
	}
	if ans.Header.IsError() {
		t.Fatal("E bit must be clear for 5xxx (RFC 6733 §7.1.5)")
	}
	fa, ok := ans.Find(diameter.AVPFailedAVP, 0)
	if !ok {
		t.Fatal("5005 CEA must carry Failed-AVP")
	}
	kids, err := fa.Grouped()
	if err != nil || len(kids) != 1 || kids[0].Code != diameter.AVPVendorID {
		t.Fatalf("Failed-AVP should name Vendor-Id, got %+v err=%v", kids, err)
	}
}

func TestInitiatorRejectsUnexpectedAnswerer(t *testing.T) {
	// The configured peer "hss-1" answers with a realm that maps elsewhere.
	dra, _ := newMgr(t, draCaps, hssRealm, "hss-1", nil)
	c, s := pipePair()
	go func() {
		req, err := s.Read()
		if err != nil {
			return
		}
		imposter := S6aCapabilities("x."+evilRealm, evilRealm, netip.MustParseAddr("198.51.100.9"))
		_ = s.Write(NewCEA(req, imposter, diameter.ResultSuccess))
	}()
	if _, err := dra.initiateHandshake(c, "hss-1"); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("got %v, want ErrUnknownPeer", err)
	}
}

// openPair connects dra→hss and returns the dra-side session plus a capture
// of application answers delivered to dra's handler.
func openPair(t *testing.T, hssMut func(*Config)) (*Session, <-chan *diameter.Message) {
	t.Helper()
	answers := make(chan *diameter.Message, 4)
	dra, _ := newMgr(t, draCaps, hssRealm, "hss-1", func(c *Config) {
		c.Handler = func(_ *Session, m *diameter.Message) { answers <- m }
	})
	hss, _ := newMgr(t, hssCaps, draRealm, "dra-1", func(c *Config) {
		c.Tw = time.Minute
		if hssMut != nil {
			hssMut(c)
		}
	})
	dra.cfg.Tw = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c, s := pipePair()
	go func() { _ = hss.Serve(ctx, s) }()
	sess, err := dra.initiateHandshake(c, "hss-1")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = dra.run(ctx, sess) }()
	return sess, answers
}

func appRequest(code uint32, extra ...diameter.AVP) *diameter.Message {
	m := &diameter.Message{Header: diameter.Header{
		Version: diameter.Version, Flags: diameter.FlagRequest | diameter.FlagProxiable,
		Code: code, AppID: diameter.AppIDS6a, HopByHop: 77, EndToEnd: 88,
	}}
	m.AVPs = append(m.AVPs, diameter.NewUTF8String(diameter.AVPSessionID, diameter.AVPFlagMandatory, 0, "dra01;1;1"))
	m.AVPs = append(m.AVPs, extra...)
	return m
}

func TestUnroutableRequestGets3002(t *testing.T) {
	sess, answers := openPair(t, nil)
	if err := sess.Send(appRequest(diameter.CmdUpdateLocation)); err != nil {
		t.Fatal(err)
	}
	checkError(t, <-answers, diameter.ResultUnableToDeliver)
}

func TestLoopDetected3005(t *testing.T) {
	sess, answers := openPair(t, nil)
	rr := diameter.NewDiameterIdentity(diameter.AVPRouteRecord, diameter.AVPFlagMandatory, 0, hssHost)
	if err := sess.Send(appRequest(diameter.CmdUpdateLocation, rr)); err != nil {
		t.Fatal(err)
	}
	checkError(t, <-answers, diameter.ResultLoopDetected)
}

func checkError(t *testing.T, ans *diameter.Message, want uint32) {
	t.Helper()
	if ans.Header.IsRequest() || !ans.Header.IsError() {
		t.Fatalf("want E-bit answer, flags=%#x", ans.Header.Flags)
	}
	if rc, _ := resultCode(ans); rc != want {
		t.Fatalf("rc=%d want %d", rc, want)
	}
	h := ans.Header
	if h.HopByHop != 77 || h.EndToEnd != 88 || h.Code != diameter.CmdUpdateLocation || h.AppID != diameter.AppIDS6a {
		t.Fatalf("answer did not mirror request: %+v", h)
	}
	if !h.IsProxiable() {
		t.Fatal("P bit should be inherited")
	}
	if a, ok := ans.Find(diameter.AVPOriginHost, 0); !ok || string(a.Data) != hssHost {
		t.Fatal("missing Origin-Host")
	}
	if a, ok := ans.Find(diameter.AVPSessionID, 0); !ok || string(a.Data) != "dra01;1;1" {
		t.Fatal("Session-Id not echoed")
	}
}

func TestElection(t *testing.T) {
	// local host "dra01..." < "hss01..." so the remote is the higher host.
	cases := []struct {
		name         string
		local        string
		oldInit      bool
		newInit      bool
		wantNewOpens bool
	}{
		{"remote higher: old initiated by us, new by remote wins", draHost, true, false, true},
		{"remote higher: old by remote, new initiated by us loses", draHost, false, true, false},
		{"local higher: new initiated by us wins", hssHost, false, true, true},
		{"local higher: new by remote loses", hssHost, true, false, false},
		{"same role: newer replaces stale", draHost, true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local := draCaps
			local.Host = tc.local
			remote := hssHost
			if tc.local == hssHost {
				remote = draHost
			}
			m := NewManager(Config{Local: local, Log: quiet})
			rc := Capabilities{Host: remote, Realm: hssRealm}
			old := m.newSession(nil, tc.oldInit, rc, "p")
			nw := m.newSession(nil, tc.newInit, rc, "p")
			if !m.register(old) {
				t.Fatal("first connection must open")
			}
			got := m.register(nw)
			if got != tc.wantNewOpens {
				t.Fatalf("new opens = %v, want %v", got, tc.wantNewOpens)
			}
			select {
			case <-old.killed:
				if !tc.wantNewOpens {
					t.Fatal("old connection killed although it won")
				}
			default:
				if tc.wantNewOpens {
					t.Fatal("old connection should be closed")
				}
			}
			// A loser must not tear down the registered winner's state.
			if tc.wantNewOpens {
				m.unregister(old)
				if cur, _ := m.Session(remote); cur != nw {
					t.Fatal("stale unregister removed the winner")
				}
			}
		})
	}
}

func TestErrorAnswerCodes(t *testing.T) {
	req := appRequest(diameter.CmdAuthenticationInfo)
	for _, rc := range []uint32{
		diameter.ResultUnableToDeliver, diameter.ResultRealmNotServed,
		diameter.ResultTooBusy, diameter.ResultLoopDetected,
		diameter.ResultMissingAVP, diameter.ResultNoCommonApp, diameter.ResultUnableToComply,
	} {
		ans := diameter.ErrorAnswer(req, rc, draHost, draRealm, "test")
		raw, err := ans.Encode()
		if err != nil {
			t.Fatal(err)
		}
		dec, err := diameter.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Header.IsRequest() || dec.Header.IsError() != diameter.IsProtocolError(rc) || dec.Header.HopByHop != 77 || dec.Header.EndToEnd != 88 {
			t.Fatalf("rc %d: bad header %+v", rc, dec.Header)
		}
		a, _ := dec.Find(diameter.AVPResultCode, 0)
		if got, _ := a.Unsigned32(); got != rc {
			t.Fatalf("result code %d want %d", got, rc)
		}
		if _, ok := dec.Find(diameter.AVPErrorMessage, 0); !ok {
			t.Fatal("Error-Message missing")
		}
	}
	if rcs := []uint32{3002, 3003, 3004, 3005}; rcs[0] != diameter.ResultUnableToDeliver ||
		rcs[1] != diameter.ResultRealmNotServed || rcs[2] != diameter.ResultTooBusy || rcs[3] != diameter.ResultLoopDetected {
		t.Fatal("result code constants drifted from RFC 6733")
	}
}

func TestStoreAuthorizerFailsClosed(t *testing.T) {
	if _, ok := StoreAuthorizer(nil)(hssHost, hssRealm); ok {
		t.Fatal("nil store must deny")
	}
	if _, ok := DenyAll(hssHost, hssRealm); ok {
		t.Fatal("DenyAll must deny")
	}
}

func TestHostSpoofingWithinAllowedRealmRejected(t *testing.T) {
	hss, reg := newMgr(t, hssCaps, draRealm, "dra-1", nil)
	spoof := S6aCapabilities("attacker."+draRealm, draRealm, netip.MustParseAddr("198.51.100.7"))
	c, s := pipePair()
	errc := make(chan error, 1)
	go func() { errc <- hss.Serve(context.Background(), s) }()
	if err := c.Write(NewCER(spoof, 1, 2)); err != nil {
		t.Fatal(err)
	}
	ans, err := c.Read()
	if err != nil {
		t.Fatal(err)
	}
	if rc, _ := resultCode(ans); rc != diameter.ResultUnknownPeer || !ans.Header.IsError() {
		t.Fatalf("want E-bit 3010, got rc=%d", rc)
	}
	if err := <-errc; !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("Serve err = %v", err)
	}
	if len(reg.List()) != 0 {
		t.Fatal("spoofed host must not create a registry entry")
	}
}

func TestAuthorizerBindsHostAndRealm(t *testing.T) {
	a := authFor(t, draRealm, "dra-1")
	if n, ok := a(draHost, draRealm); !ok || n != "dra-1" {
		t.Fatalf("configured host denied: %q %v", n, ok)
	}
	if _, ok := a("other."+draRealm, draRealm); ok {
		t.Fatal("unconfigured host in allowed realm must be denied")
	}
	if _, ok := a(draHost, evilRealm); ok {
		t.Fatal("realm off the allowlist must be denied")
	}
}

func TestSpoofedHostCannotEvictSession(t *testing.T) {
	m := NewManager(Config{Local: hssCaps, Log: quiet})
	rc := Capabilities{Host: draHost, Realm: draRealm}
	old := m.newSession(nil, false, rc, "dra-1")
	old.remoteIP = netip.MustParseAddr("192.0.2.10")
	imp := m.newSession(nil, false, rc, "dra-1")
	imp.remoteIP = netip.MustParseAddr("198.51.100.99")
	if !m.register(old) {
		t.Fatal("first connection must open")
	}
	if m.register(imp) {
		t.Fatal("same-role connection from another source must not replace the session")
	}
	select {
	case <-old.killed:
		t.Fatal("legitimate session was evicted")
	default:
	}
	again := m.newSession(nil, false, rc, "dra-1")
	again.remoteIP = old.remoteIP
	if !m.register(again) {
		t.Fatal("same-source reconnect should replace stale session")
	}
}

// The far end of each pipe is never read, so writes block until the write
// deadline fires.
func TestNonReadingPeerCannotStallLoop(t *testing.T) {
	dra, _ := newMgr(t, draCaps, hssRealm, "hss-1", func(c *Config) {
		c.Tw = 10 * time.Millisecond
		c.FrameTimeout = 50 * time.Millisecond
		c.DPRTimeout = 50 * time.Millisecond
	})
	c, far := pipePair()
	defer far.Close()
	sess := dra.newSession(c, true, hssCaps, "hss-1")
	if !dra.register(sess) {
		t.Fatal("register")
	}
	c.SetWriteTimeout(dra.cfg.FrameTimeout)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- dra.run(ctx, sess) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected a write timeout error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run stalled on a non-reading peer (DWR)")
	}

	// Shutdown path: the DPR write must also be bounded.
	dra.cfg.Tw = time.Minute
	c2, far2 := pipePair()
	defer far2.Close()
	sess2 := dra.newSession(c2, true, hssCaps, "hss-2")
	c2.SetWriteTimeout(dra.cfg.FrameTimeout)
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- dra.run(ctx2, sess2) }()
	time.Sleep(20 * time.Millisecond)
	cancel2()
	select {
	case <-done2:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown stalled on a non-reading peer (DPR)")
	}
}

func TestCapabilitiesRoundTrip(t *testing.T) {
	cer := NewCER(draCaps, 5, 6)
	raw, err := cer.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := diameter.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCapabilities(dec)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != draHost || got.Realm != draRealm || len(got.HostIPs) != 1 ||
		len(got.AuthApps) != 1 || got.AuthApps[0] != diameter.AppIDS6a {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if _, ok := dec.Find(diameter.AVPVendorSpecificAppID, 0); !ok {
		t.Fatal("Vendor-Specific-Application-Id missing")
	}
}
