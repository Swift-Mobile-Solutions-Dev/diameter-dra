package router

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

type fakeLink struct {
	name, host string
	mu         sync.Mutex
	sent       []*diameter.Message
	fail       bool
}

func (f *fakeLink) Name() string { return f.name }
func (f *fakeLink) Host() string { return f.host }
func (f *fakeLink) Send(m *diameter.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("down")
	}
	f.sent = append(f.sent, m)
	return nil
}
func (f *fakeLink) last(t *testing.T) *diameter.Message {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		t.Fatalf("%s: nothing sent", f.name)
	}
	return f.sent[len(f.sent)-1]
}
func (f *fakeLink) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.sent) }

type fakeDir struct{ links map[string]*fakeLink }

func (d fakeDir) ByName(n string) (Link, bool) {
	l, ok := d.links[n]
	if !ok || l.fail {
		return nil, false
	}
	return l, true
}
func (d fakeDir) ByHost(h string) (Link, bool) {
	for _, l := range d.links {
		if l.host == h && !l.fail {
			return l, true
		}
	}
	return nil, false
}

type env struct {
	r                 *Router
	vplmn, hss1, hss2 *fakeLink
	now               time.Time
	nowMu             sync.Mutex
}

func newEnv(t *testing.T, mut func(*config.Config)) *env {
	t.Helper()
	cfg := &config.Config{}
	cfg.Peers = []core.Peer{
		{Name: "vplmn", Address: "192.0.2.1:3868", Realm: "visited.example"},
		{Name: "hss1", Address: "203.0.113.1:3868", Realm: "home.example"},
		{Name: "hss2", Address: "203.0.113.2:3868", Realm: "home.example"},
	}
	cfg.Routes.IMSI = []core.Route{
		{Match: "99999", Peer: "hss1", Priority: 10, Name: "a"},
		{Match: "99999", Peer: "hss2", Priority: 5, Name: "b"},
		{Match: "9999912", Peer: "hss2", Priority: 1, Name: "c"},
	}
	if mut != nil {
		mut(cfg)
	}
	e := &env{
		vplmn: &fakeLink{name: "vplmn", host: "mme.visited.example"},
		hss1:  &fakeLink{name: "hss1", host: "hss1.home.example"},
		hss2:  &fakeLink{name: "hss2", host: "hss2.home.example"},
		now:   time.Unix(1000, 0),
	}
	e.r = New(Options{
		LocalHost: "dra.example", LocalRealm: "dra.example",
		Source: func() *config.Config { return cfg },
		TTL:    time.Second, MaxPending: 1024,
		Now: func() time.Time { e.nowMu.Lock(); defer e.nowMu.Unlock(); return e.now },
	})
	e.r.SetDirectory(fakeDir{map[string]*fakeLink{"vplmn": e.vplmn, "hss1": e.hss1, "hss2": e.hss2}})
	return e
}

func (e *env) advance(d time.Duration) { e.nowMu.Lock(); e.now = e.now.Add(d); e.nowMu.Unlock() }

func req(code uint32, imsi string, extra ...diameter.AVP) *diameter.Message {
	m := &diameter.Message{Header: diameter.Header{
		Flags: diameter.FlagRequest | diameter.FlagProxiable, Code: code,
		AppID: diameter.AppIDS6a, HopByHop: 0xAAAA, EndToEnd: 0xBBBB,
	}}
	m.AVPs = []diameter.AVP{
		diameter.NewUTF8String(diameter.AVPSessionID, diameter.AVPFlagMandatory, 0, "mme;1;2"),
		diameter.NewDiameterIdentity(diameter.AVPOriginHost, diameter.AVPFlagMandatory, 0, "mme.visited.example"),
		diameter.NewDiameterIdentity(diameter.AVPOriginRealm, diameter.AVPFlagMandatory, 0, "visited.example"),
		diameter.NewDiameterIdentity(diameter.AVPDestinationRealm, diameter.AVPFlagMandatory, 0, "home.example"),
	}
	if imsi != "" {
		m.AVPs = append(m.AVPs, diameter.NewUTF8String(diameter.AVPUserName, diameter.AVPFlagMandatory, 0, imsi))
	}
	m.AVPs = append(m.AVPs, extra...)
	return m
}

func result(t *testing.T, m *diameter.Message) uint32 {
	t.Helper()
	a, ok := m.Find(diameter.AVPResultCode, 0)
	if !ok {
		t.Fatal("no Result-Code")
	}
	v, _ := a.Unsigned32()
	return v
}

func answerTo(r *diameter.Message, res uint32) *diameter.Message {
	return diameter.NewAnswer(r, res, "hss", "home.example")
}

func TestForwardCommandsAndAnswerCorrelation(t *testing.T) {
	for _, code := range []uint32{diameter.CmdAuthenticationInfo, diameter.CmdUpdateLocation, diameter.CmdPurgeUE, diameter.CmdNotify} {
		e := newEnv(t, nil)
		in := req(code, "999990000000001")
		e.r.Handle(e.vplmn, in)
		out := e.hss1.last(t)
		if out.Header.Code != code || out.Header.EndToEnd != 0xBBBB {
			t.Fatalf("cmd %d: bad header %+v", code, out.Header)
		}
		if out.Header.HopByHop == 0xAAAA {
			t.Fatalf("cmd %d: hop-by-hop not rewritten", code)
		}
		if in.Header.HopByHop != 0xAAAA {
			t.Fatal("input request mutated")
		}
		if sid, _ := out.Find(diameter.AVPSessionID, 0); string(sid.Data) != "mme;1;2" {
			t.Fatal("session-id changed")
		}
		if e.r.Pending() != 1 {
			t.Fatalf("pending = %d", e.r.Pending())
		}
		e.r.Handle(e.hss1, answerTo(out, diameter.ResultSuccess))
		got := e.vplmn.last(t)
		if got.Header.HopByHop != 0xAAAA || got.Header.EndToEnd != 0xBBBB || e.r.Pending() != 0 {
			t.Fatalf("cmd %d: bad answer correlation %+v pending=%d", code, got.Header, e.r.Pending())
		}
	}
}

func TestLongestPrefixAndTieBreak(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999991200000001"))
	if e.hss2.count() != 1 || e.hss1.count() != 0 {
		t.Fatal("longest prefix 9999912 should go to hss2")
	}
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999993300000001"))
	if e.hss1.count() != 1 {
		t.Fatal("priority 10 (hss1) should win for 99999")
	}
	// Identical prefix and priority: lowest Name wins deterministically.
	e2 := newEnv(t, func(c *config.Config) {
		c.Routes.IMSI = []core.Route{
			{Match: "99999", Peer: "hss2", Priority: 1, Name: "z"},
			{Match: "99999", Peer: "hss1", Priority: 1, Name: "a"},
		}
	})
	e2.r.Handle(e2.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	if e2.hss1.count() != 1 {
		t.Fatal("name tie-break should pick hss1")
	}
}

func TestFailoverToSecondary(t *testing.T) {
	e := newEnv(t, nil)
	e.hss1.fail = true // down: not in directory
	e.r.Handle(e.vplmn, req(diameter.CmdAuthenticationInfo, "999990000000001"))
	if e.hss2.count() != 1 {
		t.Fatal("expected failover to hss2")
	}
	// Peer present in the directory but the write fails: still fails over.
	e = newEnv(t, nil)
	e.r.SetDirectory(sendFailDir{fakeDir{map[string]*fakeLink{"vplmn": e.vplmn, "hss1": e.hss1, "hss2": e.hss2}}})
	e.hss1.fail = true
	e.r.Handle(e.vplmn, req(diameter.CmdAuthenticationInfo, "999990000000001"))
	if e.hss2.count() != 1 || e.r.Pending() != 1 {
		t.Fatalf("send failure failover: hss2=%d pending=%d", e.hss2.count(), e.r.Pending())
	}
}

type sendFailDir struct{ fakeDir }

func (d sendFailDir) ByName(n string) (Link, bool) { l, ok := d.links[n]; return l, ok }

func TestNoHealthyRouteAndUnknownPrefix(t *testing.T) {
	e := newEnv(t, nil)
	e.hss1.fail, e.hss2.fail = true, true
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	a := e.vplmn.last(t)
	if result(t, a) != diameter.ResultUnableToDeliver || !a.Header.IsError() || a.Header.IsRequest() {
		t.Fatalf("want 3002 error answer, got %+v", a)
	}
	if a.Header.HopByHop != 0xAAAA || e.r.Pending() != 0 {
		t.Fatal("bad hbh or leaked pending")
	}
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "310150000000001"))
	if result(t, e.vplmn.last(t)) != diameter.ResultRealmNotServed {
		t.Fatal("unknown prefix must fail closed with 3003")
	}
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, ""))
	if result(t, e.vplmn.last(t)) != diameter.ResultMissingAVP {
		t.Fatal("missing User-Name must be 5005")
	}
}

func TestTimeoutCleanup(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < 50; i++ {
		e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	}
	if e.r.Pending() != 50 {
		t.Fatalf("pending = %d", e.r.Pending())
	}
	e.advance(500 * time.Millisecond)
	e.r.Sweep()
	if e.r.Pending() != 50 || e.vplmn.count() != 0 {
		t.Fatal("swept too early")
	}
	e.advance(600 * time.Millisecond)
	e.r.Sweep()
	if e.r.Pending() != 0 || e.vplmn.count() != 50 {
		t.Fatalf("pending=%d answers=%d", e.r.Pending(), e.vplmn.count())
	}
	a := e.vplmn.last(t)
	if result(t, a) != diameter.ResultUnableToDeliver || a.Header.HopByHop != 0xAAAA || a.Header.EndToEnd != 0xBBBB {
		t.Fatalf("bad timeout answer %+v", a.Header)
	}
	// A late answer is dropped.
	e.r.Handle(e.hss1, answerTo(e.hss1.last(t), diameter.ResultSuccess))
	if e.vplmn.count() != 50 {
		t.Fatal("late answer forwarded")
	}
}

func TestAnswerFromWrongPeerDropped(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	e.r.Handle(e.hss2, answerTo(e.hss1.last(t), diameter.ResultSuccess))
	if e.vplmn.count() != 0 || e.r.Pending() != 1 {
		t.Fatal("answer from non-egress peer must be ignored")
	}
}

func TestPendingTableBound(t *testing.T) {
	e := newEnv(t, nil)
	e.r = New(Options{LocalHost: "dra.example", LocalRealm: "dra.example", MaxPending: numShards,
		Source: e.r.opt.Source, Now: e.r.opt.Now})
	e.r.SetDirectory(fakeDir{map[string]*fakeLink{"vplmn": e.vplmn, "hss1": e.hss1, "hss2": e.hss2}})
	for i := 0; i < 4*numShards; i++ {
		e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	}
	if e.r.Pending() > numShards {
		t.Fatalf("pending %d exceeds bound", e.r.Pending())
	}
	if result(t, e.vplmn.last(t)) != diameter.ResultTooBusy {
		t.Fatal("expected 3004 when full")
	}
}

func TestLoopDetectionAndRouteRecord(t *testing.T) {
	e := newEnv(t, nil)
	loop := req(diameter.CmdUpdateLocation, "999990000000001",
		diameter.NewDiameterIdentity(diameter.AVPRouteRecord, diameter.AVPFlagMandatory, 0, "DRA.example"))
	e.r.Handle(e.vplmn, loop)
	if result(t, e.vplmn.last(t)) != diameter.ResultLoopDetected || e.hss1.count() != 0 {
		t.Fatal("loop not detected")
	}
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	rr := e.hss1.last(t).FindAll(diameter.AVPRouteRecord, 0)
	if len(rr) != 1 {
		t.Fatalf("want 1 Route-Record, got %d", len(rr))
	}
	if s, _ := rr[0].DiameterIdentity(); s != "mme.visited.example" {
		t.Fatalf("route-record = %q", s)
	}
}

func TestSponsorIdentityPreservedAndOverridden(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	out := e.hss1.last(t)
	if h, _ := out.Find(diameter.AVPOriginHost, 0); string(h.Data) != "mme.visited.example" {
		t.Fatal("Origin-Host not preserved")
	}
	if r, _ := out.Find(diameter.AVPOriginRealm, 0); string(r.Data) != "visited.example" {
		t.Fatal("Origin-Realm not preserved")
	}
	e = newEnv(t, func(c *config.Config) {
		c.Diameter.Routing.Sponsor = map[string]config.Sponsor{"hss1": {OriginRealm: "sponsor.example"}}
	})
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	out = e.hss1.last(t)
	if r, _ := out.Find(diameter.AVPOriginRealm, 0); string(r.Data) != "sponsor.example" {
		t.Fatal("sponsor realm override not applied")
	}
	if h, _ := out.Find(diameter.AVPOriginHost, 0); string(h.Data) != "mme.visited.example" {
		t.Fatal("unset sponsor host must be preserved")
	}
}

func TestReverseCommands(t *testing.T) {
	codes := []uint32{diameter.CmdCancelLocation, diameter.CmdInsertSubscriber, diameter.CmdDeleteSubscriber, diameter.CmdReset}
	for _, code := range codes {
		// By Destination-Host.
		e := newEnv(t, nil)
		e.r.Handle(e.hss1, req(code, "999990000000001",
			diameter.NewDiameterIdentity(diameter.AVPDestinationHost, diameter.AVPFlagMandatory, 0, "mme.visited.example")))
		out := e.vplmn.last(t)
		if out.Header.Code != code || out.Header.HopByHop == 0xAAAA {
			t.Fatalf("cmd %d by host: %+v", code, out.Header)
		}
		e.r.Handle(e.vplmn, answerTo(out, diameter.ResultSuccess))
		if a := e.hss1.last(t); a.Header.HopByHop != 0xAAAA || e.r.Pending() != 0 {
			t.Fatalf("cmd %d reverse answer not correlated", code)
		}
		// By Destination-Realm.
		e = newEnv(t, nil)
		r := req(code, "")
		r.AVPs[3] = diameter.NewDiameterIdentity(diameter.AVPDestinationRealm, diameter.AVPFlagMandatory, 0, "visited.example")
		e.r.Handle(e.hss1, r)
		if e.vplmn.count() != 1 {
			t.Fatalf("cmd %d by realm not routed", code)
		}
	}
}

func TestReverseViaLearnedBinding(t *testing.T) {
	e := newEnv(t, nil)
	ulr := req(diameter.CmdUpdateLocation, "999990000000001")
	e.r.Handle(e.vplmn, ulr)
	e.r.Handle(e.hss1, answerTo(e.hss1.last(t), diameter.ResultSuccess))
	// CLR with an unroutable realm: only the binding can find the VPLMN.
	clr := req(diameter.CmdCancelLocation, "999990000000001")
	clr.AVPs[3] = diameter.NewDiameterIdentity(diameter.AVPDestinationRealm, diameter.AVPFlagMandatory, 0, "elsewhere.example")
	e.r.Handle(e.hss1, clr)
	if e.vplmn.count() != 2 { // ULA + CLR
		t.Fatal("binding not used for CLR")
	}
	// Purge success removes the binding.
	e.r.Handle(e.vplmn, req(diameter.CmdPurgeUE, "999990000000001"))
	e.r.Handle(e.hss1, answerTo(e.hss1.last(t), diameter.ResultSuccess))
	e.r.Handle(e.hss1, clr)
	if result(t, e.hss1.last(t)) != diameter.ResultUnableToDeliver {
		t.Fatal("binding should be gone after PUR")
	}
	// Bindings expire.
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	e.r.Handle(e.hss1, answerTo(e.hss1.last(t), diameter.ResultSuccess))
	e.advance(DefaultBindingTTL + time.Second)
	e.r.Handle(e.hss1, clr)
	if result(t, e.hss1.last(t)) != diameter.ResultUnableToDeliver {
		t.Fatal("expired binding used")
	}
}

func TestReverseUnavailable(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.hss1, req(diameter.CmdCancelLocation, "999990000000001",
		diameter.NewDiameterIdentity(diameter.AVPDestinationHost, diameter.AVPFlagMandatory, 0, "gone.example")))
	if result(t, e.hss1.last(t)) != diameter.ResultUnableToDeliver {
		t.Fatal("want 3002")
	}
}

func TestUnsupportedAppAndNoConfig(t *testing.T) {
	e := newEnv(t, nil)
	m := req(diameter.CmdUpdateLocation, "999990000000001")
	m.Header.AppID = 99
	e.r.Handle(e.vplmn, m)
	if result(t, e.vplmn.last(t)) != diameter.ResultAppUnsupported {
		t.Fatal("want 3007")
	}
	e.r.opt.Source = func() *config.Config { return nil }
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	if result(t, e.vplmn.last(t)) != diameter.ResultUnableToDeliver {
		t.Fatal("no config must fail closed")
	}
}

func TestConcurrentRelay(t *testing.T) {
	e := newEnv(t, nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
				e.r.Sweep()
			}
		}()
	}
	wg.Wait()
	e.advance(time.Minute)
	e.r.Sweep()
	if e.r.Pending() != 0 {
		t.Fatalf("leaked %d entries", e.r.Pending())
	}
}
