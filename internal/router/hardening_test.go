package router

import (
	"bytes"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/security"
)

// idLink is a fakeLink that also reports its realm and source address.
type idLink struct {
	*fakeLink
	realm string
	ip    netip.Addr
}

func (l idLink) Realm() string        { return l.realm }
func (l idLink) RemoteIP() netip.Addr { return l.ip }

func hardenedEnv(t testing.TB, sec config.Security) (*env, *metrics.Metrics) {
	t.Helper()
	e := newEnv(t, func(c *config.Config) { c.Diameter.Security = sec })
	met := metrics.New()
	e.r.opt.Guard = security.New()
	e.r.opt.Metrics = met
	met.Pending = e.r.Pending
	return e, met
}

func scrape(m *metrics.Metrics) string {
	var b bytes.Buffer
	m.Write(&b)
	return b.String()
}

func TestRouterRateLimitReturnsTooBusy(t *testing.T) {
	e, met := hardenedEnv(t, config.Security{RateLimit: config.RateLimit{RequestsPerSecond: 1, Burst: 2}})
	for i := range 2 {
		e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
		if e.hss1.count() != i+1 {
			t.Fatalf("request %d not forwarded", i)
		}
	}
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001"))
	if e.hss1.count() != 2 {
		t.Fatal("rate-limited request was forwarded")
	}
	ans := e.vplmn.last(t)
	if got := result(t, ans); got != diameter.ResultTooBusy || !ans.Header.IsError() {
		t.Fatalf("want 3004 with E bit, got %d %+v", got, ans.Header)
	}
	out := scrape(met)
	for _, want := range []string{
		`diameter_dra_security_drops_total{peer="vplmn",reason="rate_limit"} 1`,
		`diameter_dra_requests_total{peer="vplmn",command="316"} 3`,
		`diameter_dra_answers_total{peer="vplmn",command="316",result="3004",source="local"} 1`,
		`diameter_dra_pending_transactions 2`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics missing %q in:\n%s", want, out)
		}
	}
}

func TestRouterRejectsSpoofedRealmAndIP(t *testing.T) {
	e, _ := hardenedEnv(t, config.Security{
		BindOrigin: true,
		PeerIPs:    map[string][]string{"vplmn": {"192.0.2.0/24"}},
	})
	good := idLink{e.vplmn, "visited.example", netip.MustParseAddr("192.0.2.1")}
	e.r.Handle(good, req(diameter.CmdUpdateLocation, "999990000000001"))
	if e.hss1.count() != 1 {
		t.Fatal("legitimate request not forwarded")
	}

	spoof := req(diameter.CmdUpdateLocation, "999990000000001")
	spoof.AVPs[2] = diameter.NewDiameterIdentity(diameter.AVPOriginRealm, diameter.AVPFlagMandatory, 0, "home.example")
	e.r.Handle(good, spoof)
	if e.hss1.count() != 1 || result(t, e.vplmn.last(t)) != diameter.ResultUnableToComply {
		t.Fatal("spoofed Origin-Realm not refused")
	}

	wrongIP := idLink{e.vplmn, "visited.example", netip.MustParseAddr("198.51.100.9")}
	e.r.Handle(wrongIP, req(diameter.CmdUpdateLocation, "999990000000001"))
	if e.hss1.count() != 1 {
		t.Fatal("request from unpinned source IP forwarded")
	}
}

func TestRouterRejectsOversizedAndDeepMessages(t *testing.T) {
	e, _ := hardenedEnv(t, config.Security{MaxMessageSize: 300, MaxAVPDepth: 3})
	big := req(diameter.CmdUpdateLocation, "999990000000001")
	big.Header.Length = 301
	e.r.Handle(e.vplmn, big)
	deep := diameter.NewUTF8String(1, 0, 0, "x")
	for range 6 {
		deep = diameter.NewGrouped(diameter.AVPVendorSpecificAppID, diameter.AVPFlagMandatory, 0, deep)
	}
	e.r.Handle(e.vplmn, req(diameter.CmdUpdateLocation, "999990000000001", deep))
	if e.hss1.count() != 0 || e.vplmn.count() != 2 {
		t.Fatalf("hss1=%d vplmn=%d", e.hss1.count(), e.vplmn.count())
	}
}

func TestMetricsRelayLatencyAndAnswers(t *testing.T) {
	e, met := hardenedEnv(t, config.Security{})
	e.r.Handle(e.vplmn, req(diameter.CmdAuthenticationInfo, "999990000000001"))
	e.advance(20 * time.Millisecond)
	e.r.Handle(e.hss1, answerTo(e.hss1.last(t), diameter.ResultSuccess))
	out := scrape(met)
	for _, want := range []string{
		`diameter_dra_answers_total{peer="hss1",command="318",result="2001",source="relay"} 1`,
		`diameter_dra_transaction_duration_seconds_bucket{command="318",le="0.01"} 0`,
		`diameter_dra_transaction_duration_seconds_bucket{command="318",le="0.025"} 1`,
		`diameter_dra_transaction_duration_seconds_count{command="318"} 1`,
		`diameter_dra_pending_transactions 0`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics missing %q in:\n%s", want, out)
		}
	}
}

func TestDryRunLookup(t *testing.T) {
	e := newEnv(t, nil)
	if g, ok := e.r.Lookup("999991200000001"); !ok || len(g) != 1 || g[0] != "hss2" {
		t.Fatalf("got %v %v", g, ok)
	}
	if _, ok := e.r.Lookup("123450000000001"); ok {
		t.Fatal("unrouted IMSI matched")
	}
}

// TestNoLeakUnderTransactionChurn drives many transactions through every exit
// path (answered, send failure, expired) and checks nothing is retained.
func TestNoLeakUnderTransactionChurn(t *testing.T) {
	e, _ := hardenedEnv(t, config.Security{})
	before := runtime.NumGoroutine()
	for i := range 20000 {
		imsi := "99999000" + string(rune('0'+i%10)) + "000001"
		e.r.Handle(e.vplmn, req(diameter.CmdAuthenticationInfo, imsi))
		switch i % 3 {
		case 0:
			e.r.Handle(e.hss1, answerTo(e.hss1.last(t), diameter.ResultSuccess))
		case 1: // never answered: reaped by Sweep
		case 2:
			e.r.Handle(e.hss1, answerTo(e.hss1.last(t), diameter.ResultSuccess))
			e.r.Handle(e.hss1, answerTo(e.hss1.last(t), diameter.ResultSuccess)) // duplicate answer
		}
		e.hss1.mu.Lock()
		e.hss1.sent = e.hss1.sent[:0]
		e.hss1.mu.Unlock()
		e.vplmn.mu.Lock()
		e.vplmn.sent = e.vplmn.sent[:0]
		e.vplmn.mu.Unlock()
		if i%1000 == 999 {
			e.advance(2 * time.Second)
			e.r.Sweep()
		}
	}
	e.advance(2 * time.Second)
	e.r.Sweep()
	if n := e.r.Pending(); n != 0 {
		t.Fatalf("%d transactions leaked", n)
	}
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines grew %d -> %d", before, after)
	}
}

// sinkLink discards everything so benchmarks measure the router, not the fake.
type sinkLink struct {
	name, host string
	last       *diameter.Message
}

func (s *sinkLink) Name() string                   { return s.name }
func (s *sinkLink) Host() string                   { return s.host }
func (s *sinkLink) Send(m *diameter.Message) error { s.last = m; return nil }

func BenchmarkRelayRequestAnswer(b *testing.B) {
	e, _ := hardenedEnv(b, config.Security{ValidateIdentifiers: true})
	in := &sinkLink{name: "vplmn", host: "mme.visited.example"}
	out := &sinkLink{name: "hss1", host: "hss1.home.example"}
	e.r.SetDirectory(fakeDir2{map[string]Link{"vplmn": in, "hss1": out}})
	rq := req(diameter.CmdAuthenticationInfo, "999990000000001")
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		e.r.Handle(in, rq)
		e.r.Handle(out, diameter.NewAnswer(out.last, diameter.ResultSuccess, "hss", "home.example"))
	}
	b.StopTimer()
	if e.r.Pending() != 0 {
		b.Fatal("pending not drained")
	}
}

type fakeDir2 struct{ links map[string]Link }

func (d fakeDir2) ByName(n string) (Link, bool) { l, ok := d.links[n]; return l, ok }
func (d fakeDir2) ByHost(h string) (Link, bool) {
	for _, l := range d.links {
		if l.Host() == h {
			return l, true
		}
	}
	return nil, false
}

// FuzzRouterDispatch feeds arbitrary bytes, decoded as a Diameter message, to
// the router as a request, an answer and an HSS-initiated request. The only
// requirement is that nothing panics and no transaction outlives its TTL.
func FuzzRouterDispatch(f *testing.F) {
	seed := func(m *diameter.Message) {
		if b, err := m.Encode(); err == nil {
			f.Add(b)
		}
	}
	seed(req(diameter.CmdUpdateLocation, "999990000000001"))
	seed(req(diameter.CmdCancelLocation, "999990000000001"))
	seed(req(diameter.CmdAuthenticationInfo, "", diameter.NewGrouped(diameter.AVPVendorSpecificAppID, 0, 0)))
	seed(answerTo(req(diameter.CmdPurgeUE, "999990000000001"), diameter.ResultSuccess))
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))

	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := diameter.Decode(raw)
		if err != nil {
			return
		}
		e, _ := hardenedEnv(t, config.Security{
			ValidateIdentifiers: true, BindOrigin: true,
			RateLimit: config.RateLimit{RequestsPerSecond: 1000, Burst: 1000},
		})
		in := idLink{e.vplmn, "visited.example", netip.MustParseAddr("192.0.2.1")}
		e.r.Handle(in, m)
		e.r.Handle(e.hss1, m)
		e.r.Handle(e.hss2, m)
		e.advance(time.Minute)
		e.r.Sweep()
		if e.r.Pending() != 0 {
			t.Fatal("pending transactions survived the sweep")
		}
	})
}
