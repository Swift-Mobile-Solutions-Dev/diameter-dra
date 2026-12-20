package security

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

func request(realm, imsi string, extra ...diameter.AVP) *diameter.Message {
	m := &diameter.Message{Header: diameter.Header{Flags: diameter.FlagRequest, Code: diameter.CmdUpdateLocation, AppID: diameter.AppIDS6a}}
	m.AVPs = []diameter.AVP{
		diameter.NewDiameterIdentity(diameter.AVPOriginRealm, diameter.AVPFlagMandatory, 0, realm),
	}
	if imsi != "" {
		m.AVPs = append(m.AVPs, diameter.NewUTF8String(diameter.AVPUserName, diameter.AVPFlagMandatory, 0, imsi))
	}
	m.AVPs = append(m.AVPs, extra...)
	return m
}

func nested(depth int) diameter.AVP {
	a := diameter.NewUTF8String(1, 0, 0, "x")
	for range depth {
		a = diameter.NewGrouped(diameter.AVPVendorSpecificAppID, diameter.AVPFlagMandatory, 0, a)
	}
	return a
}

func TestRateLimitTokenBucket(t *testing.T) {
	g := New()
	now := time.Unix(100, 0)
	g.now = func() time.Time { return now }
	g.Configure(config.Security{RateLimit: config.RateLimit{RequestsPerSecond: 10, Burst: 3}})
	p := Peer{Name: "a"}
	m := request("r.example", "001010000000001")
	for i := range 3 {
		if v := g.Check(p, m); !v.OK() {
			t.Fatalf("burst request %d refused: %+v", i, v)
		}
	}
	v := g.Check(p, m)
	if v.Result != diameter.ResultTooBusy || v.Reason != ReasonRate {
		t.Fatalf("want 3004 rate_limit, got %+v", v)
	}
	if v := g.Check(Peer{Name: "b"}, m); !v.OK() {
		t.Fatal("buckets must be per peer")
	}
	now = now.Add(100 * time.Millisecond) // refills exactly one token
	if v := g.Check(p, m); !v.OK() {
		t.Fatalf("refill failed: %+v", v)
	}
	if v := g.Check(p, m); v.OK() {
		t.Fatal("only one token should have refilled")
	}
}

func TestRateLimitPeerOverrideAndDisable(t *testing.T) {
	g := New()
	g.now = func() time.Time { return time.Unix(1, 0) }
	g.Configure(config.Security{RateLimit: config.RateLimit{
		RequestsPerSecond: 1, Burst: 1,
		Peers: map[string]config.PeerRate{"vip": {RequestsPerSecond: 100, Burst: 50}},
	}})
	m := request("r.example", "")
	for range 50 {
		if v := g.Check(Peer{Name: "vip"}, m); !v.OK() {
			t.Fatal("override burst not honoured")
		}
	}
	g.Check(Peer{Name: "x"}, m)
	if g.Check(Peer{Name: "x"}, m).OK() {
		t.Fatal("default limit not applied")
	}
	g.Configure(config.Security{})
	for range 100 {
		if !g.Check(Peer{Name: "x"}, m).OK() {
			t.Fatal("rate limiting should be off")
		}
	}
}

func TestOversizedFrame(t *testing.T) {
	g := New()
	g.Configure(config.Security{MaxMessageSize: 200})
	m := request("r.example", "")
	m.Header.Length = 201
	if v := g.Check(Peer{Name: "a"}, m); v.Reason != ReasonOversize || v.OK() {
		t.Fatalf("got %+v", v)
	}
	m.Header.Length = 200
	if !g.Check(Peer{Name: "a"}, m).OK() {
		t.Fatal("at-limit message refused")
	}
}

func TestDeeplyNestedAVP(t *testing.T) {
	g := New()
	g.Configure(config.Security{MaxAVPDepth: 4})
	if v := g.Check(Peer{}, request("r", "", nested(3))); !v.OK() { // depth 1+3 = 4 levels of groups? 3 groups
		t.Fatalf("depth within limit refused: %+v", v)
	}
	v := g.Check(Peer{}, request("r", "", nested(10)))
	if v.OK() || v.Reason != ReasonDepth || v.Result != diameter.ResultUnableToComply {
		t.Fatalf("got %+v", v)
	}
	// Extreme nesting must not recurse past the limit.
	if g.Check(Peer{}, request("r", "", nested(5000))).OK() {
		t.Fatal("extreme nesting admitted")
	}
}

func TestMalformedGroupRejected(t *testing.T) {
	g := New()
	bad := diameter.AVP{Code: diameter.AVPVendorSpecificAppID, Flags: diameter.AVPFlagMandatory, Data: []byte{1, 2, 3}}
	v := g.Check(Peer{}, request("r", "", bad))
	if v.OK() || v.Result != diameter.ResultInvalidAVPLen {
		t.Fatalf("got %+v", v)
	}
}

func TestSpoofedOriginRealm(t *testing.T) {
	g := New()
	g.Configure(config.Security{
		BindOrigin: true,
		PeerRealms: map[string][]string{"ipx": {"Other.Example."}},
	})
	visited := Peer{Name: "vplmn", Realm: "visited.example"}
	if v := g.Check(visited, request("VISITED.example.", "")); !v.OK() {
		t.Fatalf("matching realm refused: %+v", v)
	}
	v := g.Check(visited, request("home.example", ""))
	if v.OK() || v.Reason != ReasonRealm {
		t.Fatalf("spoofed realm admitted: %+v", v)
	}
	if v := g.Check(Peer{Name: "ipx", Realm: "ipx.example"}, request("other.example", "")); !v.OK() {
		t.Fatalf("explicitly allowed realm refused: %+v", v)
	}
	noRealm := &diameter.Message{Header: diameter.Header{Flags: diameter.FlagRequest}}
	if g.Check(visited, noRealm).OK() {
		t.Fatal("missing Origin-Realm admitted")
	}
}

func TestSourceIPBinding(t *testing.T) {
	g := New()
	g.Configure(config.Security{PeerIPs: map[string][]string{"vplmn": {"192.0.2.0/24", "2001:db8::1"}}})
	m := request("r", "")
	for ip, want := range map[string]bool{"192.0.2.7": true, "::ffff:192.0.2.9": true, "198.51.100.1": false, "2001:db8::1": true} {
		v := g.Check(Peer{Name: "vplmn", IP: netip.MustParseAddr(ip)}, m)
		if v.OK() != want {
			t.Fatalf("%s: got %+v", ip, v)
		}
	}
	if g.Check(Peer{Name: "vplmn"}, m).OK() {
		t.Fatal("unknown source IP must fail closed")
	}
	if !g.Check(Peer{Name: "unpinned"}, m).OK() {
		t.Fatal("unpinned peer should pass")
	}
}

func TestIdentifierValidation(t *testing.T) {
	g := New()
	g.Configure(config.Security{ValidateIdentifiers: true})
	for imsi, want := range map[string]bool{
		"001010000000001": true, "999990000000001": true, "99999": false,
		"0010100000000011": false, "00101abc0000001": false, "000010000000001": false,
	} {
		if got := g.Check(Peer{}, request("r", imsi)).OK(); got != want {
			t.Fatalf("imsi %q: got %v", imsi, got)
		}
	}
	plmn := func(b ...byte) diameter.AVP {
		return diameter.AVP{Code: diameter.AVPVisitedPLMNID, Flags: diameter.AVPFlagVendor, VendorID: diameter.Vendor3GPP, Data: b}
	}
	if !g.Check(Peer{}, request("r", "", plmn(0x00, 0xF1, 0x10))).OK() {
		t.Fatal("valid 2-digit-MNC PLMN refused")
	}
	for _, bad := range [][]byte{{0, 0}, {0xA0, 0xF1, 0x10}, {0x00, 0xE1, 0x10}} {
		if v := g.Check(Peer{}, request("r", "", plmn(bad...))); v.OK() || v.Reason != ReasonPLMN {
			t.Fatalf("bad PLMN %x admitted: %+v", bad, v)
		}
	}
	if !ValidPLMN("001", "01") || ValidPLMN("00", "01") || ValidPLMN("001", "1") || ValidPLMN("0a1", "01") {
		t.Fatal("ValidPLMN misbehaves")
	}
}
