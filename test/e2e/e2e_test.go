package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

func mustRequest(t *testing.T, p *simPeer, m *diameter.Message) *diameter.Message {
	t.Helper()
	ans, err := p.Request(m)
	if err != nil {
		t.Fatalf("request code %d: %v", m.Header.Code, err)
	}
	return ans
}

func routeRecords(m *diameter.Message) []string {
	var out []string
	for _, a := range m.FindAll(diameter.AVPRouteRecord, 0) {
		s, _ := a.UTF8String()
		out = append(out, s)
	}
	return out
}

// TestHappyPathRoutingByIMSIPrefix sends AIR/ULR/PUR/NOR for one IMSI in each
// HSS range and checks routing, identity preservation and Route-Record.
func TestHappyPathRoutingByIMSIPrefix(t *testing.T) {
	top := startTopology(t, defaultRoutes, "")
	cmds := []uint32{diameter.CmdAuthenticationInfo, diameter.CmdUpdateLocation, diameter.CmdPurgeUE, diameter.CmdNotify}
	cases := []struct {
		imsi       string
		host       string
		got, other *simPeer
	}{
		{imsiA, hssAHost, top.HSSA, top.HSSB},
		{imsiB, hssBHost, top.HSSB, top.HSSA},
	}
	for _, tc := range cases {
		before, otherBefore := len(tc.got.Received()), len(tc.other.Received())
		for _, code := range cmds {
			req := mmeRequest(code, tc.imsi)
			e2e := req.Header.EndToEnd
			ans := mustRequest(t, top.MME, req)
			if rc := resultOf(ans); rc != diameter.ResultSuccess {
				t.Fatalf("cmd %d imsi %s: result %d", code, tc.imsi, rc)
			}
			if got := avpString(ans, diameter.AVPOriginHost); got != tc.host {
				t.Errorf("cmd %d imsi %s answered by %q, want %q", code, tc.imsi, got, tc.host)
			}
			if ans.Header.EndToEnd != e2e || ans.Header.Code != code {
				t.Errorf("cmd %d: answer header %+v does not echo End-to-End %#x", code, ans.Header, e2e)
			}
		}
		seen := tc.got.Received()[before:]
		if len(seen) != len(cmds) {
			t.Fatalf("hss %s saw %d requests, want %d", tc.host, len(seen), len(cmds))
		}
		for i, r := range seen {
			if r.Header.Code != cmds[i] {
				t.Errorf("request %d: code %d want %d", i, r.Header.Code, cmds[i])
			}
			// Sponsor identity is preserved toward the backend.
			if got := avpString(r, diameter.AVPOriginHost); got != mmeHost {
				t.Errorf("Origin-Host = %q, want %q", got, mmeHost)
			}
			if got := avpString(r, diameter.AVPOriginRealm); got != mmeRealm {
				t.Errorf("Origin-Realm = %q, want %q", got, mmeRealm)
			}
			rr := routeRecords(r)
			if len(rr) != 1 || rr[0] != mmeHost {
				t.Errorf("Route-Record = %v, want [%s]", rr, mmeHost)
			}
		}
		if n := len(tc.other.Received()) - otherBefore; n != 0 {
			t.Errorf("wrong HSS received %d requests for %s", n, tc.imsi)
		}
	}
	// An IMSI outside every range is refused with DIAMETER_REALM_NOT_SERVED.
	if rc := resultOf(mustRequest(t, top.MME, mmeRequest(diameter.CmdAuthenticationInfo, "001990000000001"))); rc != diameter.ResultRealmNotServed {
		t.Errorf("unrouted IMSI result = %d, want 3003", rc)
	}
}

// TestReverseCLRAndIDR routes HSS-initiated requests back to the MME, both by
// Destination-Host and via the IMSI binding learned from a prior ULR.
func TestReverseCLRAndIDR(t *testing.T) {
	top := startTopology(t, defaultRoutes, "")
	top.MME.handler = hssHandler(mmeHost, mmeRealm)

	// The ULR teaches the DRA which peer serves imsiA's subscriber.
	if rc := resultOf(mustRequest(t, top.MME, mmeRequest(diameter.CmdUpdateLocation, imsiA))); rc != diameter.ResultSuccess {
		t.Fatalf("ULR result %d", rc)
	}

	steps := []struct {
		name   string
		code   uint32
		toHost bool
	}{
		{"CLR by Destination-Host", diameter.CmdCancelLocation, true},
		{"IDR by Destination-Host", diameter.CmdInsertSubscriber, true},
		{"IDR by learned binding", diameter.CmdInsertSubscriber, false},
	}
	for i, s := range steps {
		req := hssRequest(s.code, hssAHost, hssARealm, imsiA, s.toHost)
		ans := mustRequest(t, top.HSSA, req)
		if rc := resultOf(ans); rc != diameter.ResultSuccess {
			t.Fatalf("%s: result %d", s.name, rc)
		}
		if got := avpString(ans, diameter.AVPOriginHost); got != mmeHost {
			t.Errorf("%s: answered by %q, want MME", s.name, got)
		}
		recv := top.MME.Received()
		if len(recv) != i+1 {
			t.Fatalf("%s: MME saw %d requests, want %d", s.name, len(recv), i+1)
		}
		last := recv[i]
		if last.Header.Code != s.code || avpString(last, diameter.AVPOriginHost) != hssAHost {
			t.Errorf("%s: MME got code %d from %q", s.name, last.Header.Code, avpString(last, diameter.AVPOriginHost))
		}
		if rr := routeRecords(last); len(rr) != 1 || rr[0] != hssAHost {
			t.Errorf("%s: Route-Record = %v", s.name, rr)
		}
	}
}

// TestBackendOutageAndRecovery drops HSS-A: its IMSI range must fail with
// 3002 while HSS-B keeps working, and service resumes when HSS-A returns.
func TestBackendOutageAndRecovery(t *testing.T) {
	top := startTopology(t, defaultRoutes, "")
	if rc := resultOf(mustRequest(t, top.MME, mmeRequest(diameter.CmdAuthenticationInfo, imsiA))); rc != diameter.ResultSuccess {
		t.Fatalf("baseline AIR result %d", rc)
	}

	top.HSSA.Close()
	time.Sleep(200 * time.Millisecond)
	var ans *diameter.Message
	eventually(t, "3002 for the failed HSS range", func() bool {
		a, err := top.MME.Request(mmeRequest(diameter.CmdAuthenticationInfo, imsiA))
		ans = a
		return err == nil && resultOf(a) == diameter.ResultUnableToDeliver
	})
	if !ans.Header.IsError() {
		t.Error("3002 answer should carry the E bit")
	}
	if rc := resultOf(mustRequest(t, top.MME, mmeRequest(diameter.CmdAuthenticationInfo, imsiB))); rc != diameter.ResultSuccess {
		t.Errorf("healthy HSS-B affected by HSS-A outage: result %d", rc)
	}
	if !top.MME.Alive() {
		t.Error("MME connection dropped during backend outage")
	}

	top.HSSA = top.attachHSS(hssAHost, hssARealm)
	eventually(t, "recovery after HSS-A returns", func() bool {
		a, err := top.MME.Request(mmeRequest(diameter.CmdAuthenticationInfo, imsiA))
		return err == nil && resultOf(a) == diameter.ResultSuccess &&
			avpString(a, diameter.AVPOriginHost) == hssAHost
	})
}

// TestConfigHotReloadMovesIMSIRange rewrites the routing table while peers
// stay connected: 00101* moves from HSS-A to HSS-B.
func TestConfigHotReloadMovesIMSIRange(t *testing.T) {
	top := startTopology(t, defaultRoutes, "")
	accepted := top.DRA.metric("diameter_dra_connections_accepted_total")
	if accepted != "3" {
		t.Fatalf("accepted connections = %q, want 3", accepted)
	}
	ans := mustRequest(t, top.MME, mmeRequest(diameter.CmdUpdateLocation, imsiA))
	if got := avpString(ans, diameter.AVPOriginHost); got != hssAHost {
		t.Fatalf("before reload answered by %q", got)
	}

	// An invalid config is rejected and the last-known-good routes stay live.
	top.DRA.writeConfig("diameter: [this is not valid\n")
	eventually(t, "invalid reload counted", func() bool {
		return top.DRA.metric("diameter_dra_config_reload_errors_total") != "0"
	})
	ans = mustRequest(t, top.MME, mmeRequest(diameter.CmdUpdateLocation, imsiA))
	if got := avpString(ans, diameter.AVPOriginHost); got != hssAHost {
		t.Fatalf("invalid reload disturbed routing: answered by %q", got)
	}

	// Valid reload: the whole 00101 range now belongs to HSS-B.
	top.DRA.writeConfig(configYAML(top.DRA.diamPort, top.DRA.adminPort,
		[]string{"00101:hss-b", "00102:hss-b"}, ""))
	eventually(t, "route table reload", func() bool {
		_, body := top.DRA.get("/api/route?imsi=" + imsiA)
		return strings.Contains(body, `"hss-b"`)
	})
	ans = mustRequest(t, top.MME, mmeRequest(diameter.CmdUpdateLocation, imsiA))
	if got := avpString(ans, diameter.AVPOriginHost); got != hssBHost {
		t.Errorf("after reload answered by %q, want %q", got, hssBHost)
	}

	for name, p := range map[string]*simPeer{"MME": top.MME, "HSS-A": top.HSSA, "HSS-B": top.HSSB} {
		if !p.Alive() {
			t.Errorf("%s connection dropped by hot reload", name)
		}
	}
	if got := top.DRA.metric("diameter_dra_connections_accepted_total"); got != accepted {
		t.Errorf("connections accepted %s -> %s: a peer reconnected", accepted, got)
	}
}

// TestUnauthorizedPeersRejected checks the fail-closed peer policy.
func TestUnauthorizedPeersRejected(t *testing.T) {
	top := startTopology(t, defaultRoutes, "")
	rejected := []struct{ name, host, realm string }{
		{"unknown realm", "rogue.example.net", "example.net"},
		{"unknown host in allowed realm", "intruder." + mmeRealm, mmeRealm},
		{"known host with wrong realm", hssAHost, hssBRealm},
	}
	for _, r := range rejected {
		p, rc, err := dialPeer(t, top.DRA.DiamAddr, r.host, r.realm)
		if err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if p != nil || rc != diameter.ResultUnknownPeer {
			t.Errorf("%s: peer admitted or wrong result (rc=%d)", r.name, rc)
		}
	}
	// A legitimate peer cannot spoof another operator's Origin-Realm
	// (bind_origin): the request is refused, not routed.
	spoof := s6aRequest(diameter.CmdAuthenticationInfo, mmeHost, "spoofed.example.net", hssARealm, "", imsiA)
	if rc := resultOf(mustRequest(t, top.MME, spoof)); rc != diameter.ResultUnableToComply {
		t.Errorf("spoofed Origin-Realm result = %d, want 5012", rc)
	}
	if n := len(top.HSSA.Received()); n != 0 {
		t.Errorf("spoofed request reached the HSS (%d)", n)
	}
	// The rejected attempts did not disturb the established peers.
	if rc := resultOf(mustRequest(t, top.MME, mmeRequest(diameter.CmdAuthenticationInfo, imsiA))); rc != diameter.ResultSuccess {
		t.Errorf("routing broken after rejections: %d", rc)
	}
}

// TestRateLimitEnforced floods one peer past its token bucket.
func TestRateLimitEnforced(t *testing.T) {
	top := startTopology(t, defaultRoutes, "    rate_limit:\n      requests_per_second: 1\n      burst: 3\n")
	var ok, busy int
	for i := 0; i < 12; i++ {
		ans := mustRequest(t, top.MME, mmeRequest(diameter.CmdAuthenticationInfo, imsiA))
		switch resultOf(ans) {
		case diameter.ResultSuccess:
			ok++
		case diameter.ResultTooBusy:
			busy++
			if !ans.Header.IsError() {
				t.Error("3004 answer should carry the E bit")
			}
		default:
			t.Fatalf("unexpected result %d", resultOf(ans))
		}
	}
	if ok < 1 || ok > 5 || busy < 7 {
		t.Errorf("ok=%d busy=%d: rate limit not enforced as configured (burst 3, 1 rps)", ok, busy)
	}
	if !top.MME.Alive() {
		t.Error("rate limiting must not drop the connection")
	}
}
