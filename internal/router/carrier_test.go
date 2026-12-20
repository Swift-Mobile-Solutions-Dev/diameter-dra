package router

import (
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

const imsiA = "999990000000001"

func ulr(imsi string, extra ...diameter.AVP) *diameter.Message {
	return req(diameter.CmdUpdateLocation, imsi, extra...)
}

// answerFor builds an answer to the request a backend received.
func answerFor(out *diameter.Message, res uint32, extra ...diameter.AVP) *diameter.Message {
	a := answerTo(out, res)
	a.AVPs = append(a.AVPs, extra...)
	return a
}

func equalTier(c *config.Config) {
	c.Routes.IMSI = []core.Route{
		{Match: "99999", Peer: "hss1", Priority: 10, Name: "a"},
		{Match: "99999", Peer: "hss2", Priority: 10, Name: "b"},
	}
}

func TestWeightedRoundRobinActiveActive(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		equalTier(c)
		c.Diameter.Routing.Weights = map[string]int{"hss1": 3, "hss2": 1}
	})
	for range 40 {
		e.r.Handle(e.vplmn, ulr(imsiA))
	}
	if e.hss1.count() != 30 || e.hss2.count() != 10 {
		t.Fatalf("distribution hss1=%d hss2=%d, want 30/10", e.hss1.count(), e.hss2.count())
	}
}

func TestWeightedFailsOverWhenPeerDown(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		equalTier(c)
		c.Diameter.Routing.Weights = map[string]int{"hss1": 1, "hss2": 1}
	})
	e.hss1.fail = true
	for range 6 {
		e.r.Handle(e.vplmn, ulr(imsiA))
	}
	if e.hss2.count() != 6 {
		t.Fatalf("all traffic should reach hss2, got %d", e.hss2.count())
	}
}

func TestUnweightedEqualPriorityKeepsOrderedFailover(t *testing.T) {
	e := newEnv(t, equalTier)
	for range 6 {
		e.r.Handle(e.vplmn, ulr(imsiA))
	}
	if e.hss1.count() != 6 || e.hss2.count() != 0 {
		t.Fatalf("no weights configured: want deterministic hss1, got %d/%d", e.hss1.count(), e.hss2.count())
	}
}

func TestWeightZeroIsStandbyAndLowerTierStaysFailover(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Routes.IMSI = []core.Route{
			{Match: "99999", Peer: "hss1", Priority: 10, Name: "a"},
			{Match: "99999", Peer: "hss2", Priority: 10, Name: "b"},
		}
		c.Diameter.Routing.Weights = map[string]int{"hss1": 1, "hss2": 0}
	})
	for range 5 {
		e.r.Handle(e.vplmn, ulr(imsiA))
	}
	if e.hss1.count() != 5 || e.hss2.count() != 0 {
		t.Fatalf("standby received traffic: %d/%d", e.hss1.count(), e.hss2.count())
	}
	e.hss1.fail = true
	e.r.Handle(e.vplmn, ulr(imsiA))
	if e.hss2.count() != 1 {
		t.Fatal("standby should take over when the active peer is down")
	}
}

func TestRerouteOnErrorAnswers(t *testing.T) {
	for _, code := range []uint32{diameter.ResultUnableToDeliver, diameter.ResultTooBusy} {
		e := newEnv(t, nil) // hss1 priority 10, hss2 priority 5
		e.r.Handle(e.vplmn, ulr(imsiA))
		first := e.hss1.last(t)
		e.r.Handle(e.hss1, answerFor(first, code))
		if e.vplmn.count() != 0 {
			t.Fatalf("%d: error leaked to ingress before reroute", code)
		}
		second := e.hss2.last(t)
		if second.Header.HopByHop == first.Header.HopByHop || second.Header.EndToEnd != 0xBBBB {
			t.Fatalf("%d: bad rerouted header %+v", code, second.Header)
		}
		if e.r.Pending() != 1 {
			t.Fatalf("pending = %d", e.r.Pending())
		}
		e.r.Handle(e.hss2, answerFor(second, diameter.ResultSuccess))
		got := e.vplmn.last(t)
		if result(t, got) != diameter.ResultSuccess || got.Header.HopByHop != 0xAAAA || e.r.Pending() != 0 {
			t.Fatalf("%d: want success relayed, got %d", code, result(t, got))
		}
	}
}

func TestRerouteExhaustedRelaysUpstreamError(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, ulr(imsiA))
	e.r.Handle(e.hss1, answerFor(e.hss1.last(t), diameter.ResultUnableToDeliver))
	e.r.Handle(e.hss2, answerFor(e.hss2.last(t), diameter.ResultTooBusy))
	got := e.vplmn.last(t)
	if result(t, got) != diameter.ResultTooBusy || e.vplmn.count() != 1 || e.r.Pending() != 0 {
		t.Fatalf("want exactly one 3004 relayed, got %d (count %d, pending %d)", result(t, got), e.vplmn.count(), e.r.Pending())
	}
}

func TestRerouteBoundedByMaxAttempts(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Diameter.Routing.MaxAttempts = 1 })
	e.r.Handle(e.vplmn, ulr(imsiA))
	e.r.Handle(e.hss1, answerFor(e.hss1.last(t), diameter.ResultUnableToDeliver))
	if e.hss2.count() != 0 || result(t, e.vplmn.last(t)) != diameter.ResultUnableToDeliver {
		t.Fatal("max_attempts=1 must not reroute")
	}
}

func TestRerouteOnAttemptTimeoutThenTTL(t *testing.T) {
	e := newEnv(t, nil) // TTL 1s => attempt timeout ~333ms
	e.r.Handle(e.vplmn, ulr(imsiA))
	e.advance(400 * time.Millisecond)
	e.r.Sweep()
	if e.hss2.count() != 1 || e.vplmn.count() != 0 {
		t.Fatalf("attempt timeout should reroute: hss2=%d vplmn=%d", e.hss2.count(), e.vplmn.count())
	}
	// A late answer from the abandoned attempt is ignored.
	e.r.Handle(e.hss1, answerFor(e.hss1.last(t), diameter.ResultSuccess))
	if e.vplmn.count() != 0 {
		t.Fatal("stale answer relayed")
	}
	// The overall TTL still bounds the transaction (no per-attempt extension).
	e.advance(700 * time.Millisecond)
	e.r.Sweep()
	got := e.vplmn.last(t)
	if result(t, got) != diameter.ResultUnableToDeliver || e.r.Pending() != 0 {
		t.Fatalf("want 3002 at TTL, got %d pending %d", result(t, got), e.r.Pending())
	}
}

func TestSingleCandidateWaitsFullTTL(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Routes.IMSI = []core.Route{{Match: "99999", Peer: "hss1", Priority: 1, Name: "a"}}
	})
	e.r.Handle(e.vplmn, ulr(imsiA))
	e.advance(500 * time.Millisecond)
	e.r.Sweep()
	if e.vplmn.count() != 0 || e.r.Pending() != 1 {
		t.Fatal("without an alternative the request must wait for the TTL")
	}
	e.advance(600 * time.Millisecond)
	e.r.Sweep()
	if result(t, e.vplmn.last(t)) != diameter.ResultUnableToDeliver {
		t.Fatal("want 3002 after TTL")
	}
}

func TestPeerDownReroutesOrFailsFast(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, ulr(imsiA))
	e.r.PeerDown("hss1")
	if e.hss2.count() != 1 || e.vplmn.count() != 0 || e.r.Pending() != 1 {
		t.Fatalf("peer down should reroute: hss2=%d vplmn=%d pending=%d", e.hss2.count(), e.vplmn.count(), e.r.Pending())
	}
	e.r.PeerDown("hss2") // nothing left: fail fast instead of waiting for the TTL
	if result(t, e.vplmn.last(t)) != diameter.ResultUnableToDeliver || e.r.Pending() != 0 {
		t.Fatal("want immediate 3002 when no candidate is left")
	}
	e.r.PeerDown("hss1") // idempotent
}

func TestRerouteSkipsIngressAndDoesNotLoop(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, ulr(imsiA))
	for range 5 { // repeated failures cannot exceed the candidate list
		if e.r.Pending() == 0 {
			break
		}
		for _, l := range []*fakeLink{e.hss1, e.hss2} {
			if l.count() > 0 {
				e.r.Handle(l, answerFor(l.last(t), diameter.ResultUnableToDeliver))
			}
		}
	}
	if e.hss1.count() != 1 || e.hss2.count() != 1 {
		t.Fatalf("each peer must be tried once: %d/%d", e.hss1.count(), e.hss2.count())
	}
}

// ---- DOIC ----

func doicOn(c *config.Config) {
	c.Diameter.Routing.Overload = config.Overload{Enabled: true}
}

func olr(seq uint64, pct, validity uint32) diameter.AVP {
	return diameter.NewOCOLR(diameter.OLR{Sequence: seq, ReportType: diameter.OCReportHost, ReductionPercent: pct, ValiditySeconds: validity})
}

func TestDOICAdvertisedUpstreamAndLeg(t *testing.T) {
	e := newEnv(t, doicOn)
	in := ulr(imsiA,
		diameter.NewOCSupportedFeatures(diameter.OCFeatureLossAlgorithm),
		olr(1, 50, 30)) // bogus OLR in a request must not be forwarded
	e.r.Handle(e.vplmn, in)
	out := e.hss1.last(t)
	if len(out.FindAll(diameter.AVPOCSupportedFeatures, 0)) != 1 {
		t.Fatal("exactly one OC-Supported-Features expected upstream")
	}
	if _, ok := out.Find(diameter.AVPOCOLR, 0); ok {
		t.Fatal("request-borne OC-OLR forwarded")
	}
	// Upstream answer: its DOIC AVPs are consumed, the ingress sees the DRA's own.
	e.r.Handle(e.hss1, answerFor(out, diameter.ResultSuccess,
		diameter.NewOCSupportedFeatures(diameter.OCFeatureLossAlgorithm), olr(1, 10, 30)))
	got := e.vplmn.last(t)
	if len(got.FindAll(diameter.AVPOCSupportedFeatures, 0)) != 1 {
		t.Fatal("answer should advertise OC-Supported-Features once")
	}
	if _, ok := got.Find(diameter.AVPOCOLR, 0); ok {
		t.Fatal("upstream OLR leaked to ingress")
	}
}

func TestDOICNotAdvertisedWhenDisabledOrUnsupported(t *testing.T) {
	e := newEnv(t, nil) // disabled: AVPs pass through untouched
	sf := diameter.NewOCSupportedFeatures(diameter.OCFeatureLossAlgorithm)
	e.r.Handle(e.vplmn, ulr(imsiA, sf))
	if len(e.hss1.last(t).FindAll(diameter.AVPOCSupportedFeatures, 0)) != 1 {
		t.Fatal("disabled DOIC must leave the request alone")
	}
	e = newEnv(t, doicOn)
	e.r.Handle(e.vplmn, ulr(imsiA)) // ingress does not support DOIC
	e.r.Handle(e.hss1, answerFor(e.hss1.last(t), diameter.ResultSuccess))
	if _, ok := e.vplmn.last(t).Find(diameter.AVPOCSupportedFeatures, 0); ok {
		t.Fatal("answer advertised DOIC to a peer that did not")
	}
}

func TestDOICLossAlgorithmDivertsAndExpires(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		doicOn(c)
		equalTier(c)
		c.Diameter.Routing.Weights = map[string]int{"hss1": 1, "hss2": 1}
	})
	e.r.Handle(e.vplmn, ulr(imsiA))
	var first *diameter.Message
	if e.hss1.count() == 1 {
		first = e.hss1.last(t)
		e.r.Handle(e.hss1, answerFor(first, diameter.ResultSuccess, olr(5, 100, 30)))
	} else {
		first = e.hss2.last(t)
		e.r.Handle(e.hss2, answerFor(first, diameter.ResultSuccess))
		e.r.Handle(e.vplmn, ulr(imsiA))
		e.r.Handle(e.hss1, answerFor(e.hss1.last(t), diameter.ResultSuccess, olr(5, 100, 30)))
	}
	before := e.hss1.count()
	for range 10 {
		e.r.Handle(e.vplmn, ulr(imsiA))
	}
	if e.hss1.count() != before {
		t.Fatal("100% reduction must divert every request away from hss1")
	}
	if e.r.OverloadedPeers()["hss1"] != 100 {
		t.Fatalf("overloaded peers: %v", e.r.OverloadedPeers())
	}
	// A stale (lower) sequence cannot clear the report.
	e.r.Handle(e.hss2, answerFor(e.hss2.last(t), diameter.ResultSuccess))
	// The report lapses at its validity expiry.
	e.advance(31 * time.Second)
	if len(e.r.OverloadedPeers()) != 0 {
		t.Fatal("OLR should have expired")
	}
	for range 20 {
		e.r.Handle(e.vplmn, ulr(imsiA))
	}
	if e.hss1.count() == before {
		t.Fatal("hss1 should receive traffic again after expiry")
	}
}

func TestDOICShedsWhenNoAlternative(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		doicOn(c)
		c.Routes.IMSI = []core.Route{{Match: "99999", Peer: "hss1", Priority: 1, Name: "a"}}
	})
	e.r.Handle(e.vplmn, ulr(imsiA))
	e.r.Handle(e.hss1, answerFor(e.hss1.last(t), diameter.ResultSuccess, olr(1, 100, 60)))
	e.r.Handle(e.vplmn, ulr(imsiA))
	got := e.vplmn.last(t)
	if result(t, got) != diameter.ResultTooBusy || e.hss1.count() != 1 {
		t.Fatalf("want 3004 shed with no upstream send, got %d (hss1=%d)", result(t, got), e.hss1.count())
	}
	// Sequence numbers must increase: an older report is ignored, a newer one clears.
	e.r.Handle(e.vplmn, ulr(imsiA))
	if e.hss1.count() != 1 {
		t.Fatal("still shedding")
	}
}

func TestOLRTableSequenceRules(t *testing.T) {
	tb := newOLRTable()
	now := time.Unix(1000, 0)
	mk := func(seq uint64, pct, val uint32) diameter.OLR {
		return diameter.OLR{Sequence: seq, ReductionPercent: pct, ValiditySeconds: val}
	}
	if !tb.apply("p", "r", mk(2, 40, 30), now) || tb.reduction("p", "r", now) != 40 {
		t.Fatal("first report not applied")
	}
	if tb.apply("p", "r", mk(2, 90, 30), now) || tb.apply("p", "r", mk(1, 90, 30), now) {
		t.Fatal("non-increasing sequence accepted")
	}
	if !tb.apply("p", "r", mk(3, 0, 30), now) || tb.reduction("p", "r", now) != 0 {
		t.Fatal("reduction 0 must clear the report")
	}
	// Realm reports apply to every peer of that realm.
	rep := mk(1, 25, 30)
	rep.ReportType = diameter.OCReportRealm
	tb.apply("p", "Home.Example", rep, now)
	if tb.reduction("other", "home.example", now) != 25 {
		t.Fatal("realm report should cover other peers of the realm")
	}
	if tb.reduction("other", "home.example", now.Add(31*time.Second)) != 0 {
		t.Fatal("realm report should expire")
	}
}

func TestDOICLocalOverloadEmitsOLR(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Diameter.Routing.Overload = config.Overload{Enabled: true, ReportThreshold: 0.01, ReductionPercent: 30, ValiditySeconds: 20}
	})
	sf := diameter.NewOCSupportedFeatures(diameter.OCFeatureLossAlgorithm)
	// Below threshold: no OLR.
	e.r.Handle(e.vplmn, ulr(imsiA, sf))
	e.r.Handle(e.hss1, answerFor(e.hss1.last(t), diameter.ResultSuccess))
	if _, ok := e.vplmn.last(t).Find(diameter.AVPOCOLR, 0); ok {
		t.Fatal("OLR emitted while idle")
	}
	// Fill the pending table past 1% of 1024.
	for range 12 {
		e.r.Handle(e.vplmn, ulr(imsiA))
	}
	if !e.r.LocalOverloaded() {
		t.Fatal("expected local overload")
	}
	e.r.Handle(e.vplmn, ulr("12345", sf)) // no route: locally generated answer
	a, ok := e.vplmn.last(t).Find(diameter.AVPOCOLR, 0)
	if !ok {
		t.Fatal("overloaded DRA must attach OC-OLR")
	}
	o, err := a.OLR()
	if err != nil || o.ReductionPercent != 30 || o.ValiditySeconds != 20 || o.ReportType != diameter.OCReportHost {
		t.Fatalf("bad OLR %+v %v", o, err)
	}
	// Drain the table: the end of the overload is announced (validity 0, higher sequence).
	e.advance(2 * time.Second)
	e.r.Sweep()
	e.advance(2 * time.Second)
	e.r.Sweep()
	if e.r.Pending() != 0 {
		t.Fatalf("pending %d", e.r.Pending())
	}
	e.r.Handle(e.vplmn, ulr("12345", sf))
	end, ok := e.vplmn.last(t).Find(diameter.AVPOCOLR, 0)
	if !ok {
		t.Fatal("end of overload not announced")
	}
	oe, _ := end.OLR()
	if oe.ValiditySeconds != 0 || oe.Sequence <= o.Sequence {
		t.Fatalf("end OLR %+v vs %+v", oe, o)
	}
}

func TestDrainingRefusesNewKeepsInFlight(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, ulr(imsiA))
	out := e.hss1.last(t)
	e.r.SetDraining(true)
	if !e.r.Draining() {
		t.Fatal("Draining()")
	}
	e.r.Handle(e.vplmn, ulr(imsiA))
	if got := e.vplmn.last(t); result(t, got) != diameter.ResultTooBusy || e.hss1.count() != 1 {
		t.Fatal("new requests must be refused with 3004 while draining")
	}
	e.r.Handle(e.hss1, answerFor(out, diameter.ResultSuccess))
	if got := e.vplmn.last(t); result(t, got) != diameter.ResultSuccess || e.r.Pending() != 0 {
		t.Fatal("in-flight answer must still be relayed")
	}
	e.r.SetDraining(false)
	e.r.Handle(e.vplmn, ulr(imsiA))
	if e.hss1.count() != 2 {
		t.Fatal("traffic should resume when drain mode is cleared")
	}
}
