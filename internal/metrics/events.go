package metrics

import (
	"fmt"
	"io"
	"sort"
)

// Event names for Metrics.Event. The set is closed so label cardinality stays
// bounded; peer labels only ever carry configured peer names.
const (
	EventReroute       = "reroute"        // request re-sent to the next candidate (reason label)
	EventOLRReceived   = "doic_olr_rx"    // OC-OLR accepted from an upstream peer
	EventOLRIgnored    = "doic_olr_stale" // OC-OLR dropped (stale sequence or malformed)
	EventOLRSent       = "doic_olr_tx"    // OC-OLR emitted toward an ingress peer
	EventShed          = "doic_shed"      // request rejected by loss-algorithm shedding
	EventDivert        = "doic_diverted"  // request steered to a non-overloaded peer
	EventDrainRejected = "drain_rejected" // request refused while draining
)

type eventKey struct{ event, peer, reason string }

// Event counts one occurrence of a named event. Unknown names are still
// counted; callers use the constants above.
func (m *Metrics) Event(event, peer, reason string) {
	if m != nil {
		m.events.inc(eventKey{event, peer, reason})
	}
}

// Events returns the current count for event summed over peers and reasons.
func (m *Metrics) Events(event string) uint64 {
	if m == nil {
		return 0
	}
	var n uint64
	for k, c := range m.events.snapshot() {
		if k.event == event {
			n += c
		}
	}
	return n
}

func (m *Metrics) writeEvents(w io.Writer) {
	snap := m.events.snapshot()
	head(w, "diameter_dra_events_total", "counter", "Reroutes, DOIC overload events and drain refusals.")
	keys := make([]eventKey, 0, len(snap))
	for k := range snap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.event != b.event {
			return a.event < b.event
		}
		if a.peer != b.peer {
			return a.peer < b.peer
		}
		return a.reason < b.reason
	})
	for _, k := range keys {
		fmt.Fprintf(w, "diameter_dra_events_total{event=\"%s\",peer=\"%s\",reason=\"%s\"} %d\n",
			esc(k.event), esc(k.peer), esc(k.reason), snap[k])
	}
	if m.Overload != nil {
		head(w, "diameter_dra_doic_reduction_percent", "gauge", "Active OC-OLR reduction percentage reported by each upstream peer.")
		red := m.Overload()
		names := make([]string, 0, len(red))
		for n := range red {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(w, "diameter_dra_doic_reduction_percent{peer=\"%s\"} %d\n", esc(n), red[n])
		}
	}
	if m.LocalOverloaded != nil {
		head(w, "diameter_dra_doic_local_overloaded", "gauge", "1 while the DRA reports its own overload (pending table above threshold).")
		v := 0
		if m.LocalOverloaded() {
			v = 1
		}
		fmt.Fprintf(w, "diameter_dra_doic_local_overloaded %d\n", v)
	}
}
