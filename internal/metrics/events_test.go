package metrics

import (
	"bytes"
	"strings"
	"testing"
)

func TestEventsAndDOICGauges(t *testing.T) {
	m := New()
	m.Overload = func() map[string]uint32 { return map[string]uint32{"hss-1": 40} }
	m.LocalOverloaded = func() bool { return true }
	m.Event(EventReroute, "hss-1", "timeout")
	m.Event(EventReroute, "hss-1", "timeout")
	m.Event(EventOLRReceived, "hss-1", "")
	m.Event(EventShed, "mme", "")
	var b bytes.Buffer
	m.Write(&b)
	out := b.String()
	for _, want := range []string{
		`diameter_dra_events_total{event="reroute",peer="hss-1",reason="timeout"} 2`,
		`diameter_dra_events_total{event="doic_olr_rx",peer="hss-1",reason=""} 1`,
		`diameter_dra_events_total{event="doic_shed",peer="mme",reason=""} 1`,
		`diameter_dra_doic_reduction_percent{peer="hss-1"} 40`,
		`diameter_dra_doic_local_overloaded 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if m.Events(EventReroute) != 2 {
		t.Fatalf("Events = %d", m.Events(EventReroute))
	}
	var nilM *Metrics
	nilM.Event(EventReroute, "", "") // must not panic
	if nilM.Events(EventReroute) != 0 {
		t.Fatal("nil metrics")
	}
}
