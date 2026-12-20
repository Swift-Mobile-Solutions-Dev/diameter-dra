package metrics

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	corepeer "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

func TestExposition(t *testing.T) {
	m := New()
	m.Pending = func() int { return 7 }
	m.Peers = func() []corepeer.Info {
		return []corepeer.Info{{Name: `p"1`, State: corepeer.Up, RTT: 12 * time.Millisecond, Restarts: 2}}
	}
	m.Request("a", 316)
	m.Answer("a", 316, 2001, false)
	m.Drop("a", "rate_limit")
	m.ObserveLatency(316, 3*time.Millisecond)
	m.ObserveLatency(316, 30*time.Second) // lands in +Inf
	var b bytes.Buffer
	m.Write(&b)
	out := b.String()
	for _, want := range []string{
		`diameter_dra_requests_total{peer="a",command="316"} 1`,
		`diameter_dra_answers_total{peer="a",command="316",result="2001",source="relay"} 1`,
		`diameter_dra_security_drops_total{peer="a",reason="rate_limit"} 1`,
		`diameter_dra_transaction_duration_seconds_bucket{command="316",le="0.005"} 1`,
		`diameter_dra_transaction_duration_seconds_bucket{command="316",le="10"} 1`,
		`diameter_dra_transaction_duration_seconds_bucket{command="316",le="+Inf"} 2`,
		`diameter_dra_transaction_duration_seconds_count{command="316"} 2`,
		`diameter_dra_pending_transactions 7`,
		`diameter_dra_peer_up{peer="p\"1"} 1`,
		`diameter_dra_peer_dwr_rtt_seconds{peer="p\"1"} 0.012`,
		`diameter_dra_peer_restarts_total{peer="p\"1"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestCardinalityBounded(t *testing.T) {
	m := New()
	for i := range 5000 {
		c := uint32(1000 + i)
		m.Request("a", c)
		m.Answer("a", c, uint32(10000+i), false)
		m.ObserveLatency(c, time.Millisecond)
	}
	m.Request("a", 316)
	var b bytes.Buffer
	m.Write(&b)
	out := b.String()
	if n := strings.Count(out, "diameter_dra_requests_total{"); n != 2 {
		t.Errorf("request series = %d, want 2", n)
	}
	if n := strings.Count(out, "diameter_dra_answers_total{"); n != 1 {
		t.Errorf("answer series = %d, want 1", n)
	}
	if n := strings.Count(out, "_duration_seconds_count{"); n != 1 {
		t.Errorf("latency series = %d, want 1", n)
	}
	for _, want := range []string{
		`diameter_dra_requests_total{peer="a",command="other"} 5000`,
		`diameter_dra_answers_total{peer="a",command="other",result="other",source="relay"} 5000`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestNilAndConcurrent(t *testing.T) {
	var nilM *Metrics
	nilM.Request("a", 1)
	nilM.Write(&bytes.Buffer{})

	m := New()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 1000 {
				m.Request("a", uint32(i%5))
				m.ObserveLatency(uint32(i%3), time.Millisecond)
				m.Write(&bytes.Buffer{})
			}
		}()
	}
	wg.Wait()
}
