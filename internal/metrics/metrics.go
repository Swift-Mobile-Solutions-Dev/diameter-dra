// Package metrics collects relay telemetry and renders it in the Prometheus
// text exposition format without external dependencies. All methods are safe
// for concurrent use and are no-ops on a nil *Metrics.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	corepeer "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

// latencyBuckets are the transaction latency histogram upper bounds in seconds.
var latencyBuckets = [...]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type vec[K comparable] struct {
	mu sync.RWMutex
	m  map[K]*atomic.Uint64
}

func (v *vec[K]) inc(k K) {
	v.mu.RLock()
	c := v.m[k]
	v.mu.RUnlock()
	if c == nil {
		v.mu.Lock()
		if v.m == nil {
			v.m = map[K]*atomic.Uint64{}
		}
		if c = v.m[k]; c == nil {
			c = new(atomic.Uint64)
			v.m[k] = c
		}
		v.mu.Unlock()
	}
	c.Add(1)
}

func (v *vec[K]) snapshot() map[K]uint64 {
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make(map[K]uint64, len(v.m))
	for k, c := range v.m {
		out[k] = c.Load()
	}
	return out
}

// otherLabel is the sentinel (rendered as "other") that collapses peer-supplied
// command codes and Result-Codes outside the known sets, keeping label
// cardinality bounded.
const otherLabel = ^uint32(0)

var knownResults = map[uint32]bool{
	1001: true, 2001: true, 2002: true,
	3001: true, 3002: true, 3003: true, 3004: true, 3005: true, 3006: true, 3007: true, 3008: true, 3009: true, 3010: true,
	4001: true, 4002: true, 4181: true, 4182: true,
	5001: true, 5002: true, 5003: true, 5004: true, 5005: true, 5006: true, 5007: true, 5008: true, 5012: true,
	5420: true, 5421: true, 5422: true, 5423: true,
}

func normCmd(c uint32) uint32 {
	if c >= 316 && c <= 324 {
		return c
	}
	return otherLabel
}

func normResult(r uint32) uint32 {
	if knownResults[r] {
		return r
	}
	return otherLabel
}

func label(v uint32) string {
	if v == otherLabel {
		return "other"
	}
	return strconv.FormatUint(uint64(v), 10)
}

type cmdKey struct {
	peer string
	cmd  uint32
}

type ansKey struct {
	peer   string
	cmd    uint32
	result uint32
	local  bool
}

type dropKey struct{ peer, reason string }

type hist struct {
	counts [len(latencyBuckets) + 1]atomic.Uint64
	sumNs  atomic.Int64
}

// Metrics is the telemetry sink.
type Metrics struct {
	requests vec[cmdKey]
	answers  vec[ansKey]
	drops    vec[dropKey]
	events   vec[eventKey]

	hmu     sync.RWMutex
	latency map[uint32]*hist

	// Pending reports in-flight transactions; Peers reports live peer health.
	// Both are read at scrape time and may be nil.
	Pending func() int
	Peers   func() []corepeer.Info
	// Overload reports active OC-OLR reduction percentages by upstream peer;
	// LocalOverloaded reports whether the DRA is itself emitting overload.
	Overload        func() map[string]uint32
	LocalOverloaded func() bool
}

// New returns an empty Metrics.
func New() *Metrics { return &Metrics{latency: map[uint32]*hist{}} }

// Request counts a request received from peer.
func (m *Metrics) Request(peer string, cmd uint32) {
	if m != nil {
		m.requests.inc(cmdKey{peer, normCmd(cmd)})
	}
}

// Answer counts an answer with the given Result-Code. local is true for
// answers the DRA generated itself rather than relayed from a backend.
func (m *Metrics) Answer(peer string, cmd, result uint32, local bool) {
	if m != nil {
		m.answers.inc(ansKey{peer, normCmd(cmd), normResult(result), local})
	}
}

// Drop counts a request refused by the security guard.
func (m *Metrics) Drop(peer, reason string) {
	if m != nil {
		m.drops.inc(dropKey{peer, reason})
	}
}

// ObserveLatency records the relay round-trip time of one transaction.
func (m *Metrics) ObserveLatency(cmd uint32, d time.Duration) {
	if m == nil {
		return
	}
	cmd = normCmd(cmd)
	m.hmu.RLock()
	h := m.latency[cmd]
	m.hmu.RUnlock()
	if h == nil {
		m.hmu.Lock()
		if h = m.latency[cmd]; h == nil {
			h = new(hist)
			m.latency[cmd] = h
		}
		m.hmu.Unlock()
	}
	s := d.Seconds()
	i := sort.SearchFloat64s(latencyBuckets[:], s)
	h.counts[i].Add(1)
	h.sumNs.Add(int64(d))
}

func esc(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"':
			out = append(out, '\\', s[i])
		case '\n':
			out = append(out, '\\', 'n')
		default:
			out = append(out, s[i])
		}
	}
	return string(out)
}

func head(w io.Writer, name, typ, help string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

// Write renders every series in Prometheus text format.
func (m *Metrics) Write(w io.Writer) {
	if m == nil {
		return
	}
	head(w, "diameter_dra_requests_total", "counter", "Requests received, by peer and command code.")
	rq := m.requests.snapshot()
	for _, k := range sortedKeys(rq, func(a, b cmdKey) bool { return a.peer < b.peer || a.peer == b.peer && a.cmd < b.cmd }) {
		fmt.Fprintf(w, "diameter_dra_requests_total{peer=\"%s\",command=\"%s\"} %d\n", esc(k.peer), label(k.cmd), rq[k])
	}
	head(w, "diameter_dra_answers_total", "counter", "Answers by peer, command code, Result-Code and source (local or relay).")
	an := m.answers.snapshot()
	for _, k := range sortedKeys(an, func(a, b ansKey) bool {
		if a.peer != b.peer {
			return a.peer < b.peer
		}
		if a.cmd != b.cmd {
			return a.cmd < b.cmd
		}
		if a.result != b.result {
			return a.result < b.result
		}
		return !a.local && b.local
	}) {
		src := "relay"
		if k.local {
			src = "local"
		}
		fmt.Fprintf(w, "diameter_dra_answers_total{peer=\"%s\",command=\"%s\",result=\"%s\",source=\"%s\"} %d\n",
			esc(k.peer), label(k.cmd), label(k.result), src, an[k])
	}
	head(w, "diameter_dra_security_drops_total", "counter", "Requests refused by security checks (including rate limits).")
	dr := m.drops.snapshot()
	for _, k := range sortedKeys(dr, func(a, b dropKey) bool { return a.peer < b.peer || a.peer == b.peer && a.reason < b.reason }) {
		fmt.Fprintf(w, "diameter_dra_security_drops_total{peer=\"%s\",reason=\"%s\"} %d\n", esc(k.peer), esc(k.reason), dr[k])
	}
	m.writeLatency(w)
	m.writeEvents(w)
	if m.Pending != nil {
		head(w, "diameter_dra_pending_transactions", "gauge", "In-flight relayed transactions.")
		fmt.Fprintf(w, "diameter_dra_pending_transactions %d\n", m.Pending())
	}
	if m.Peers != nil {
		m.writePeers(w, m.Peers())
	}
}

func (m *Metrics) writeLatency(w io.Writer) {
	head(w, "diameter_dra_transaction_duration_seconds", "histogram", "Relay transaction latency by command code.")
	m.hmu.RLock()
	cmds := make([]uint32, 0, len(m.latency))
	for c := range m.latency {
		cmds = append(cmds, c)
	}
	m.hmu.RUnlock()
	sort.Slice(cmds, func(i, j int) bool { return cmds[i] < cmds[j] })
	for _, c := range cmds {
		m.hmu.RLock()
		h := m.latency[c]
		m.hmu.RUnlock()
		var cum uint64
		for i, le := range latencyBuckets {
			cum += h.counts[i].Load()
			fmt.Fprintf(w, "diameter_dra_transaction_duration_seconds_bucket{command=\"%s\",le=\"%s\"} %d\n",
				label(c), strconv.FormatFloat(le, 'g', -1, 64), cum)
		}
		cum += h.counts[len(latencyBuckets)].Load()
		fmt.Fprintf(w, "diameter_dra_transaction_duration_seconds_bucket{command=\"%s\",le=\"+Inf\"} %d\n", label(c), cum)
		fmt.Fprintf(w, "diameter_dra_transaction_duration_seconds_sum{command=\"%s\"} %g\n", label(c), time.Duration(h.sumNs.Load()).Seconds())
		fmt.Fprintf(w, "diameter_dra_transaction_duration_seconds_count{command=\"%s\"} %d\n", label(c), cum)
	}
}

func (m *Metrics) writePeers(w io.Writer, peers []corepeer.Info) {
	head(w, "diameter_dra_peer_up", "gauge", "1 when the peer connection is up, 0 otherwise.")
	for _, p := range peers {
		up := 0
		if p.State == corepeer.Up {
			up = 1
		}
		fmt.Fprintf(w, "diameter_dra_peer_up{peer=\"%s\"} %d\n", esc(p.Name), up)
	}
	head(w, "diameter_dra_peer_state", "gauge", "Peer connection state: 0 down, 1 up, 2 degraded.")
	for _, p := range peers {
		fmt.Fprintf(w, "diameter_dra_peer_state{peer=\"%s\"} %d\n", esc(p.Name), int(p.State))
	}
	head(w, "diameter_dra_peer_dwr_rtt_seconds", "gauge", "Last Device-Watchdog round-trip time.")
	for _, p := range peers {
		fmt.Fprintf(w, "diameter_dra_peer_dwr_rtt_seconds{peer=\"%s\"} %g\n", esc(p.Name), p.RTT.Seconds())
	}
	head(w, "diameter_dra_peer_restarts_total", "counter", "Peer reconnects.")
	for _, p := range peers {
		fmt.Fprintf(w, "diameter_dra_peer_restarts_total{peer=\"%s\"} %d\n", esc(p.Name), p.Restarts)
	}
}

func sortedKeys[K comparable](m map[K]uint64, less func(a, b K) bool) []K {
	ks := make([]K, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return less(ks[i], ks[j]) })
	return ks
}
