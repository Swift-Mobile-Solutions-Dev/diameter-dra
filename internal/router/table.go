package router

import (
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

const numShards = 64

// Link is one open peer connection as seen by the router.
type Link interface {
	Name() string // configured peer name
	Host() string // peer Origin-Host
	Send(*diameter.Message) error
}

// pending is one in-flight relayed request.
type pending struct {
	ingress    Link
	ingressHBH uint32
	egress     string // peer name the request was sent to
	start      time.Time
	hard       time.Time         // overall transaction deadline, shared by every attempt
	deadline   time.Time         // deadline of the current attempt (<= hard)
	req        *diameter.Message // header + Session-Id only, for synthesised answers
	cmd        uint32
	imsi       string

	// Reroute state; owned by whichever goroutine took the entry from the table.
	orig       *diameter.Message // original ingress request; nil when no alternative exists
	rest       []Link            // untried candidates, best first
	attempts   int               // upstream attempts made so far
	maxAttempt int
	attemptTO  time.Duration
	ocIngress  bool // ingress advertised OC-Supported-Features
}

type shard struct {
	mu sync.Mutex
	m  map[uint32]*pending
}

// table is a sharded pending-transaction table keyed by the outbound
// Hop-by-Hop id. Entries are removed by an answer, a failed send, or expiry,
// so it cannot grow beyond its bound.
type table struct {
	shards   [numShards]shard
	ids      atomic.Uint32
	perShard int
	ttl      time.Duration
}

func newTable(ttl time.Duration, maxPending int) *table {
	t := &table{ttl: ttl, perShard: max(1, maxPending/numShards)}
	for i := range t.shards {
		t.shards[i].m = map[uint32]*pending{}
	}
	t.ids.Store(rand.Uint32())
	return t
}

// add stores p under a fresh outbound Hop-by-Hop id. It returns false when
// the table is full.
func (t *table) add(p *pending, now time.Time) (uint32, bool) {
	if p.start.IsZero() {
		p.start = now
		p.hard = now.Add(t.ttl)
	}
	p.deadline = p.hard
	if p.attemptTO > 0 && len(p.rest) > 0 {
		p.deadline = now.Add(p.attemptTO)
		if p.deadline.After(p.hard) {
			p.deadline = p.hard
		}
	}
	for range 8 {
		id := t.ids.Add(1)
		s := &t.shards[id%numShards]
		s.mu.Lock()
		if len(s.m) >= t.perShard {
			s.mu.Unlock()
			return 0, false
		}
		if _, dup := s.m[id]; !dup {
			s.m[id] = p
			s.mu.Unlock()
			return id, true
		}
		s.mu.Unlock()
	}
	return 0, false
}

// take removes and returns the entry for id, but only when the answer came
// from the peer the request was sent to.
func (t *table) take(id uint32, from string) (*pending, bool) {
	s := &t.shards[id%numShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[id]
	if !ok || p.egress != from {
		return nil, false
	}
	delete(s.m, id)
	return p, true
}

// remove deletes the entry for id and reports whether it was still present
// (false means an answer or the sweeper already took it).
func (t *table) remove(id uint32) bool {
	s := &t.shards[id%numShards]
	s.mu.Lock()
	_, ok := s.m[id]
	delete(s.m, id)
	s.mu.Unlock()
	return ok
}

// expire removes and returns every entry whose deadline has passed.
func (t *table) expire(now time.Time) []*pending {
	var out []*pending
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		for id, p := range s.m {
			if !now.Before(p.deadline) {
				out = append(out, p)
				delete(s.m, id)
			}
		}
		s.mu.Unlock()
	}
	return out
}

// takeEgress removes and returns every entry sent to the named peer.
func (t *table) takeEgress(name string) []*pending {
	var out []*pending
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		for id, p := range s.m {
			if p.egress == name {
				out = append(out, p)
				delete(s.m, id)
			}
		}
		s.mu.Unlock()
	}
	return out
}

func (t *table) len() int {
	n := 0
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}

// bindings remembers which peer last served an IMSI so HSS-initiated requests
// without a usable Destination-Host can be routed back.
type bindings struct {
	mu  sync.Mutex
	m   map[string]binding
	ttl time.Duration
	max int
}

type binding struct {
	peer    string
	expires time.Time
}

func newBindings(ttl time.Duration, max int) *bindings {
	return &bindings{m: map[string]binding{}, ttl: ttl, max: max}
}

func (b *bindings) put(imsi, peer string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[imsi]; !ok && len(b.m) >= b.max {
		b.purgeLocked(now)
		if len(b.m) >= b.max {
			return
		}
	}
	b.m[imsi] = binding{peer: peer, expires: now.Add(b.ttl)}
}

func (b *bindings) get(imsi string, now time.Time) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.m[imsi]
	if !ok || !now.Before(e.expires) {
		delete(b.m, imsi)
		return "", false
	}
	return e.peer, true
}

func (b *bindings) del(imsi string) {
	b.mu.Lock()
	delete(b.m, imsi)
	b.mu.Unlock()
}

func (b *bindings) purge(now time.Time) {
	b.mu.Lock()
	b.purgeLocked(now)
	b.mu.Unlock()
}

func (b *bindings) purgeLocked(now time.Time) {
	for k, e := range b.m {
		if !now.Before(e.expires) {
			delete(b.m, k)
		}
	}
}
