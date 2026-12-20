package router

import (
	"sort"
	"strings"
	"sync/atomic"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/routing"
)

// tier is the set of equal-priority targets of one route group. Targets share
// load by weighted round-robin; tiers are tried strictly in priority order, so
// lower tiers act as standby failover.
type tier struct {
	names   []string
	weights []int         // parallel to names; 0 = standby within the tier
	turn    atomic.Uint64 // round-robin cursor
	// balanced is set when any member has an explicit weight. Tiers without
	// weights keep the original deterministic ordered failover.
	balanced bool
}

// routeTable is an immutable, compiled view of one config snapshot (apart
// from the round-robin cursors).
type routeTable struct {
	trie    *routing.DigitTrie
	groups  map[string][]string // normalised IMSI prefix -> targets, best first
	tiers   map[string][]*tier  // normalised IMSI prefix -> priority tiers, best first
	realms  map[string][]string // normalised realm -> configured peer names
	sponsor map[string]config.Sponsor
}

func normPrefix(s string) string { return strings.TrimPrefix(s, "+") }

func normRealm(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// compile builds the lookup structures for cfg. Routes sharing a prefix form
// a failover group ordered by priority (high first), then name, then peer;
// equal-priority routes form one load-sharing tier.
func compile(cfg *config.Config) *routeTable {
	t := &routeTable{
		trie:    routing.NewDigitTrie(),
		groups:  map[string][]string{},
		tiers:   map[string][]*tier{},
		realms:  map[string][]string{},
		sponsor: cfg.Diameter.Routing.Sponsor,
	}
	weights := cfg.Diameter.Routing.Weights
	weightOf := func(peer string) int {
		if w, ok := weights[peer]; ok {
			return w
		}
		return 1
	}
	prio := map[string]int{} // prefix|target -> priority of first (best) route
	routes := append([]routing.Route(nil), toRoutes(cfg)...)
	sort.SliceStable(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Target < b.Target
	})
	lastPrio := map[string]int{}
	for _, r := range routes {
		if err := t.trie.Insert(r); err != nil {
			continue // Validate already rejects these; fail closed regardless.
		}
		k := normPrefix(r.Match)
		if _, dup := prio[k+"|"+r.Target]; dup {
			continue
		}
		prio[k+"|"+r.Target] = r.Priority
		t.groups[k] = append(t.groups[k], r.Target)
		ts := t.tiers[k]
		if len(ts) == 0 || lastPrio[k] != r.Priority {
			ts = append(ts, &tier{})
			t.tiers[k] = ts
			lastPrio[k] = r.Priority
		}
		cur := ts[len(ts)-1]
		cur.names = append(cur.names, r.Target)
		cur.weights = append(cur.weights, weightOf(r.Target))
		if _, ok := weights[r.Target]; ok {
			cur.balanced = true // an explicit weight opts the tier into load sharing
		}
	}
	for _, p := range cfg.Peers {
		if p.Realm != "" {
			k := normRealm(p.Realm)
			t.realms[k] = append(t.realms[k], p.Name)
		}
	}
	return t
}

func toRoutes(cfg *config.Config) []routing.Route {
	out := make([]routing.Route, 0, len(cfg.Routes.IMSI))
	for _, r := range cfg.Routes.IMSI {
		out = append(out, routing.Route{Match: r.Match, Target: r.Peer, Priority: r.Priority, Name: r.Name})
	}
	return out
}

// lookupIMSI returns the failover group of the longest matching prefix.
func (t *routeTable) lookupIMSI(imsi string) ([]string, bool) {
	r, ok := t.trie.Lookup(imsi)
	if !ok {
		return nil, false
	}
	g := t.groups[normPrefix(r.Match)]
	return g, len(g) > 0
}

// lookupTiers returns the priority tiers of the longest matching prefix.
func (t *routeTable) lookupTiers(imsi string) ([]*tier, bool) {
	r, ok := t.trie.Lookup(imsi)
	if !ok {
		return nil, false
	}
	ts := t.tiers[normPrefix(r.Match)]
	return ts, len(ts) > 0
}

// order returns the members of the tier for which usable reports true, with
// the weighted round-robin choice first and the rest following as failover.
// Weight-0 members are standby: they come after every weighted member.
func (ti *tier) order(usable func(name string) bool) []string {
	if !ti.balanced {
		var out []string
		for _, n := range ti.names {
			if usable(n) {
				out = append(out, n)
			}
		}
		return out
	}
	var live, standby []string
	var lw []int
	total := 0
	for i, n := range ti.names {
		if !usable(n) {
			continue
		}
		if ti.weights[i] <= 0 {
			standby = append(standby, n)
			continue
		}
		live = append(live, n)
		lw = append(lw, ti.weights[i])
		total += ti.weights[i]
	}
	if total > 0 {
		slot := int((ti.turn.Add(1) - 1) % uint64(total))
		first := 0
		for i, w := range lw {
			if slot < w {
				first = i
				break
			}
			slot -= w
		}
		rot := make([]string, 0, len(live)+len(standby))
		rot = append(rot, live[first:]...)
		rot = append(rot, live[:first]...)
		live = rot
	}
	return append(live, standby...)
}
