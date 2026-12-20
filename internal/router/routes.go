package router

import (
	"sort"
	"strings"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/routing"
)

// routeTable is an immutable, compiled view of one config snapshot.
type routeTable struct {
	trie    *routing.DigitTrie
	groups  map[string][]string // normalised IMSI prefix -> targets, best first
	realms  map[string][]string // normalised realm -> configured peer names
	sponsor map[string]config.Sponsor
}

func normPrefix(s string) string { return strings.TrimPrefix(s, "+") }

func normRealm(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// compile builds the lookup structures for cfg. Routes sharing a prefix form
// a failover group ordered by priority (high first), then name, then peer.
func compile(cfg *config.Config) *routeTable {
	t := &routeTable{
		trie:    routing.NewDigitTrie(),
		groups:  map[string][]string{},
		realms:  map[string][]string{},
		sponsor: cfg.Diameter.Routing.Sponsor,
	}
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
	for _, r := range routes {
		if err := t.trie.Insert(r); err != nil {
			continue // Validate already rejects these; fail closed regardless.
		}
		k := normPrefix(r.Match)
		dup := false
		for _, e := range t.groups[k] {
			dup = dup || e == r.Target
		}
		if !dup {
			t.groups[k] = append(t.groups[k], r.Target)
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
