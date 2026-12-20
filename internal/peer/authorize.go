package peer

import (
	"net"
	"strings"
	"sync/atomic"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// Authorizer decides whether a peer presenting the given Origin-Host and
// Origin-Realm may connect. It returns the peer's configured name (used for
// health reporting). It must fail closed: unknown peers return ok=false.
type Authorizer func(host, realm string) (name string, ok bool)

// DenyAll is the fail-closed default.
func DenyAll(string, string) (string, bool) { return "", false }

func norm(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// NewAuthorizer builds an Authorizer from an allowlist and the configured
// peers. A peer is authorised only when its Origin-Realm is on the allowlist
// AND its Origin-Host matches a configured peer (the host of the peer's
// address, or its name) whose realm, if declared, equals the Origin-Realm.
// Hosts that are not configured are rejected, so a peer in an allowed realm
// cannot impersonate another peer's Origin-Host. The configured peer name is
// returned for health reporting.
func NewAuthorizer(list *allowlist.List, peers []core.Peer) Authorizer {
	type entry struct{ name, realm string }
	byHost := make(map[string]entry, 2*len(peers))
	for _, p := range peers {
		e := entry{name: p.Name, realm: norm(p.Realm)}
		if p.Name != "" {
			byHost[norm(p.Name)] = e
		}
		if h, _, err := net.SplitHostPort(p.Address); err == nil && h != "" {
			byHost[norm(h)] = e
		} else if p.Address != "" {
			byHost[norm(p.Address)] = e
		}
	}
	return func(host, realm string) (string, bool) {
		if host == "" || !list.AllowRealm(realm) {
			return "", false
		}
		e, ok := byHost[norm(host)]
		if !ok || e.name == "" || (e.realm != "" && e.realm != norm(realm)) {
			return "", false
		}
		return e.name, true
	}
}

type authCache struct {
	snap *core.Snapshot[*config.Config]
	auth Authorizer
}

// StoreAuthorizer returns an Authorizer that follows hot reloads of store.
// A nil store, empty snapshot or invalid allowlist denies every peer.
func StoreAuthorizer(store *core.Store[*config.Config]) Authorizer {
	var cache atomic.Pointer[authCache]
	return func(host, realm string) (string, bool) {
		if store == nil {
			return "", false
		}
		snap := store.Load()
		if snap == nil || snap.Value == nil {
			return "", false
		}
		ac := cache.Load()
		if ac == nil || ac.snap != snap {
			l, err := allowlist.New(allowlist.Spec{Realms: snap.Value.Allowlist.Realms})
			if err != nil {
				return "", false
			}
			ac = &authCache{snap: snap, auth: NewAuthorizer(l, snap.Value.Peers)}
			cache.Store(ac)
		}
		return ac.auth(host, realm)
	}
}
