package peer

import (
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

// NewAuthorizer builds an Authorizer from an allowlist and the configured
// peers. The Origin-Realm must be on the allowlist and the Origin-Host must
// be non-empty. When a configured peer declares that realm its name is
// reported, otherwise the Origin-Host is used.
func NewAuthorizer(list *allowlist.List, peers []core.Peer) Authorizer {
	byRealm := make(map[string]string, len(peers))
	for _, p := range peers {
		if p.Realm != "" {
			byRealm[strings.ToLower(strings.TrimSuffix(p.Realm, "."))] = p.Name
		}
	}
	return func(host, realm string) (string, bool) {
		if host == "" || !list.AllowRealm(realm) {
			return "", false
		}
		if n, ok := byRealm[strings.ToLower(strings.TrimSuffix(realm, "."))]; ok {
			return n, true
		}
		return host, true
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
