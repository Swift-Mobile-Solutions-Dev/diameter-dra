package peer

import (
	"net/netip"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
)

// LocalFromConfig derives the capabilities advertised in CER/CEA from the
// configured Diameter identity; Host-IP-Address lists every listener address.
func LocalFromConfig(cfg *config.Config) Capabilities {
	var ips []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, l := range cfg.Diameter.Listeners {
		for _, a := range l.Addresses {
			if ip, err := netip.ParseAddr(a); err == nil && !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	return S6aCapabilities(cfg.Diameter.OriginHost, cfg.Diameter.OriginRealm, ips...)
}
