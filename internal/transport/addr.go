package transport

import (
	"net"
	"net/netip"

	"github.com/ishidawataru/sctp"
)

// RemoteAddrs returns every IP address of the peer. A multi-homed SCTP peer
// yields all of its addresses; stream transports yield one. An empty result
// means the address could not be determined.
func (c *Conn) RemoteAddrs() []netip.Addr {
	switch a := c.nc.RemoteAddr().(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return []netip.Addr{ip.Unmap()}
		}
	case *sctp.SCTPAddr:
		out := make([]netip.Addr, 0, len(a.IPAddrs))
		for _, ia := range a.IPAddrs {
			if ip, ok := netip.AddrFromSlice(ia.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
		return out
	case nil:
	default:
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return []netip.Addr{ap.Addr().Unmap()}
		}
	}
	return nil
}
