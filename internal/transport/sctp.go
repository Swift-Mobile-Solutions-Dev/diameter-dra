package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/ishidawataru/sctp"
)

// IsSCTPUnsupported reports whether err means SCTP is unavailable on this
// platform or kernel (non-Linux stub build, or the sctp module is not
// loaded). The underlying library compiles everywhere, so builds and unit
// tests succeed on any OS; callers can use this to skip or disable SCTP.
func IsSCTPUnsupported(err error) bool {
	if err == nil {
		return false
	}
	for _, e := range []error{syscall.EPROTONOSUPPORT, syscall.ESOCKTNOSUPPORT, syscall.EAFNOSUPPORT, syscall.ENOSYS, syscall.EPERM, syscall.EACCES} {
		if errors.Is(err, e) {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not supported") || strings.Contains(msg, "unsupported")
}

// sctpAddr builds a multi-homed SCTP address from host IPs and a port.
func sctpAddr(hosts []string, port int) (*sctp.SCTPAddr, error) {
	a := &sctp.SCTPAddr{Port: port}
	for _, h := range hosts {
		ip := net.ParseIP(h)
		if ip == nil {
			return nil, fmt.Errorf("transport: invalid SCTP IP %q", h)
		}
		a.IPAddrs = append(a.IPAddrs, net.IPAddr{IP: ip})
	}
	return a, nil
}

// ListenSCTP listens on all of hosts (multi-homed, bound via sctp_bindx) at
// port. Use port 0 for an ephemeral port.
func ListenSCTP(hosts []string, port int) (*Listener, error) {
	la, err := sctpAddr(hosts, port)
	if err != nil {
		return nil, err
	}
	ln, err := sctp.ListenSCTP("sctp", la)
	if err != nil {
		return nil, err
	}
	return &Listener{nl: ln}, nil
}

// DialSCTP connects to a multi-homed peer (remote hosts, via sctp_connectx),
// optionally binding local hosts. localHosts may be empty.
func DialSCTP(ctx context.Context, localHosts []string, remoteHosts []string, remotePort int) (*Conn, error) {
	ra, err := sctpAddr(remoteHosts, remotePort)
	if err != nil {
		return nil, err
	}
	var la *sctp.SCTPAddr
	if len(localHosts) > 0 {
		if la, err = sctpAddr(localHosts, 0); err != nil {
			return nil, err
		}
	}
	type result struct {
		c   *sctp.SCTPConn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := sctp.DialSCTP("sctp", la, ra)
		ch <- result{c, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return NewConn(r.c), nil
	case <-ctx.Done():
		go func() { // reap a late connection
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}
