package config

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// DefaultDrainTimeout bounds the graceful shutdown drain.
const DefaultDrainTimeout = 10 * time.Second

// OutboundPeer tells the DRA to dial a peer named in the top-level peers list.
// Peers without an entry stay passive: they must connect to a listener.
type OutboundPeer struct {
	Peer      string   `yaml:"peer"`      // name from peers[]
	Transport string   `yaml:"transport"` // sctp | tcp | tls
	Addresses []string `yaml:"addresses"` // remote IPs: sctp multi-homing, or ordered tcp/tls failover
	Port      int      `yaml:"port"`
	// LocalAddresses optionally binds the SCTP association to these local IPs
	// (sctp_bindx). Ignored for tcp/tls.
	LocalAddresses []string  `yaml:"local_addresses"`
	TLS            ClientTLS `yaml:"tls"`
}

// ClientTLS holds client-side TLS settings for an outbound tls peer.
type ClientTLS struct {
	ServerName string `yaml:"server_name"`
	CertFile   string `yaml:"cert_file"` // client certificate for mTLS
	KeyFile    string `yaml:"key_file"`
	CAFile     string `yaml:"ca_file"` // trust anchors (system roots when empty)
}

// Overload configures RFC 7683 DOIC. It is disabled unless Enabled is set.
type Overload struct {
	Enabled bool `yaml:"enabled"`
	// ReportThreshold is the pending-table utilisation (0 < x <= 1) at which
	// the DRA reports its own overload via OC-OLR on answers. Default 0.8.
	ReportThreshold float64 `yaml:"report_threshold"`
	// ReductionPercent is the reduction requested in emitted OLRs. Default 20.
	ReductionPercent int `yaml:"reduction_percent"`
	// ValiditySeconds is OC-Validity-Duration of emitted OLRs. Default 30.
	ValiditySeconds int `yaml:"validity_seconds"`
}

// Overload defaults.
const (
	DefaultOverloadThreshold = 0.8
	DefaultOverloadReduction = 20
	DefaultOverloadValidity  = 30
)

// WithDefaults returns o with zero fields replaced by defaults.
func (o Overload) WithDefaults() Overload {
	if o.ReportThreshold == 0 {
		o.ReportThreshold = DefaultOverloadThreshold
	}
	if o.ReductionPercent == 0 {
		o.ReductionPercent = DefaultOverloadReduction
	}
	if o.ValiditySeconds == 0 {
		o.ValiditySeconds = DefaultOverloadValidity
	}
	return o
}

// DefaultMaxAttempts is the default bound on upstream attempts per request.
const DefaultMaxAttempts = 3

func (c *Config) validateCarrier() error {
	d := c.Diameter
	if d.DrainTimeout < 0 {
		return fmt.Errorf("diameter.drain_timeout must not be negative")
	}
	r := d.Routing
	if r.AttemptTimeout < 0 || r.MaxAttempts < 0 {
		return fmt.Errorf("diameter.routing: attempt_timeout and max_attempts must not be negative")
	}
	known := map[string]bool{}
	for _, p := range c.Peers {
		known[p.Name] = true
	}
	for n, w := range r.Weights {
		if !known[n] {
			return fmt.Errorf("diameter.routing.weights: unknown peer %q", n)
		}
		if w < 0 {
			return fmt.Errorf("diameter.routing.weights[%s]: must not be negative", n)
		}
	}
	o := r.Overload
	if o.ReportThreshold < 0 || o.ReportThreshold > 1 || o.ReductionPercent < 0 || o.ReductionPercent > 100 ||
		o.ValiditySeconds < 0 || o.ValiditySeconds > 86400 {
		return fmt.Errorf("diameter.routing.overload: value out of range")
	}
	seen := map[string]bool{}
	for i, p := range d.Outbound {
		if !known[p.Peer] {
			return fmt.Errorf("diameter.outbound_peers[%d]: unknown peer %q", i, p.Peer)
		}
		if seen[p.Peer] {
			return fmt.Errorf("diameter.outbound_peers[%d]: duplicate peer %q", i, p.Peer)
		}
		seen[p.Peer] = true
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("diameter.outbound_peers[%d]: invalid port", i)
		}
		if len(p.Addresses) == 0 {
			return fmt.Errorf("diameter.outbound_peers[%d]: addresses required", i)
		}
		for _, a := range append(append([]string(nil), p.Addresses...), p.LocalAddresses...) {
			if net.ParseIP(a) == nil {
				return fmt.Errorf("diameter.outbound_peers[%d]: invalid IP %q", i, a)
			}
		}
		switch strings.ToLower(p.Transport) {
		case "sctp":
		case "tcp":
			if len(p.LocalAddresses) > 0 {
				return fmt.Errorf("diameter.outbound_peers[%d]: local_addresses only apply to sctp", i)
			}
		case "tls":
			if len(p.LocalAddresses) > 0 {
				return fmt.Errorf("diameter.outbound_peers[%d]: local_addresses only apply to sctp", i)
			}
			if (p.TLS.CertFile == "") != (p.TLS.KeyFile == "") {
				return fmt.Errorf("diameter.outbound_peers[%d]: tls cert_file and key_file must be set together", i)
			}
		default:
			return fmt.Errorf("diameter.outbound_peers[%d]: unknown transport %q", i, p.Transport)
		}
	}
	return nil
}
