package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// Security configures ingress hardening. Every field is optional; the zero
// value keeps rate limiting and identity checks off and applies the default
// size and nesting bounds. Settings follow hot reloads.
type Security struct {
	RateLimit RateLimit `yaml:"rate_limit"`
	// MaxMessageSize bounds the Diameter message length in bytes (default 65535).
	MaxMessageSize int `yaml:"max_message_size"`
	// MaxAVPDepth bounds Grouped AVP nesting (default 8; top-level AVPs are depth 1).
	MaxAVPDepth int `yaml:"max_avp_depth"`
	// ValidateIdentifiers enforces IMSI (User-Name) and Visited-PLMN-Id format.
	ValidateIdentifiers bool `yaml:"validate_identifiers"`
	// BindOrigin requires the Origin-Realm of each request to be one the
	// sending peer is entitled to use (anti-spoofing).
	BindOrigin bool `yaml:"bind_origin"`
	// PeerRealms lists extra Origin-Realms a peer may relay, for example an
	// IPX proxy forwarding on behalf of other operators. The realm learned
	// during capabilities exchange is always allowed.
	PeerRealms map[string][]string `yaml:"peer_realms"`
	// PeerIPs pins a peer to a set of source addresses or prefixes.
	PeerIPs map[string][]string `yaml:"peer_ips"`
}

// RateLimit is a per-peer token bucket. Zero RequestsPerSecond disables it.
type RateLimit struct {
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	Burst             int     `yaml:"burst"` // default: ceil(requests_per_second)
	// Peers overrides the defaults for individual peers.
	Peers map[string]PeerRate `yaml:"peers"`
}

// PeerRate is a per-peer override of RateLimit.
type PeerRate struct {
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	Burst             int     `yaml:"burst"`
}

// Default security bounds.
const (
	DefaultMaxMessageSize = 65535
	DefaultMaxAVPDepth    = 8
)

func (c *Config) validateSecurity() error {
	s := c.Diameter.Security
	if s.MaxMessageSize < 0 || s.MaxAVPDepth < 0 {
		return fmt.Errorf("diameter.security: values must not be negative")
	}
	if s.RateLimit.RequestsPerSecond < 0 || s.RateLimit.Burst < 0 {
		return fmt.Errorf("diameter.security.rate_limit: values must not be negative")
	}
	known := map[string]bool{}
	for _, p := range c.Peers {
		known[p.Name] = true
	}
	for n, r := range s.RateLimit.Peers {
		if !known[n] {
			return fmt.Errorf("diameter.security.rate_limit.peers: unknown peer %q", n)
		}
		if r.RequestsPerSecond < 0 || r.Burst < 0 {
			return fmt.Errorf("diameter.security.rate_limit.peers[%s]: values must not be negative", n)
		}
	}
	for n, realms := range s.PeerRealms {
		if !known[n] {
			return fmt.Errorf("diameter.security.peer_realms: unknown peer %q", n)
		}
		for _, r := range realms {
			if strings.TrimSpace(r) == "" {
				return fmt.Errorf("diameter.security.peer_realms[%s]: empty realm", n)
			}
		}
	}
	for n, ips := range s.PeerIPs {
		if !known[n] {
			return fmt.Errorf("diameter.security.peer_ips: unknown peer %q", n)
		}
		for _, v := range ips {
			if _, err := ParseIPOrPrefix(v); err != nil {
				return fmt.Errorf("diameter.security.peer_ips[%s]: %w", n, err)
			}
		}
	}
	return nil
}

// ParseIPOrPrefix accepts a single IP address or a CIDR prefix.
func ParseIPOrPrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP or prefix %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
