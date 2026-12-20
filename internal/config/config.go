// Package config extends the shared roaming-core schema with DRA-specific
// settings (Diameter identity, listeners, TLS and the admin endpoint).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	core "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// Config is the full daemon configuration. The roaming-core fields (peers,
// routes, allowlist) are inlined at the top level.
type Config struct {
	core.Config `yaml:",inline"`
	Diameter    Diameter `yaml:"diameter"`
	Admin       Admin    `yaml:"admin"`
}

// Diameter holds the local Diameter identity and listeners.
type Diameter struct {
	OriginHost  string     `yaml:"origin_host"`
	OriginRealm string     `yaml:"origin_realm"`
	Listeners   []Listener `yaml:"listeners"`
	TLS         TLS        `yaml:"tls"`
	Limits      Limits     `yaml:"limits"`
	Routing     Routing    `yaml:"routing"`
	Security    Security   `yaml:"security"`
	// Outbound lists peers the DRA dials itself; reconciled on hot reload.
	Outbound []OutboundPeer `yaml:"outbound_peers"`
	// DrainTimeout bounds the SIGTERM drain of in-flight transactions
	// (default 10s). Read at shutdown.
	DrainTimeout time.Duration `yaml:"drain_timeout"`
}

// Routing tunes the relay engine. Transaction settings are read at startup;
// Sponsor policies follow hot reloads.
type Routing struct {
	TransactionTTL time.Duration `yaml:"transaction_ttl"` // pending request lifetime, default 10s
	MaxPending     int           `yaml:"max_pending"`     // pending table bound, default 100000
	BindingTTL     time.Duration `yaml:"binding_ttl"`     // learned IMSI->peer binding lifetime, default 24h
	// Sponsor optionally overrides Origin-Host/Origin-Realm on requests sent
	// to the named peer. By default the originator's identity is preserved.
	Sponsor map[string]Sponsor `yaml:"sponsor"`
	// Weights sets a weighted round-robin weight (default 1; 0 keeps the peer
	// as standby within its priority tier) per peer name. Equal-priority
	// route targets share load active-active; lower tiers stay failover.
	Weights map[string]int `yaml:"weights"`
	// AttemptTimeout bounds one upstream attempt before rerouting to the next
	// candidate (default transaction_ttl/3). Follows hot reloads.
	AttemptTimeout time.Duration `yaml:"attempt_timeout"`
	// MaxAttempts bounds upstream attempts per request (default 3).
	MaxAttempts int `yaml:"max_attempts"`
	// Overload configures RFC 7683 DOIC.
	Overload Overload `yaml:"overload"`
}

// Sponsor is a per-peer Origin identity override; empty fields are kept.
type Sponsor struct {
	OriginHost  string `yaml:"origin_host"`
	OriginRealm string `yaml:"origin_realm"`
}

// Limits bound untrusted connections. Zero values select the defaults below.
// They are read at startup; changing them requires a restart.
type Limits struct {
	MaxConnections   int           `yaml:"max_connections"`   // default 1024
	HandshakeTimeout time.Duration `yaml:"handshake_timeout"` // TLS handshake, default 5s
	IdleTimeout      time.Duration `yaml:"idle_timeout"`      // wait for next frame, default 60s
	FrameTimeout     time.Duration `yaml:"frame_timeout"`     // complete a started frame, default 5s
}

// Default connection limits.
const (
	DefaultMaxConnections   = 1024
	DefaultHandshakeTimeout = 5 * time.Second
	DefaultIdleTimeout      = 60 * time.Second
	DefaultFrameTimeout     = 5 * time.Second
)

// WithDefaults returns l with zero fields replaced by defaults.
func (l Limits) WithDefaults() Limits {
	if l.MaxConnections == 0 {
		l.MaxConnections = DefaultMaxConnections
	}
	if l.HandshakeTimeout == 0 {
		l.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if l.IdleTimeout == 0 {
		l.IdleTimeout = DefaultIdleTimeout
	}
	if l.FrameTimeout == 0 {
		l.FrameTimeout = DefaultFrameTimeout
	}
	return l
}

// Listener describes one transport endpoint.
type Listener struct {
	Name      string   `yaml:"name"`
	Transport string   `yaml:"transport"` // tcp | tls | sctp
	Addresses []string `yaml:"addresses"` // one IP (tcp/tls: host) or several (sctp multi-homing)
	Port      int      `yaml:"port"`
}

// TLS locates PEM material for tls listeners.
type TLS struct {
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	ClientCAFile string `yaml:"client_ca_file"` // set to require mTLS
}

// Admin configures the /healthz, /readyz and /metrics HTTP server.
type Admin struct {
	Listen string `yaml:"listen"`
}

// Parse strictly decodes YAML (unknown fields are errors).
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config: empty document")
		}
		return nil, fmt.Errorf("config: parse yaml: %w", err)
	}
	return &c, nil
}

// Validate implements roaming-core's config.Validator.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("nil config")
	}
	if err := c.Config.Validate(); err != nil {
		return err
	}
	d := c.Diameter
	if d.OriginHost == "" || d.OriginRealm == "" {
		return errors.New("diameter: origin_host and origin_realm are required")
	}
	if lm := d.Limits; lm.MaxConnections < 0 || lm.HandshakeTimeout < 0 || lm.IdleTimeout < 0 || lm.FrameTimeout < 0 {
		return errors.New("diameter.limits: values must not be negative")
	}
	if r := d.Routing; r.TransactionTTL < 0 || r.MaxPending < 0 || r.BindingTTL < 0 {
		return errors.New("diameter.routing: values must not be negative")
	}
	for name := range d.Routing.Sponsor {
		known := false
		for _, p := range c.Peers {
			known = known || p.Name == name
		}
		if !known {
			return fmt.Errorf("diameter.routing.sponsor: unknown peer %q", name)
		}
	}
	if err := c.validateSecurity(); err != nil {
		return err
	}
	if err := c.validateCarrier(); err != nil {
		return err
	}
	names := map[string]struct{}{}
	for i, l := range d.Listeners {
		if l.Name == "" {
			return fmt.Errorf("diameter.listeners[%d]: empty name", i)
		}
		if _, dup := names[l.Name]; dup {
			return fmt.Errorf("diameter.listeners[%d]: duplicate name", i)
		}
		names[l.Name] = struct{}{}
		if l.Port < 0 || l.Port > 65535 {
			return fmt.Errorf("diameter.listeners[%d]: invalid port", i)
		}
		if len(l.Addresses) == 0 {
			return fmt.Errorf("diameter.listeners[%d]: addresses required", i)
		}
		for _, a := range l.Addresses {
			if net.ParseIP(a) == nil {
				return fmt.Errorf("diameter.listeners[%d]: invalid IP %q", i, a)
			}
		}
		switch strings.ToLower(l.Transport) {
		case "sctp":
		case "tcp", "tls":
			if len(l.Addresses) != 1 {
				return fmt.Errorf("diameter.listeners[%d]: %s takes exactly one address", i, l.Transport)
			}
			if strings.EqualFold(l.Transport, "tls") && (d.TLS.CertFile == "" || d.TLS.KeyFile == "") {
				return fmt.Errorf("diameter.listeners[%d]: tls requires diameter.tls cert_file and key_file", i)
			}
		default:
			return fmt.Errorf("diameter.listeners[%d]: unknown transport %q", i, l.Transport)
		}
	}
	if c.Admin.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Admin.Listen); err != nil {
			return fmt.Errorf("admin.listen: %w", err)
		}
	}
	return nil
}
