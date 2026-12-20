package config

import (
	"strings"
	"testing"
	"time"
)

const carrierBase = `diameter:
  origin_host: a.example.org
  origin_realm: example.org
  drain_timeout: 7s
%s
peers:
  - {name: hss-1, address: "203.0.113.10:3868", realm: home.example.org}
`

func parseValidate(t *testing.T, diameterExtra string) (*Config, error) {
	t.Helper()
	c, err := Parse([]byte(strings.ReplaceAll(carrierBase, "%s", diameterExtra)))
	if err != nil {
		return nil, err
	}
	return c, c.Validate()
}

func TestCarrierConfigParses(t *testing.T) {
	c, err := parseValidate(t, `  outbound_peers:
    - peer: hss-1
      transport: sctp
      addresses: [203.0.113.10, 198.51.100.10]
      local_addresses: [192.0.2.10, 192.0.2.11]
      port: 3868
  routing:
    weights: {hss-1: 3}
    attempt_timeout: 2s
    max_attempts: 4
    overload: {enabled: true, report_threshold: 0.9, reduction_percent: 25, validity_seconds: 45}`)
	if err != nil {
		t.Fatal(err)
	}
	d := c.Diameter
	if d.DrainTimeout != 7*time.Second || len(d.Outbound) != 1 || len(d.Outbound[0].LocalAddresses) != 2 ||
		d.Routing.Weights["hss-1"] != 3 || d.Routing.MaxAttempts != 4 || !d.Routing.Overload.Enabled {
		t.Fatalf("unexpected parse: %+v", d)
	}
	o := Overload{}.WithDefaults()
	if o.ReportThreshold != DefaultOverloadThreshold || o.ReductionPercent != DefaultOverloadReduction || o.ValiditySeconds != DefaultOverloadValidity {
		t.Fatalf("defaults: %+v", o)
	}
}

func TestCarrierConfigInvalid(t *testing.T) {
	cases := map[string]string{
		"unknown peer":      "  outbound_peers: [{peer: nope, transport: tcp, addresses: [192.0.2.1], port: 1}]",
		"duplicate peer":    "  outbound_peers: [{peer: hss-1, transport: tcp, addresses: [192.0.2.1], port: 1}, {peer: hss-1, transport: tcp, addresses: [192.0.2.1], port: 1}]",
		"no port":           "  outbound_peers: [{peer: hss-1, transport: tcp, addresses: [192.0.2.1]}]",
		"no addresses":      "  outbound_peers: [{peer: hss-1, transport: tcp, port: 1}]",
		"bad ip":            "  outbound_peers: [{peer: hss-1, transport: tcp, addresses: [nope], port: 1}]",
		"bad local ip":      "  outbound_peers: [{peer: hss-1, transport: sctp, addresses: [192.0.2.1], local_addresses: [x], port: 1}]",
		"bad transport":     "  outbound_peers: [{peer: hss-1, transport: udp, addresses: [192.0.2.1], port: 1}]",
		"local on tcp":      "  outbound_peers: [{peer: hss-1, transport: tcp, addresses: [192.0.2.1], local_addresses: [192.0.2.9], port: 1}]",
		"half mtls pair":    "  outbound_peers: [{peer: hss-1, transport: tls, addresses: [192.0.2.1], port: 1, tls: {cert_file: c.pem}}]",
		"weight peer":       "  routing: {weights: {ghost: 1}}",
		"negative weight":   "  routing: {weights: {hss-1: -1}}",
		"negative attempts": "  routing: {max_attempts: -1}",
		"threshold>1":       "  routing: {overload: {enabled: true, report_threshold: 1.5}}",
		"reduction>100":     "  routing: {overload: {reduction_percent: 101}}",
		"validity too big":  "  routing: {overload: {validity_seconds: 100000}}",
		"neg drain":         "  drain_timeout: -1s",
	}
	for name, extra := range cases {
		if _, err := parseValidate(t, extra); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestCarrierDefaultsAreBackwardCompatible(t *testing.T) {
	c, err := parseValidate(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Diameter.Outbound) != 0 || c.Diameter.Routing.Overload.Enabled || len(c.Diameter.Routing.Weights) != 0 {
		t.Fatal("new features must be off by default")
	}
}
