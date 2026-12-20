package config

import (
	"os"
	"strings"
	"testing"
)

func TestExampleConfigValid(t *testing.T) {
	raw, err := os.ReadFile("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.Diameter.Listeners) != 3 || len(c.Peers) != 1 {
		t.Fatalf("unexpected parse: %+v", c)
	}
}

func TestInvalid(t *testing.T) {
	base := "diameter:\n  origin_host: a.example.org\n  origin_realm: example.org\n"
	cases := map[string]string{
		"empty":         "",
		"unknown field": base + "bogus: 1\n",
		"no identity":   "diameter: {}\n",
		"bad transport": base + "  listeners:\n    - {name: x, transport: udp, addresses: [192.0.2.1], port: 1}\n",
		"bad ip":        base + "  listeners:\n    - {name: x, transport: tcp, addresses: [nope], port: 1}\n",
		"tls no cert":   base + "  listeners:\n    - {name: x, transport: tls, addresses: [192.0.2.1], port: 1}\n",
		"tcp multi":     base + "  listeners:\n    - {name: x, transport: tcp, addresses: [192.0.2.1, 192.0.2.2], port: 1}\n",
	}
	for name, y := range cases {
		c, err := Parse([]byte(y))
		if err == nil {
			err = c.Validate()
		}
		if err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := Parse([]byte(base)); err != nil || !strings.Contains(base, "origin") {
		t.Fatal("base must parse")
	}
}
