package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestPrepareKeysIDsAndAllocation(t *testing.T) {
	old := Config{Inbounds: []Inbound{{ID: "aaaabbbbcccc", PrivateKey: newKey()}}}
	c := Config{Prefixes: []Prefix{{CIDR: "10.5.0.0/29"}, {CIDR: "fd12::/56"}}, Inbounds: []Inbound{
		{ID: "aaaabbbbcccc", IPv4: "auto", IPv6: "auto/64"}, {IPv4: "auto", IPv6: "auto/64"},
	}, Sets: []IPSet{{Categories: "US, DE, CN-WITHOUT-BGP"}}, Rules: []Rule{{Action: "direct"}}}
	if err := prepare(&c, old); err != nil {
		t.Fatal(err)
	}
	if c.Inbounds[0].PrivateKey != old.Inbounds[0].PrivateKey {
		t.Fatal("private key not preserved")
	}
	seen := map[string]bool{}
	for _, v := range []string{c.Prefixes[0].ID, c.Prefixes[1].ID, c.Inbounds[0].ID, c.Inbounds[1].ID, c.Sets[0].ID, c.Rules[0].ID} {
		if v == "" || seen[v] {
			t.Fatalf("invalid generated ID %q", v)
		}
		seen[v] = true
	}
	if c.Inbounds[0].IPv4 == c.Inbounds[1].IPv4 || c.Inbounds[0].IPv6 == c.Inbounds[1].IPv6 {
		t.Fatal("duplicate allocation")
	}
	if public(c.Inbounds[1].PrivateKey) == "" || public(c.Settings.PrivateKey) == "" {
		t.Fatal("invalid generated key")
	}
	p, err := netip.ParsePrefix(c.Inbounds[0].IPv6)
	if err != nil || p.Bits() != 64 {
		t.Fatalf("IPv6 auto: %v %v", p, err)
	}
}

func TestPrepareInvalid(t *testing.T) {
	base := func() Config {
		return Config{Prefixes: []Prefix{{ID: "aaaabbbbcccc", CIDR: "10.0.0.0/30"}}, Inbounds: []Inbound{{ID: "111122223333", IPv4: "auto"}}}
	}
	tests := map[string]func(*Config){
		"duplicate ID": func(c *Config) { c.Sets = []IPSet{{ID: "111122223333"}} },
		"overlap": func(c *Config) {
			c.Inbounds = append(c.Inbounds, Inbound{IPv4: "10.0.0.0/30"}, Inbound{IPv4: "10.0.0.1"})
		},
		"prefix overlap":  func(c *Config) { c.Prefixes = append(c.Prefixes, Prefix{CIDR: "10.0.0.0/31"}) },
		"bad date":        func(c *Config) { c.Inbounds[0].Expires = "2026-02-30" },
		"bad DNS":         func(c *Config) { c.Settings.DNS = "bad.example" },
		"unsafe listen":   func(c *Config) { c.Settings.Listen = "evil;command:1234" },
		"unknown inbound": func(c *Config) { c.Rules = []Rule{{Action: "direct", Inbounds: []string{"missing"}}} },
		"unknown set":     func(c *Config) { c.Rules = []Rule{{Action: "direct", Sets: []string{"missing"}}} },
		"unknown action":  func(c *Config) { c.Rules = []Rule{{Action: "missing"}} },
		"bad CIDR":        func(c *Config) { c.Inbounds[0].AllowedIPs = "10.1.1.1/24" },
		"bad auto":        func(c *Config) { c.Inbounds[0].IPv4 = "auto/33" },
		"bad outbound":    func(c *Config) { c.Outbounds = []Outbound{{ExitNode: "node", Config: "conf"}} },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			c := base()
			mutate(&c)
			if err := prepare(&c, Config{}); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestExhaustionAndManualReservation(t *testing.T) {
	c := Config{Prefixes: []Prefix{{CIDR: "192.0.2.0/31"}}, Inbounds: []Inbound{{IPv4: "auto"}, {IPv4: "192.0.2.1"}}}
	if err := prepare(&c, Config{}); err != nil {
		t.Fatal(err)
	}
	if c.Inbounds[0].IPv4 != "192.0.2.0/32" {
		t.Fatal(c.Inbounds[0].IPv4)
	}
	c.Inbounds = append(c.Inbounds, Inbound{IPv4: "auto"})
	if err := prepare(&c, Config{}); err == nil {
		t.Fatal("expected exhaustion")
	}
}

func TestClientAndParseWG(t *testing.T) {
	server := newKey()
	peer := newKey()
	c := Config{Settings: Settings{PrivateKey: server, Endpoint: "vpn.example:51820", DNS: "1.1.1.1", MTU: 1420}}
	i := Inbound{PrivateKey: peer, IPv4: "10.1.0.0/24", IPv6: "fd00::/56"}
	profile := client(c, i)
	for _, s := range []string{"10.1.0.1/32", "fd00::1/128", "PublicKey = " + public(server)} {
		if !strings.Contains(profile, s) {
			t.Errorf("missing %s", s)
		}
	}
	raw := "[Interface]\nPrivateKey = " + peer + "\nAddress = 10.2.0.2/24\nDNS = 1.1.1.1\n[Peer]\nPublicKey = " + public(server) + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 203.0.113.2:51820\n"
	tunnel, err := parseWG(raw, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tunnel.Addresses) != 1 || tunnel.Addresses[0] != "10.2.0.2/24" || strings.Contains(tunnel.Native, "Address") || strings.Contains(tunnel.Native, "DNS") || !strings.Contains(tunnel.Native, "203.0.113.2:51820") {
		t.Fatalf("bad tunnel: %+v", tunnel)
	}
	for _, bad := range []string{"PostUp = touch /bad", "PreDown = echo no", "Foo = bar"} {
		if _, err := parseWG(strings.Replace(raw, "DNS = 1.1.1.1", bad, 1), Settings{}); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := parseWG(raw+"[Peer]\nPublicKey = "+public(server), Settings{}); err == nil {
		t.Fatal("accepted two peers")
	}
	if _, err := parseWG(strings.Replace(raw, "203.0.113.2", "host.example", 1), Settings{}); err == nil {
		t.Fatal("resolved without configured DNS")
	}
}

func TestSplit(t *testing.T) {
	v := split("  one, two\nthree ,, ")
	if strings.Join(v, "|") != "one|two|three" {
		t.Fatal(v)
	}
}

func TestGeoNamesAndPrefixOwnership(t *testing.T) {
	c := Config{Prefixes: []Prefix{{CIDR: "fd00::/56"}}, Sets: []IPSet{{Categories: "PRIVATE, CLOUDFLARE"}}, Rules: []Rule{{Action: "direct", Destinations: "PRIVATE CLOUDFLARE"}}}
	if err := prepare(&c, Config{}); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"192.0.2.1", "fd01::1"} {
		bad := Config{Inbounds: []Inbound{{IPv4: addr}}}
		if strings.Contains(addr, ":") {
			bad.Inbounds[0].IPv4 = ""
			bad.Inbounds[0].IPv6 = addr
		}
		if err := prepare(&bad, Config{}); err == nil {
			t.Fatalf("accepted address %s without prefix", addr)
		}
	}
}

func TestV6ClientAndEndpointFallback(t *testing.T) {
	c := Config{Settings: Settings{PrivateKey: newKey(), Endpoint: "vpn.example", Port: 51820, DNS: "1.1.1.1, 2606:4700:4700::1111"}, Prefixes: []Prefix{{CIDR: "fd00::/56"}}, Inbounds: []Inbound{{IPv6: "fd00::/64", PrivateKey: newKey()}}}
	if err := prepare(&c, Config{}); err != nil {
		t.Fatal(err)
	}
	profile := client(c, c.Inbounds[0])
	for _, expected := range []string{"DNS = 2606:4700:4700::1111", "AllowedIPs = ::/0", "Endpoint = vpn.example:51820", "Address = fd00::1/128"} {
		if !strings.Contains(profile, expected) {
			t.Errorf("missing %q in profile", expected)
		}
	}
	if strings.Contains(profile, "1.1.1.1") || strings.Contains(profile, "0.0.0.0/0") {
		t.Fatal("IPv4 leaked into v6-only profile")
	}
	tunnel, err := parseWG("[Interface]\nPrivateKey = "+newKey()+"\nAddress = fd00::2/64\n[Peer]\nPublicKey = "+public(newKey())+"\nAllowedIPs = ::/0\nEndpoint = [2001:db8::1]:51820\n", Settings{OutDNS: "2606:4700:4700::1111"})
	if err != nil || tunnel.DNS != "2606:4700:4700::1111" {
		t.Fatalf("outbound DNS inheritance: %q %v", tunnel.DNS, err)
	}
}
