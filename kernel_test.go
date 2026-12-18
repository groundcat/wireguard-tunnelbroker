package main

import (
	"errors"
	"strings"
	"testing"
)

func kernelTestConfig() Config {
	return Config{Settings: Settings{PrivateKey: newKey(), Port: 51820, Isolate: true}, Inbounds: []Inbound{{ID: "111111111111", PrivateKey: newKey(), IPv4: "192.0.2.1/32", IPv6: "2001:db8::/64", Enabled: true}}, Outbounds: []Outbound{{ID: "aaaaaaaaaaaa", Enabled: false}}}
}

func TestUDPListeners(t *testing.T) {
	c := kernelTestConfig()
	for _, bad := range []string{"0.0.0.0:443", "[::]:443", "vpn.test:443", "192.0.2.1:51820", "192.0.2.1:0", "192.0.2.1:443,192.0.2.1:443", "192.0.2.1:443;drop"} {
		c.Settings.UDPListeners = bad
		if _, err := kernelBuild(c, nil, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	c.Settings.UDPListeners = "192.0.2.10:443, [2001:db8::5]:51821"
	c.Settings.Endpoint = "192.0.2.10:443"
	p, err := kernelBuild(c, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{`iifname != "wgtb0" ip daddr 192.0.2.10 udp dport 443 fib daddr type local dnat ip to 192.0.2.10:51820`, `iifname != "wgtb0" ip6 daddr 2001:db8::5 udp dport 51821 fib daddr type local dnat ip6 to [2001:db8::5]:51820`} {
		if !strings.Contains(p.nft, rule) {
			t.Fatal(p.nft)
		}
	}
	if !strings.Contains(p.inbound, "ListenPort = 51820") || !strings.Contains(client(c, c.Inbounds[0]), "Endpoint = 192.0.2.10:443") {
		t.Fatal("profile and kernel ports must be independent")
	}
}

func TestKernelOrderedDisabledAndIsolation(t *testing.T) {
	c := kernelTestConfig()
	c.Rules = []Rule{{Enabled: true, Action: "block", Destinations: "203.0.113.0/24"}, {Enabled: true, Action: "aaaaaaaaaaaa"}, {Enabled: true, Action: "direct"}}
	p, e := kernelBuild(c, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(p.nft, "masquerade") {
		t.Fatal("disabled exit or direct traffic NATed")
	}
	first := strings.Index(p.nft, "daddr @d0_ip drop")
	disabled := strings.Index(p.nft, "rules meta nfproto ipv4 drop")
	direct := strings.Index(p.nft, "rules meta nfproto ipv4 meta mark set")
	if first < 0 || disabled <= first || direct <= disabled {
		t.Fatal("rule order lost", p.nft)
	}
	for _, s := range []string{"oifname \"wgtb0\" drop", "input iifname \"wgtb0\" drop", "wgtb_sources drop", "AllowedIPs = 192.0.2.1/32, 2001:db8::/64"} {
		if !strings.Contains(p.nft+p.inbound, s) {
			t.Errorf("missing %s", s)
		}
	}
}

func TestPanelThroughIsolatedTunnel(t *testing.T) {
	for listen, match := range map[string]string{"192.0.2.10:8443": "ip daddr 192.0.2.10 tcp dport 8443", "[2001:db8:1::1]:9443": "ip6 daddr 2001:db8:1::1 tcp dport 9443", "[::]:443": "fib daddr type local tcp dport 443", "127.0.0.1:8443": ""} {
		c := kernelTestConfig()
		c.Settings.Listen = listen
		c.Rules = []Rule{{Enabled: true, Action: "block"}}
		p, err := kernelBuild(c, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if match == "" {
			if strings.Contains(p.nft, "tcp dport") {
				t.Fatal("loopback exposed")
			}
			continue
		}
		for before, after := range map[string]string{`input iifname "wgtb0" ` + match + " accept": `input iifname "wgtb0" drop`, "wgtb_rules " + match + " accept": "wgtb_rules meta nfproto ipv4 drop"} {
			if i := strings.Index(p.nft, before); i < 0 || i >= strings.Index(p.nft, after) {
				t.Fatal(listen, p.nft)
			}
		}
	}
}

func TestKernelGeoUnionAndSuspension(t *testing.T) {
	c := kernelTestConfig()
	c.Sets = []IPSet{{ID: "s", Categories: "CN", CIDRs: "198.51.100.0/24"}}
	c.Rules = []Rule{{Enabled: true, Action: "block", Destinations: "203.0.113.0/24", Sets: []string{"s"}, Inbounds: []string{"111111111111"}}}
	p, e := kernelBuild(c, map[string][]string{"CN": {"10.0.0.0/8"}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"10.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24", "ip saddr { 192.0.2.1/32 }"} {
		if !strings.Contains(p.nft, s) {
			t.Errorf("missing union member %s", s)
		}
	}
	p, e = kernelBuild(c, map[string][]string{"CN": {}}, map[string]bool{"111111111111": true})
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(p.inbound, "[Peer]") || strings.Contains(p.nft, "daddr @d0") {
		t.Fatal("suspended peer retained")
	}
	c.Rules[0].Destinations = "XX"
	if _, e = kernelBuild(c, nil, nil); e == nil {
		t.Fatal("unknown category became catch-all")
	}
}

func TestKernelRedirectNATAndName(t *testing.T) {
	c := kernelTestConfig()
	c.Outbounds[0].Enabled = true
	c.Outbounds[0].Config = "[Interface]\nPrivateKey = " + newKey() + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + public(newKey()) + "\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
	c.Rules = []Rule{{Enabled: true, Action: c.Outbounds[0].ID}}
	p, e := kernelBuild(c, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if len(outName(c.Outbounds[0].ID)) > 15 {
		t.Fatal("interface name exceeds Linux limit")
	}
	if strings.Count(p.nft, "masquerade") != 1 || !strings.Contains(p.nft, "oifname \"woaaaaaaaaaaaa\" masquerade") {
		t.Fatal("unscoped NAT", p.nft)
	}
	if !strings.Contains(p.nft, "meta mark !=") {
		t.Fatal("missing route-leak guard")
	}
	reply := strings.Index(p.nft, "ct direction reply")
	if reply < 0 || reply > strings.Index(p.nft, "rules meta nfproto ipv4") {
		t.Fatal("public replies must precede exit rules")
	}
}

func TestKernelUnavailableExitAndPublicHosting(t *testing.T) {
	c := kernelTestConfig()
	c.Outbounds[0].Enabled = true
	c.Outbounds[0].Config = "invalid"
	c.Rules = []Rule{{Enabled: true, Action: c.Outbounds[0].ID}}
	p, e := kernelBuild(c, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if p.exits[0].enabled || strings.Contains(p.nft, "masquerade") {
		t.Fatal("unavailable exit enabled")
	}
	if strings.Contains(p.nft, "jump policy") || strings.Contains(p.nft, "chain inet wgtb policy") {
		t.Fatal("reserved chain name")
	}
	if !strings.Contains(p.nft, "rules meta nfproto ipv4 drop") {
		t.Fatal("unavailable redirect leaked")
	}
	if strings.Contains(p.nft, "dport") || strings.Contains(p.nft, "sport") || strings.Contains(p.nft, "forward oifname \"wgtb0\" drop") {
		t.Fatal("public inbound hosting restricted")
	}
}

func TestKernelFirewallDriftAndAtomicity(t *testing.T) {
	old := kernelRun
	defer func() { kernelRun = old; kernelLastNFT = ""; kernelObservedNFT = "" }()
	kernelLastNFT = ""
	kernelObservedNFT = ""
	current := "old"
	writes := 0
	kernelRun = func(input, name string, args ...string) ([]byte, error) {
		if input != "" {
			if !strings.HasPrefix(input, "delete table inet wgtb\nadd table inet wgtb\n") {
				t.Fatal("non-atomic replacement", input)
			}
			writes++
			current = input
			return nil, nil
		}
		return []byte(current), nil
	}
	desired := "add table inet wgtb\n"
	if e := kernelFirewall(desired); e != nil {
		t.Fatal(e)
	}
	if e := kernelFirewall(desired); e != nil {
		t.Fatal(e)
	}
	if writes != 1 {
		t.Fatal("unchanged firewall rewritten")
	}
	current = "drift"
	if e := kernelFirewall(desired); e != nil {
		t.Fatal(e)
	}
	if writes != 2 {
		t.Fatal("drift not repaired")
	}
}

func TestKernelPolicyTerminalFirst(t *testing.T) {
	old := kernelRun
	defer func() { kernelRun = old }()
	var calls []string
	kernelRun = func(input, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	if e := kernelEnsureRule("-4", kernelMark("aaaaaaaaaaaa"), "123"); e != nil {
		t.Fatal(e)
	}
	if len(calls) != 4 || !strings.Contains(calls[1], "prohibit") || !strings.Contains(calls[3], "lookup 123") {
		t.Fatal(calls)
	}
}

func TestKernelErrorInstallsLockdown(t *testing.T) {
	old := kernelRun
	defer func() { kernelRun = old; kernelLastNFT = ""; kernelObservedNFT = "" }()
	guard := false
	kernelRun = func(input, name string, args ...string) ([]byte, error) {
		if strings.Contains(input, "priority -300") {
			guard = true
			return nil, nil
		}
		if name == "nft" {
			return []byte("table"), nil
		}
		return nil, errors.New("failure")
	}
	c := kernelTestConfig()
	c.Outbounds[0].ID = "invalid"
	if e := apply(c, nil, nil); e == nil || !guard {
		t.Fatal("failure did not close ingress", e)
	}
}
