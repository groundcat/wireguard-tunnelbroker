package main

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const kernelDirect uint32 = 0x57000000
const kernelProtocol = "186"

var kernelMu sync.Mutex
var kernelID = regexp.MustCompile(`^[0-9a-f]{12}$`)
var kernelDevice = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

// Replaceable in tests. Secrets are passed through stdin, never command arguments.
var kernelRun = func(input, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	b, err := cmd.CombinedOutput()
	if err != nil {
		if name == "nft" {
			detail := string(b)
			if len(detail) > 2048 {
				detail = detail[:2048]
			}
			return nil, fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(detail))
		}
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return b, nil
}

func outName(id string) string { return "wo" + id }
func kernelMark(id string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return kernelDirect | (h.Sum32() & 0x00ffffff)
}

type kernelExit struct {
	id, dev string
	mark    uint32
	enabled bool
	tunnel  *Tunnel
}
type kernelPlan struct {
	exits        []kernelExit
	nft, inbound string
	peers        []string
}

func kernelCIDR(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()).String(), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("invalid CIDR %q", s)
	}
	if p != p.Masked() {
		return "", fmt.Errorf("noncanonical CIDR %q", s)
	}
	return p.String(), nil
}

func kernelBuild(c Config, geo map[string][]string, suspended map[string]bool) (kernelPlan, error) {
	p := kernelPlan{}
	marks := map[uint32]bool{kernelDirect: true}
	exits := map[string]kernelExit{}
	for _, o := range c.Outbounds {
		if !kernelID.MatchString(o.ID) {
			return p, fmt.Errorf("invalid outbound ID")
		}
		x := kernelExit{id: o.ID, dev: outName(o.ID), mark: kernelMark(o.ID), enabled: o.Enabled}
		if marks[x.mark] {
			return p, fmt.Errorf("outbound routing mark collision")
		}
		marks[x.mark] = true
		if o.Enabled {
			if o.ExitNode != "" {
				d, err := exitDevice(o)
				if err != nil {
					x.enabled = false
				}
				if err == nil && (!kernelDevice.MatchString(d) || d == "wgtb0") {
					return p, fmt.Errorf("invalid exit device")
				}
				x.dev = d
			} else {
				t, err := parseWG(o.Config, c.Settings)
				if err != nil {
					x.enabled = false
				} else {
					x.tunnel = &t
				}
			}
		}
		p.exits = append(p.exits, x)
		exits[o.ID] = x
	}
	var wg strings.Builder
	fmt.Fprintf(&wg, "[Interface]\nPrivateKey = %s\nListenPort = %d\nFwMark = %d\n", c.Settings.PrivateKey, c.Settings.Port, kernelDirect)
	sources := map[string][]string{}
	for _, in := range c.Inbounds {
		if !in.Enabled || suspended[in.ID] {
			continue
		}
		var ips []string
		for _, s := range []string{in.IPv4, in.IPv6} {
			if s == "" {
				continue
			}
			ip, err := kernelCIDR(s)
			if err != nil {
				return p, err
			}
			ips = append(ips, ip)
			p.peers = append(p.peers, ip)
		}
		if len(ips) == 0 {
			continue
		}
		pub := public(in.PrivateKey)
		if pub == "" {
			return p, fmt.Errorf("invalid inbound key")
		}
		fmt.Fprintf(&wg, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nPersistentKeepalive = %d\n", pub, strings.Join(ips, ", "), in.Keepalive)
		sources[in.ID] = ips
	}
	p.inbound = wg.String()
	sets := map[string]IPSet{}
	for _, s := range c.Sets {
		sets[s.ID] = s
	}
	var n strings.Builder
	listeners, e := udpListeners(c.Settings)
	if e != nil {
		return p, e
	}
	n.WriteString("add table inet wgtb\nadd chain inet wgtb classify { type filter hook prerouting priority mangle; policy accept; }\nadd chain inet wgtb wgtb_sources\nadd chain inet wgtb forward { type filter hook forward priority -10; policy accept; }\nadd chain inet wgtb input { type filter hook input priority -10; policy accept; }\nadd chain inet wgtb nat { type nat hook postrouting priority srcnat; policy accept; }\n")
	fmt.Fprintf(&n, "add rule inet wgtb classify iifname \"wgtb0\" meta mark set %d jump wgtb_sources\n", kernelDirect)
	if len(listeners) > 0 {
		n.WriteString("add chain inet wgtb wg_udp { type nat hook prerouting priority dstnat; policy accept; }\n")
		for _, ap := range listeners {
			family := "ip"
			if ap.Addr().Is6() {
				family = "ip6"
			}
			// Preserve the exact destination address on multihomed servers.
			fmt.Fprintf(&n, "add rule inet wgtb wg_udp iifname != \"wgtb0\" %s daddr %s udp dport %d fib daddr type local dnat %s to %s\n", family, ap.Addr(), ap.Port(), family, netip.AddrPortFrom(ap.Addr(), uint16(c.Settings.Port)))
		}
	}
	// Only the bound panel socket is reachable through host isolation. Match
	// wildcard listeners against local addresses, never forwarded HTTPS flows.
	panel := ""
	if addr, e := netip.ParseAddrPort(c.Settings.Listen); e == nil && addr.Port() != 0 {
		ip := addr.Addr().Unmap()
		switch {
		case ip.IsLoopback() || ip.Zone() != "":
		case ip.IsUnspecified():
			panel = "fib daddr type local"
		case ip.Is4():
			panel = "ip daddr " + ip.String()
		default:
			panel = "ip6 daddr " + ip.String()
		}
		if panel != "" {
			panel += fmt.Sprintf(" tcp dport %d", addr.Port())
		}
	}
	if c.Settings.Isolate {
		if panel != "" {
			fmt.Fprintf(&n, "add rule inet wgtb input iifname \"wgtb0\" %s accept\n", panel)
		}
		n.WriteString("add rule inet wgtb forward iifname \"wgtb0\" oifname \"wgtb0\" drop\nadd rule inet wgtb input iifname \"wgtb0\" drop\n")
	}
	// Validate current sources as well as cryptographic AllowedIPs; suspended peers stop immediately.
	for _, fam := range []string{"ip", "ip6"} {
		var ips []string
		for _, ip := range p.peers {
			if strings.Contains(ip, ":") == (fam == "ip6") {
				ips = append(ips, ip)
			}
		}
		if len(ips) > 0 {
			if c.Settings.Isolate {
				fmt.Fprintf(&n, "add rule inet wgtb wgtb_sources %s daddr { %s } drop\n", fam, strings.Join(ips, ", "))
			}
			fmt.Fprintf(&n, "add rule inet wgtb wgtb_sources %s saddr { %s } jump wgtb_rules\n", fam, strings.Join(ips, ", "))
		}
	}
	// The rules chain must be declared before references (insert declaration at the front).
	text := n.String()
	text = strings.Replace(text, "add chain inet wgtb wgtb_sources\n", "add chain inet wgtb wgtb_sources\nadd chain inet wgtb wgtb_rules\n", 1)
	n.Reset()
	n.WriteString(text)
	n.WriteString("add rule inet wgtb wgtb_sources drop\n")
	if panel != "" {
		fmt.Fprintf(&n, "add rule inet wgtb wgtb_rules %s accept\n", panel)
	}
	// Replies to unsolicited public connections must keep the advertised source
	// even when the client sends its own new connections through an exit.
	fmt.Fprintf(&n, "add rule inet wgtb wgtb_rules ct direction reply meta mark set %d accept\n", kernelDirect)
	for i, r := range c.Rules {
		if !r.Enabled {
			continue
		}
		tokens := split(r.Destinations)
		for _, id := range r.Sets {
			s, ok := sets[id]
			if !ok {
				return p, fmt.Errorf("unknown set %s", id)
			}
			tokens = append(tokens, split(s.CIDRs)...)
			tokens = append(tokens, split(s.Categories)...)
		}
		var dest []string
		for _, token := range tokens {
			if strings.ContainsAny(token, "/.:") {
				v, e := kernelCIDR(token)
				if e != nil {
					return p, e
				}
				dest = append(dest, v)
			} else {
				values, ok := geo[strings.ToUpper(token)]
				if !ok {
					return p, fmt.Errorf("unknown geo category %s", token)
				}
				for _, v := range values {
					v, e := kernelCIDR(v)
					if e != nil {
						return p, e
					}
					dest = append(dest, v)
				}
			}
		}
		action := ""
		switch r.Action {
		case "direct":
			action = fmt.Sprintf("meta mark set %d accept", kernelDirect)
		case "block", "drop", "reject":
			action = "drop"
		default:
			id := strings.TrimPrefix(r.Action, "outbound:")
			id = strings.TrimPrefix(id, "redirect:")
			x, ok := exits[id]
			if !ok {
				return p, fmt.Errorf("unknown rule action %q", r.Action)
			}
			if !x.enabled {
				action = "drop"
			} else {
				action = fmt.Sprintf("meta mark set %d accept", x.mark)
			}
		}
		for _, fam := range []string{"ip", "ip6"} {
			src := ""
			if len(r.Inbounds) > 0 {
				var v []string
				for _, id := range r.Inbounds {
					for _, ip := range sources[id] {
						if strings.Contains(ip, ":") == (fam == "ip6") {
							v = append(v, ip)
						}
					}
				}
				if len(v) == 0 {
					continue
				}
				src = fmt.Sprintf("%s saddr { %s } ", fam, strings.Join(v, ", "))
			}
			dst := ""
			if len(tokens) > 0 {
				var v []string
				for _, ip := range dest {
					if strings.Contains(ip, ":") == (fam == "ip6") {
						v = append(v, ip)
					}
				}
				if len(v) == 0 {
					continue
				}
				sort.Strings(v)
				v = kernelUnique(v)
				name := fmt.Sprintf("d%d_%s", i, fam)
				typ := "ipv4_addr"
				if fam == "ip6" {
					typ = "ipv6_addr"
				}
				fmt.Fprintf(&n, "add set inet wgtb %s { type %s; flags interval; auto-merge; elements = { %s }; }\n", name, typ, strings.Join(v, ", "))
				dst = fmt.Sprintf("%s daddr @%s ", fam, name)
			}
			fmt.Fprintf(&n, "add rule inet wgtb wgtb_rules meta nfproto %s %s%s%s\n", map[string]string{"ip": "ipv4", "ip6": "ipv6"}[fam], src, dst, action)
		}
	}
	fmt.Fprintf(&n, "add rule inet wgtb wgtb_rules meta mark set %d accept\n", kernelDirect)
	for _, x := range p.exits {
		if x.enabled {
			fmt.Fprintf(&n, "add rule inet wgtb forward iifname \"wgtb0\" meta mark %d oifname %q accept\nadd rule inet wgtb nat iifname \"wgtb0\" meta mark %d oifname %q masquerade\n", x.mark, x.dev, x.mark, x.dev)
		}
	}
	fmt.Fprintf(&n, "add rule inet wgtb forward iifname \"wgtb0\" meta mark != %d drop\n", kernelDirect)
	p.nft = n.String()
	return p, nil
}
func kernelUnique(v []string) []string {
	out := v[:0]
	for _, s := range v {
		if len(out) == 0 || s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

var kernelLastNFT, kernelObservedNFT string

func kernelFirewall(text string) error {
	b, err := kernelRun("", "nft", "list", "table", "inet", "wgtb")
	if err == nil && text == kernelLastNFT && string(b) == kernelObservedNFT {
		return nil
	}
	desired := text
	if err == nil {
		text = "delete table inet wgtb\n" + text
	}
	_, err = kernelRun(text, "nft", "-f", "-")
	if err != nil {
		return err
	}
	b, err = kernelRun("", "nft", "list", "table", "inet", "wgtb")
	if err != nil {
		return err
	}
	kernelLastNFT = desired
	kernelObservedNFT = string(b)
	return nil
}
func kernelLockdown() error {
	return kernelFirewall("add table inet wgtb\nadd chain inet wgtb guard { type filter hook prerouting priority -300; policy accept; }\nadd rule inet wgtb guard iifname \"wgtb0\" drop\n")
}

func apply(c Config, geo map[string][]string, suspended map[string]bool) (err error) {
	kernelMu.Lock()
	defer kernelMu.Unlock()
	defer func() {
		if err != nil {
			if e := kernelLockdown(); e != nil {
				err = fmt.Errorf("%w; fail-closed firewall: %v", err, e)
			}
		}
	}()
	p, err := kernelBuild(c, geo, suspended)
	if err != nil {
		return err
	}
	// Never retarget a live route. Install the blocked plan before changing the
	// isolated daemon, then verify the selected peer before enabling forwarding.
	blocked, switched := false, false
	for i, o := range c.Outbounds {
		if !o.Enabled || o.ExitSlot == "" || p.exits[i].enabled {
			continue
		}
		if !blocked {
			if err = kernelFirewall(p.nft); err != nil {
				return err
			}
			blocked = true
		}
		if switchExit(o) {
			switched = true
		}
	}
	if switched {
		p, err = kernelBuild(c, geo, suspended)
		if err != nil {
			return err
		}
	}
	if _, e := kernelRun("", "nft", "list", "table", "inet", "wgtb"); e != nil {
		if err = kernelLockdown(); err != nil {
			return err
		}
	}
	run := func(args ...string) error { _, e := kernelRun("", "ip", args...); return e }
	// Rules precede interface activation. The terminal prohibit prevents fall-through
	// to main (or Tailscale) if a private table disappears.
	for _, fam := range []string{"-4", "-6"} {
		for _, x := range append([]kernelExit{{mark: kernelDirect}}, p.exits...) {
			table := strconv.FormatUint(uint64(x.mark), 10)
			if x.mark == kernelDirect {
				table = "main"
			}
			if err = kernelEnsureRule(fam, x.mark, table); err != nil {
				return err
			}
			if x.mark != kernelDirect {
				if err = run(fam, "route", "replace", "unreachable", "default", "table", table, "metric", "32760", "proto", kernelProtocol); err != nil {
					return err
				}
			}
		}
	}
	mtu := c.Settings.MTU
	if mtu == 0 {
		mtu = 1420
	}
	if err = kernelWireguard("wgtb0", p.inbound, nil, mtu); err != nil {
		return err
	}
	for i := range p.exits {
		x := &p.exits[i]
		if !x.enabled {
			continue
		}
		unavailable := func() {
			x.enabled = false
			p.nft = strings.ReplaceAll(p.nft, fmt.Sprintf("meta mark set %d accept", x.mark), "drop")
			err = nil
		}
		if x.tunnel != nil {
			if err = kernelWireguard(x.dev, x.tunnel.Native, x.tunnel.Addresses, x.tunnel.MTU); err != nil {
				unavailable()
				continue
			}
			if _, err = kernelRun("", "wg", "set", x.dev, "fwmark", strconv.FormatUint(uint64(kernelDirect), 10)); err != nil {
				unavailable()
				continue
			}
		}
		for _, fam := range []string{"-4", "-6"} {
			args := []string{fam, "route", "replace", "default"}
			if x.tunnel == nil {
				reg, e := exitRegistrationFor(c.Outbounds[i].slot())
				if e != nil {
					unavailable()
					break
				}
				gateway := reg.PeerIP
				if fam == "-6" {
					h := reg.Interface[2:]
					gateway = fmt.Sprintf("fd57:%s:%s:%s::2", h[:4], h[4:8], h[8:])
				}
				args = append(args, "via", gateway)
			}
			args = append(args, "dev", x.dev, "table", strconv.FormatUint(uint64(x.mark), 10), "metric", "10", "proto", kernelProtocol)
			if err = run(args...); err != nil {
				unavailable()
				break
			}
		}
	}
	// Only peer routes belong in main; exit defaults never do.
	desired := map[string]bool{}
	for _, ip := range p.peers {
		desired[ip] = true
		fam := "-4"
		if strings.Contains(ip, ":") {
			fam = "-6"
		}
		if err = run(fam, "route", "replace", ip, "dev", "wgtb0", "proto", kernelProtocol); err != nil {
			return err
		}
	}
	for _, fam := range []string{"-4", "-6"} {
		b, e := kernelRun("", "ip", fam, "-j", "route", "show", "table", "main", "proto", kernelProtocol, "dev", "wgtb0")
		if e != nil {
			return e
		}
		var routes []struct{ Dst string }
		if e = json.Unmarshal(b, &routes); e != nil {
			return e
		}
		for _, r := range routes {
			dst := r.Dst
			if a, e := netip.ParseAddr(dst); e == nil {
				dst = netip.PrefixFrom(a, a.BitLen()).String()
			}
			if !desired[dst] {
				if e = run(fam, "route", "del", r.Dst, "dev", "wgtb0", "proto", kernelProtocol); e != nil {
					return e
				}
			}
		}
	}
	if err = kernelFirewall(p.nft); err != nil {
		return err
	}
	return kernelCleanup(p)
}

func kernelEnsureRule(fam string, mark uint32, table string) error {
	for _, terminal := range []bool{true, false} {
		pref := "1000"
		action := []string{"lookup", table}
		if terminal {
			pref = "1001"
			action = []string{"prohibit"}
		}
		markText := strconv.FormatUint(uint64(mark), 10)
		selector := []string{fam, "rule", "show", "priority", pref, "fwmark", markText}
		b, e := kernelRun("", "ip", selector...)
		if e != nil {
			return e
		}
		expected := "lookup " + table
		if terminal {
			expected = "prohibit"
		}
		if strings.Contains(string(b), expected) {
			continue
		}
		args := []string{fam, "rule", "add", "priority", pref, "fwmark", markText, "protocol", kernelProtocol}
		args = append(args, action...)
		if _, e = kernelRun("", "ip", args...); e != nil {
			return e
		}
	}
	return nil
}

func kernelWireguard(dev, native string, addresses []string, mtu int) error {
	b, e := kernelRun("", "ip", "-d", "-j", "link", "show", "dev", dev)
	if e != nil {
		if _, e = kernelRun("", "ip", "link", "add", "dev", dev, "type", "wireguard"); e != nil {
			return e
		}
		if _, e = kernelRun("", "ip", "link", "set", "dev", dev, "alias", "wgtb:"+dev); e != nil {
			return e
		}
	} else {
		var links []struct {
			Alias    string `json:"ifalias"`
			Linkinfo struct {
				Kind string `json:"info_kind"`
			} `json:"linkinfo"`
		}
		if e = json.Unmarshal(b, &links); e != nil {
			return e
		}
		if len(links) != 1 || links[0].Linkinfo.Kind != "wireguard" {
			return fmt.Errorf("%s is not WireGuard", dev)
		}
		if links[0].Alias != "wgtb:"+dev {
			return fmt.Errorf("refusing unowned interface %s", dev)
		}
	}
	if _, e = kernelRun(native, "wg", "syncconf", dev, "/dev/stdin"); e != nil {
		return e
	}
	if mtu <= 0 {
		mtu = 1420
	}
	if _, e = kernelRun("", "ip", "link", "set", "dev", dev, "alias", "wgtb:"+dev, "mtu", strconv.Itoa(mtu), "up"); e != nil {
		return e
	}
	b, e = kernelRun("", "ip", "-j", "address", "show", "dev", dev)
	if e != nil {
		return e
	}
	var links []struct {
		Info []struct {
			Local, Scope string
			Prefixlen    int
		} `json:"addr_info"`
	}
	if e = json.Unmarshal(b, &links); e != nil {
		return e
	}
	wanted := map[string]bool{}
	for _, s := range addresses {
		p, e := netip.ParsePrefix(s)
		if e != nil {
			return e
		}
		wanted[p.String()] = true
	}
	for _, l := range links {
		for _, a := range l.Info {
			s := fmt.Sprintf("%s/%d", a.Local, a.Prefixlen)
			if a.Scope == "link" {
				continue
			}
			if wanted[s] {
				delete(wanted, s)
			} else {
				if _, e = kernelRun("", "ip", "address", "del", s, "dev", dev); e != nil {
					return e
				}
			}
		}
	}
	for s := range wanted {
		if _, e = kernelRun("", "ip", "address", "add", s, "dev", dev, "noprefixroute"); e != nil {
			return e
		}
	}
	return nil
}

func kernelCleanup(p kernelPlan) error {
	keep := map[string]bool{"wgtb0": true}
	marks := map[uint32]bool{kernelDirect: true}
	for _, x := range p.exits {
		marks[x.mark] = true
		if x.enabled && x.tunnel != nil {
			keep[x.dev] = true
		}
	}
	b, e := kernelRun("", "ip", "-j", "link", "show")
	if e != nil {
		return e
	}
	var links []struct{ Ifname, Ifalias string }
	if e = json.Unmarshal(b, &links); e != nil {
		return e
	}
	for _, l := range links {
		if !keep[l.Ifname] && strings.HasPrefix(l.Ifname, "wo") && kernelID.MatchString(strings.TrimPrefix(l.Ifname, "wo")) && l.Ifalias == "wgtb:"+l.Ifname {
			if _, e = kernelRun("", "ip", "link", "del", "dev", l.Ifname); e != nil {
				return e
			}
		}
	}
	// Remove disabled default routes, including provisioned exits which remain up.
	for _, x := range p.exits {
		if x.enabled {
			continue
		}
		for _, fam := range []string{"-4", "-6"} {
			table := strconv.FormatUint(uint64(x.mark), 10)
			b, e = kernelRun("", "ip", fam, "route", "show", "table", table, "metric", "10")
			if e != nil {
				return e
			}
			if strings.TrimSpace(string(b)) != "" {
				if _, e = kernelRun("", "ip", fam, "route", "del", "default", "table", table, "metric", "10"); e != nil {
					return e
				}
			}
		}
	}
	// Stale policy entries are harmless fail-closed reservations. Keep them to avoid
	// tearing down routing for in-flight flows; their tables never fall through.
	return nil
}
