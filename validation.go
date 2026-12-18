package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type Tunnel struct {
	Addresses  []string
	Native     string
	MTU        int
	AllowedIPs string
	Endpoint   string
	DNS        string
}

func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

func newKey() string {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes())
}

func key(s string) (*ecdh.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 || len(s) != 44 || string(b) == string(make([]byte, 32)) {
		return nil, errors.New("invalid WireGuard private key")
	}
	return ecdh.X25519().NewPrivateKey(b)
}

func public(private string) string {
	k, err := key(private)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func id() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func port(n int) bool         { return n >= 1 && n <= 65535 }
func optionalPort(n int) bool { return n == 0 || port(n) }

// Extra listeners are literal local sockets, never DNS names or wildcard ports.
func udpListeners(s Settings) ([]netip.AddrPort, error) {
	var result []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	for _, v := range split(s.UDPListeners) {
		ap, e := netip.ParseAddrPort(v)
		if e != nil || ap.Port() == 0 || !ap.Addr().IsGlobalUnicast() || ap.Addr().Is4In6() || ap.Addr().Zone() != "" || int(ap.Port()) == s.Port || !port(s.Port) || seen[ap] {
			return nil, fmt.Errorf("invalid or duplicate extra WireGuard UDP listener %q; use a local IP:port distinct from the main port", v)
		}
		seen[ap] = true
		result = append(result, ap)
	}
	return result, nil
}

func hostPort(s string) error {
	h, p, err := net.SplitHostPort(s)
	if err != nil || h == "" {
		return fmt.Errorf("invalid host:port %q", s)
	}
	n, err := strconv.Atoi(p)
	if err != nil || !port(n) {
		return fmt.Errorf("invalid port in %q", s)
	}
	if strings.ContainsAny(h, " \t\r\n/%\\") || strings.Contains(h, "[") || strings.Contains(h, "]") {
		return fmt.Errorf("unsafe host %q", h)
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Zone() != "" || a.IsUnspecified() {
			return fmt.Errorf("unsafe host %q", h)
		}
		return nil
	}
	if len(h) > 253 || strings.HasSuffix(h, ".") || strings.Contains(h, ":") {
		return fmt.Errorf("invalid hostname %q", h)
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname %q", h)
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return fmt.Errorf("invalid hostname %q", h)
			}
		}
	}
	return nil
}

func profileEndpoint(raw string, fallback int) (string, error) {
	if err := hostPort(raw); err == nil {
		return raw, nil
	}
	if !port(fallback) {
		return "", fmt.Errorf("endpoint %q has no valid port", raw)
	}
	h := raw
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	e := net.JoinHostPort(h, strconv.Itoa(fallback))
	if err := hostPort(e); err != nil {
		return "", err
	}
	return e, nil
}

func cidr(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" || p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("invalid or noncanonical CIDR %q", s)
	}
	return p, nil
}

func interfaceCIDR(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid interface address %q", s)
	}
	return p, nil
}

func cidrs(s string, allowGeo bool) error {
	for _, token := range split(s) {
		if allowGeo && geoCode(token) {
			continue
		}
		if _, err := cidr(token); err != nil {
			return err
		}
	}
	return nil
}

func dns(s string) error {
	for _, v := range split(s) {
		a, err := netip.ParseAddr(v)
		if err != nil || a.Zone() != "" || a.IsUnspecified() {
			return fmt.Errorf("invalid DNS address %q", v)
		}
	}
	return nil
}

func overlaps(a, b netip.Prefix) bool {
	return a.Addr().Is4() == b.Addr().Is4() && (a.Contains(b.Addr()) || b.Contains(a.Addr()))
}

// allocate samples a free subnet without enumerating potentially enormous IPv6 pools.
func allocate(pools, occupied []netip.Prefix, bits int, v4 bool) (netip.Prefix, error) {
	for _, pool := range pools {
		if pool.Addr().Is4() != v4 || pool.Bits() > bits {
			continue
		}
		n := bits - pool.Bits()
		count := new(big.Int).Lsh(big.NewInt(1), uint(n))
		start, err := rand.Int(rand.Reader, count)
		if err != nil {
			return netip.Prefix{}, err
		}
		// Walk from a random position, jumping over occupied ranges. The
		// number of iterations is bounded by occupied prefixes, not pool size.
		for scanned, index := big.NewInt(0), new(big.Int).Set(start); scanned.Cmp(count) < 0; {
			width := 16
			if v4 {
				width = 4
			}
			base := pool.Addr().As16()
			if v4 {
				a := pool.Addr().As4()
				copy(base[12:], a[:])
			}
			value := new(big.Int).SetBytes(base[16-width:])
			value.Add(value, new(big.Int).Lsh(index, uint(width*8-bits)))
			bytes := value.FillBytes(make([]byte, width))
			var addr netip.Addr
			if v4 {
				var a [4]byte
				copy(a[:], bytes)
				addr = netip.AddrFrom4(a)
			} else {
				var a [16]byte
				copy(a[:], bytes)
				addr = netip.AddrFrom16(a)
			}
			candidate := netip.PrefixFrom(addr, bits)
			var jump *big.Int
			for _, used := range occupied {
				if !overlaps(candidate, used) {
					continue
				}
				step := big.NewInt(1)
				if used.Bits() < bits && used.Contains(candidate.Addr()) {
					step.Lsh(step, uint(bits-used.Bits()))
				}
				end := new(big.Int).Add(new(big.Int).Div(new(big.Int).Set(index), step), big.NewInt(1))
				end.Mul(end, step)
				if jump == nil || end.Cmp(jump) > 0 {
					jump = end
				}
			}
			if jump == nil {
				return candidate, nil
			}
			step := new(big.Int).Sub(jump, index)
			if step.Cmp(count) > 0 {
				step.Set(count)
			}
			scanned.Add(scanned, step)
			index.Mod(jump, count)
		}
	}
	return netip.Prefix{}, errors.New("address pool exhausted or no matching prefix")
}

func inboundAddress(s string, v4 bool, pools []netip.Prefix, occupied *[]netip.Prefix) (string, error) {
	if s == "" {
		return "", nil
	}
	if s == "auto" || strings.HasPrefix(s, "auto/") {
		bits := 56
		if v4 {
			bits = 32
		}
		if s != "auto" {
			var err error
			bits, err = strconv.Atoi(strings.TrimPrefix(s, "auto/"))
			max := 128
			if v4 {
				max = 32
			}
			if err != nil || bits < 0 || bits > max {
				return "", fmt.Errorf("invalid auto prefix %q", s)
			}
		}
		p, err := allocate(pools, *occupied, bits, v4)
		if err != nil {
			return "", err
		}
		*occupied = append(*occupied, p)
		return p.String(), nil
	}
	p, err := cidr(s)
	if err != nil {
		return "", err
	}
	if p.Addr().Is4() != v4 {
		return "", fmt.Errorf("wrong address family %q", s)
	}
	for _, used := range *occupied {
		if overlaps(p, used) {
			return "", fmt.Errorf("overlapping inbound address %q", s)
		}
	}
	*occupied = append(*occupied, p)
	return p.String(), nil
}

func prepare(c *Config, old Config) error {
	if c == nil {
		return errors.New("nil config")
	}
	s := c.Settings
	if s.PrivateKey == "" {
		s.PrivateKey = old.Settings.PrivateKey
		if s.PrivateKey == "" {
			s.PrivateKey = newKey()
		}
	}
	if public(s.PrivateKey) == "" {
		return errors.New("invalid server private key")
	}
	if s.Listen != "" {
		if addr, e := netip.ParseAddrPort(s.Listen); e == nil && addr.Addr().IsUnspecified() && addr.Port() > 0 {
			// Wildcards are meaningful for the panel listener only.
		} else if err := hostPort(s.Listen); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	if s.Endpoint != "" {
		if _, err := profileEndpoint(s.Endpoint, s.Port); err != nil {
			return fmt.Errorf("endpoint: %w", err)
		}
	}
	if !optionalPort(s.Port) || s.MTU < 0 || s.Keepalive < 0 || s.Keepalive > 65535 || s.OutMTU < 0 || s.OutKeepalive < 0 || s.OutKeepalive > 65535 {
		return errors.New("invalid settings port, MTU or keepalive")
	}
	if err := dns(s.DNS); err != nil {
		return err
	}
	if err := dns(s.OutDNS); err != nil {
		return err
	}
	c.Settings = s
	if _, err := udpListeners(s); err != nil {
		return err
	}
	seen := map[string]bool{}
	add := func(v *string) error {
		if *v == "" {
			for {
				*v = id()
				if !seen[*v] {
					break
				}
			}
		}
		if seen[*v] {
			return fmt.Errorf("duplicate ID %q", *v)
		}
		if len(*v) != 12 || strings.Trim(*v, "0123456789abcdef") != "" {
			return fmt.Errorf("invalid ID %q", *v)
		}
		seen[*v] = true
		return nil
	}
	for j := range c.Prefixes {
		if err := add(&c.Prefixes[j].ID); err != nil {
			return err
		}
	}
	for j := range c.Inbounds {
		if err := add(&c.Inbounds[j].ID); err != nil {
			return err
		}
	}
	for j := range c.Outbounds {
		if err := add(&c.Outbounds[j].ID); err != nil {
			return err
		}
	}
	for j := range c.Sets {
		if err := add(&c.Sets[j].ID); err != nil {
			return err
		}
	}
	for j := range c.Rules {
		if err := add(&c.Rules[j].ID); err != nil {
			return err
		}
	}
	var pools []netip.Prefix
	for j := range c.Prefixes {
		p := &c.Prefixes[j]
		n, err := cidr(p.CIDR)
		if err != nil {
			return fmt.Errorf("prefix %s: %w", p.ID, err)
		}
		if n.Bits() == 0 || !n.Addr().IsGlobalUnicast() || n.Addr().Is4In6() {
			return fmt.Errorf("invalid unicast pool %s", p.CIDR)
		}
		for _, prev := range pools {
			if overlaps(n, prev) {
				return fmt.Errorf("overlapping prefix %s", p.ID)
			}
		}
		pools = append(pools, n)
		p.CIDR = n.String()
	}
	keys := map[string]string{}
	for _, i := range old.Inbounds {
		if i.ID != "" {
			keys[i.ID] = i.PrivateKey
		}
	}
	var occupied []netip.Prefix
	// Reserve manual assignments first so auto allocation cannot take them.
	for j := range c.Inbounds {
		i := &c.Inbounds[j]
		for family, value := range map[bool]string{true: i.IPv4, false: i.IPv6} {
			if value == "" || value == "auto" || strings.HasPrefix(value, "auto/") {
				continue
			}
			v, err := inboundAddress(value, family, pools, &occupied)
			if err != nil {
				return fmt.Errorf("inbound %s: %w", i.ID, err)
			}
			p, _ := cidr(v)
			within := false
			for _, pool := range pools {
				if pool.Addr().Is4() == family && pool.Bits() <= p.Bits() && pool.Contains(p.Addr()) {
					within = true
					break
				}
			}
			if !within {
				return fmt.Errorf("inbound %s: address outside configured prefixes", i.ID)
			}
			if family {
				i.IPv4 = v
			} else {
				i.IPv6 = v
			}
		}
	}
	inboundIDs, outboundIDs, setIDs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	seenKey := map[string]bool{public(s.PrivateKey): true}
	for j := range c.Inbounds {
		i := &c.Inbounds[j]
		inboundIDs[i.ID] = true
		if i.PrivateKey == "" {
			i.PrivateKey = keys[i.ID]
			if i.PrivateKey == "" {
				i.PrivateKey = newKey()
			}
		}
		if i.IPv4 == "" && i.IPv6 == "" {
			return fmt.Errorf("inbound %s: select at least one address family", i.ID)
		}
		if seenKey[public(i.PrivateKey)] {
			return fmt.Errorf("inbound %s: duplicate key", i.ID)
		}
		seenKey[public(i.PrivateKey)] = true
		if public(i.PrivateKey) == "" {
			return fmt.Errorf("inbound %s: invalid private key", i.ID)
		}
		for _, entry := range []struct {
			value *string
			v4    bool
		}{{&i.IPv4, true}, {&i.IPv6, false}} {
			if *entry.value == "" || (*entry.value != "auto" && !strings.HasPrefix(*entry.value, "auto/")) {
				continue
			}
			v, err := inboundAddress(*entry.value, entry.v4, pools, &occupied)
			if err != nil {
				return fmt.Errorf("inbound %s: %w", i.ID, err)
			}
			*entry.value = v
		}
		if i.MTU < 0 || i.Keepalive < 0 || i.Keepalive > 65535 || math.IsNaN(i.QuotaGB) || math.IsInf(i.QuotaGB, 0) || i.QuotaGB < 0 {
			return fmt.Errorf("inbound %s: invalid numeric override", i.ID)
		}
		if err := dns(i.DNS); err != nil {
			return fmt.Errorf("inbound %s: %w", i.ID, err)
		}
		if err := cidrs(i.AllowedIPs, false); err != nil {
			return fmt.Errorf("inbound %s: %w", i.ID, err)
		}
		if i.Expires != "" {
			d, err := time.Parse("2006-01-02", i.Expires)
			if err != nil || d.Format("2006-01-02") != i.Expires {
				return fmt.Errorf("inbound %s: invalid expiry", i.ID)
			}
		}
	}
	usedSlots := map[string]bool{}
	for _, o := range c.Outbounds {
		outboundIDs[o.ID] = true
		if (o.Config == "") == (o.ExitNode == "") {
			return fmt.Errorf("outbound %s: specify exactly one of config or exit node", o.ID)
		}
		if o.Config != "" {
			if _, err := parseWG(o.Config, s); err != nil {
				return fmt.Errorf("outbound %s: %w", o.ID, err)
			}
		}
		if o.ExitNode != "" && !exitNamePattern.MatchString(o.ExitNode) {
			return fmt.Errorf("outbound %s: invalid exit node", o.ID)
		}
		if o.ExitSlot != "" && (o.ExitNode == "" || !exitNamePattern.MatchString(o.ExitSlot)) {
			return errors.New("Invalid Tailscale daemon")
		}
		if o.Enabled && o.ExitNode != "" {
			if usedSlots[o.slot()] {
				return fmt.Errorf("Only one enabled exit per isolated daemon (%s). Edit the existing outbound or disable it first.", o.slot())
			}
			usedSlots[o.slot()] = true
		}
	}
	for j := range c.Sets {
		set := &c.Sets[j]
		setIDs[set.ID] = true
		if len(split(set.CIDRs))+len(split(set.Categories)) == 0 {
			return errors.New("IP sets must contain at least one destination")
		}
		if err := cidrs(set.CIDRs, false); err != nil {
			return fmt.Errorf("set %s: %w", set.ID, err)
		}
		var ranges []string
		for _, token := range split(set.CIDRs) {
			p, _ := cidr(token)
			ranges = append(ranges, p.String())
		}
		set.CIDRs = strings.Join(ranges, ", ")
		for _, cat := range split(set.Categories) {
			if !geoCode(cat) {
				return fmt.Errorf("set %s: invalid category %q", set.ID, cat)
			}
		}
	}
	for j := range c.Rules {
		r := &c.Rules[j]
		if err := cidrs(r.Destinations, true); err != nil {
			return fmt.Errorf("rule %s: %w", r.ID, err)
		}
		var destinations []string
		for _, token := range split(r.Destinations) {
			if geoCode(token) {
				destinations = append(destinations, token)
			} else {
				p, _ := cidr(token)
				destinations = append(destinations, p.String())
			}
		}
		r.Destinations = strings.Join(destinations, ", ")
		if r.Action != "direct" && r.Action != "block" && !outboundIDs[r.Action] {
			return fmt.Errorf("rule %s: invalid action %q", r.ID, r.Action)
		}
		for _, v := range r.Inbounds {
			if !inboundIDs[v] {
				return fmt.Errorf("rule %s: unknown inbound %q", r.ID, v)
			}
		}
		for _, v := range r.Sets {
			if !setIDs[v] {
				return fmt.Errorf("rule %s: unknown set %q", r.ID, v)
			}
		}
	}
	return nil
}

func geoCode(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	for _, r := range s {
		if (r < 'A' || r > 'Z') && r != '-' && r != '_' && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func client(c Config, i Inbound) string {
	addr := []string{}
	for _, s := range []string{i.IPv4, i.IPv6} {
		if p, err := cidr(s); err == nil {
			a := p.Addr()
			if p.Bits() < a.BitLen() {
				a = a.Next()
			}
			addr = append(addr, netip.PrefixFrom(a, a.BitLen()).String())
		}
	}
	mtu := i.MTU
	if mtu == 0 {
		mtu = c.Settings.MTU
	}
	ka := i.Keepalive
	if ka == 0 {
		ka = c.Settings.Keepalive
	}
	d := i.DNS
	if d == "" {
		d = c.Settings.DNS
	}
	if i.IPv4 == "" || i.IPv6 == "" {
		var v []string
		for _, ip := range split(d) {
			if a, err := netip.ParseAddr(ip); err == nil && a.Is6() == (i.IPv4 == "") {
				v = append(v, ip)
			}
		}
		d = strings.Join(v, ", ")
	}
	allowed := i.AllowedIPs
	if allowed == "" {
		if i.IPv4 == "" {
			allowed = "::/0"
		} else if i.IPv6 == "" {
			allowed = "0.0.0.0/0"
		} else {
			allowed = "0.0.0.0/0, ::/0"
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", i.PrivateKey)
	if len(addr) != 0 {
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(addr, ", "))
	}
	if d != "" {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(split(d), ", "))
	}
	if mtu != 0 {
		fmt.Fprintf(&b, "MTU = %d\n", mtu)
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", public(c.Settings.PrivateKey), strings.Join(split(allowed), ", "))
	if c.Settings.Endpoint != "" {
		e, err := profileEndpoint(c.Settings.Endpoint, c.Settings.Port)
		if err == nil {
			fmt.Fprintf(&b, "Endpoint = %s\n", e)
		}
	}
	if ka != 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", ka)
	}
	return b.String()
}

// parseWG accepts only a single-peer, declarative wg-quick configuration.
func parseWG(raw string, s Settings) (Tunnel, error) {
	var t Tunnel
	section := ""
	fields := map[string]map[string]string{"interface": {}, "peer": {}}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			switch strings.ToLower(line) {
			case "[interface]":
				if section != "" {
					return t, errors.New("duplicate interface")
				}
				section = "interface"
			case "[peer]":
				if section != "interface" {
					return t, errors.New("expected one interface and one peer")
				}
				section = "peer"
			default:
				return t, fmt.Errorf("unsupported section %q", line)
			}
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 || section == "" {
			return t, errors.New("invalid WireGuard assignment")
		}
		name, value := strings.ToLower(strings.TrimSpace(parts[0])), strings.TrimSpace(parts[1])
		allowed := map[string]bool{}
		if section == "interface" {
			for _, k := range []string{"privatekey", "address", "dns", "mtu", "listenport"} {
				allowed[k] = true
			}
		} else {
			for _, k := range []string{"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"} {
				allowed[k] = true
			}
		}
		if !allowed[name] || fields[section][name] != "" || value == "" {
			return t, fmt.Errorf("unsupported, duplicate or empty WireGuard field %q", name)
		}
		fields[section][name] = value
	}
	a, p := fields["interface"], fields["peer"]
	if section != "peer" || public(a["privatekey"]) == "" {
		return t, errors.New("missing peer or invalid private key")
	}
	pk, err := base64.StdEncoding.DecodeString(p["publickey"])
	if err != nil || len(pk) != 32 {
		return t, errors.New("invalid peer public key")
	}
	if p["presharedkey"] != "" {
		k, err := base64.StdEncoding.DecodeString(p["presharedkey"])
		if err != nil || len(k) != 32 {
			return t, errors.New("invalid preshared key")
		}
	}
	if a["address"] == "" || p["allowedips"] == "" || p["endpoint"] == "" {
		return t, errors.New("missing address, allowed IPs or endpoint")
	}
	for _, v := range split(a["address"]) {
		n, err := interfaceCIDR(v)
		if err != nil {
			return t, err
		}
		t.Addresses = append(t.Addresses, n.String())
	}
	if err := cidrs(p["allowedips"], false); err != nil {
		return t, err
	}
	t.AllowedIPs = strings.Join(split(p["allowedips"]), ", ")
	if err := dns(a["dns"]); err != nil {
		return t, err
	}
	t.DNS = a["dns"]
	if t.DNS == "" {
		t.DNS = s.OutDNS
	}
	if err := dns(t.DNS); err != nil {
		return t, err
	}
	if err := hostPort(p["endpoint"]); err != nil {
		return t, err
	}
	t.Endpoint = p["endpoint"]
	if a["mtu"] != "" {
		t.MTU, err = strconv.Atoi(a["mtu"])
		if err != nil || t.MTU < 1 {
			return t, errors.New("invalid MTU")
		}
	} else {
		t.MTU = s.OutMTU
	}
	if a["listenport"] != "" {
		n, err := strconv.Atoi(a["listenport"])
		if err != nil || !port(n) {
			return t, errors.New("invalid listen port")
		}
	}
	if p["persistentkeepalive"] != "" {
		n, err := strconv.Atoi(p["persistentkeepalive"])
		if err != nil || n < 0 || n > 65535 {
			return t, errors.New("invalid keepalive")
		}
	}
	h, pt, _ := net.SplitHostPort(t.Endpoint)
	if _, err := netip.ParseAddr(h); err != nil {
		resolver := t.DNS
		if resolver == "" {
			return t, errors.New("hostname endpoint requires configured outbound DNS")
		}
		server := split(resolver)[0]
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(server, "53"))
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		ips, err := r.LookupIPAddr(ctx, h+".")
		if err != nil || len(ips) == 0 {
			return t, fmt.Errorf("cannot resolve endpoint %q: %v", h, err)
		}
		h = ips[0].IP.String()
	}
	endpoint := net.JoinHostPort(h, pt)
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", a["privatekey"])
	if a["listenport"] != "" {
		fmt.Fprintf(&b, "ListenPort = %s\n", a["listenport"])
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\n", p["publickey"])
	if p["presharedkey"] != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", p["presharedkey"])
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\nEndpoint = %s\n", t.AllowedIPs, endpoint)
	if p["persistentkeepalive"] != "" {
		fmt.Fprintf(&b, "PersistentKeepalive = %s\n", p["persistentkeepalive"])
	} else if s.OutKeepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", s.OutKeepalive)
	}
	t.Native = b.String()
	return t, nil
}
