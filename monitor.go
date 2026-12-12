package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Reserve room for an IPv6 outer header, UDP and WireGuard transport data.
func underlayMTU() int {
	mtu := 1500
	for _, family := range []string{"-4", "-6"} {
		b, e := command("", "ip", family, "route", "show", "default")
		if e != nil {
			continue
		}
		f := strings.Fields(string(b))
		for i, v := range f {
			if v == "dev" && i+1 < len(f) {
				if nic, e := net.InterfaceByName(f[i+1]); e == nil {
					mtu = min(mtu, nic.MTU)
				}
				break
			}
		}
	}
	return max(1280, mtu-80)
}

func command(input, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	return cmd.Output()
}

type meter struct {
	Month                                   string
	RX, TX, BaseRX, BaseTX, Checks, Success int64
	Latency                                 float64
}

func delta(now, prev int64) int64 {
	if now < prev {
		return now
	}
	return now - prev
}
func (m *meter) record(month string, rx, tx int64) {
	if m.Month != "" && month != m.Month {
		m.RX = 0
		m.TX = 0
		m.Checks = 0
		m.Success = 0
	}
	m.Month = month
	m.RX += delta(rx, m.BaseRX)
	m.TX += delta(tx, m.BaseTX)
	m.BaseRX = rx
	m.BaseTX = tx
}
func suspendedReason(i Inbound, m meter, now time.Time) string {
	if !i.Enabled {
		return "Disabled"
	}
	if i.Expires != "" && now.UTC().Format("2006-01-02") >= i.Expires {
		return "Expired"
	}
	if i.QuotaGB > 0 && float64(m.RX+m.TX) >= i.QuotaGB*1e9 {
		return "Quota reached"
	}
	return ""
}
func (b *broker) sync() error {
	stopped := map[string]bool{}
	for _, i := range b.state.Config.Inbounds {
		stopped[i.ID] = suspendedReason(i, b.usage[i.ID], time.Now()) != ""
	}
	active := b.state.Config
	active.Settings.Listen = b.panelAddr
	err := apply(active, b.geo, stopped)
	if err != nil {
		if b.state.Error != err.Error() {
			log.Printf("Reconcile: %v", err)
		}
		b.state.Error = err.Error()
	} else {
		b.state.Error = ""
	}
	return err
}

type totals struct{ rx, tx, seen int64 }

func wgCounters() (map[string]totals, error) {
	out, err := command("", "wg", "show", "all", "dump")
	if err != nil {
		return nil, err
	}
	res := map[string]totals{}
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) != 9 {
			continue
		}
		var t totals
		t.seen, _ = strconv.ParseInt(f[5], 10, 64)
		t.rx, _ = strconv.ParseInt(f[6], 10, 64)
		t.tx, _ = strconv.ParseInt(f[7], 10, 64)
		key := f[0]
		if key == "wgtb0" {
			key = f[1]
		}
		res[key] = t
	}
	return res, nil
}
func (b *broker) sample() bool {
	now := time.Now().UTC()
	raw, err := wgCounters()
	if err != nil {
		log.Print("Read WireGuard: ", err)
		return true
	}
	changed, dirty := false, false
	record := func(id string, t totals) Stats {
		m := b.usage[id]
		prev := m
		m.record(now.Format("2006-01"), t.rx, t.tx)
		if m != prev {
			dirty = true
		}
		b.usage[id] = m
		st := b.state.Stats[id]
		st.RX = m.RX
		st.TX = m.TX
		st.LastSeen = t.seen
		st.Status = "Idle"
		if t.seen > 0 && now.Unix()-t.seen < 180 {
			st.Status = "Online"
		}
		st.Latency = m.Latency
		st.Uptime = 0
		if m.Checks > 0 {
			st.Uptime = 100 * float64(m.Success) / float64(m.Checks)
		}
		return st
	}
	for _, i := range b.state.Config.Inbounds {
		before := b.state.Stats[i.ID].Status
		st := record(i.ID, raw[public(i.PrivateKey)])
		if reason := suspendedReason(i, b.usage[i.ID], now); reason != "" {
			st.Status = reason
		}
		if st.Status != before {
			changed = true
		}
		b.state.Stats[i.ID] = st
	}
	for _, o := range b.state.Config.Outbounds {
		t := raw[outName(o.ID)]
		if o.ExitNode != "" {
			if o.Enabled {
				t.rx, t.tx = exitUsage(o.slot())
			} else {
				t.rx = b.usage[o.ID].BaseRX
				t.tx = b.usage[o.ID].BaseTX
			}
		}
		st := record(o.ID, t)
		if o.ExitNode != "" {
			st.Endpoint = o.ExitNode
			st.Status = b.state.ExitStatus[o.ExitNode]
			if st.Status == "" {
				st.Status = "Unavailable"
			}
			st.AllowedIPs = "0.0.0.0/0, ::/0"
			st.DNS = "Client DNS"
		}
		if !o.Enabled {
			st.Status = "Disabled"
		}
		b.state.Stats[o.ID] = st
	}
	if dirty {
		if e := writeJSON("usage.json", b.usage); e != nil {
			log.Print("Save usage: ", e)
		}
	}
	return changed
}
func (b *broker) diagnostics() {
	protocols, _ := command("", "birdc", "show", "protocols")
	var summary []string
	advertised := map[string]string{}
	for l := range strings.Lines(string(protocols)) {
		f := strings.Fields(l)
		if len(f) < 5 || f[1] != "BGP" {
			continue
		}
		summary = append(summary, strings.TrimSpace(l))
		if !strings.Contains(l, "Established") {
			continue
		}
		routes, err := command("", "birdc", "show", "route", "export", f[0])
		if err != nil {
			continue
		}
		for row := range strings.Lines(string(routes)) {
			fields := strings.Fields(row)
			if len(fields) > 0 {
				advertised[fields[0]] = f[0]
			}
		}
	}
	b.state.BGP = strings.Join(summary, "\n")
	if len(summary) == 0 {
		b.state.BGP = "No BIRD sessions detected"
	}
	for _, p := range b.state.Config.Prefixes {
		st := Stats{Status: "Export not confirmed"}
		if peer := advertised[p.CIDR]; peer != "" {
			st.Status = "Established · " + peer
		}
		prefix, _ := netip.ParsePrefix(p.CIDR)
		used := 0
		for _, i := range b.state.Config.Inbounds {
			for _, cidr := range []string{i.IPv4, i.IPv6} {
				if q, e := netip.ParsePrefix(cidr); e == nil && prefix.Contains(q.Addr()) {
					t := b.state.Stats[i.ID]
					used++
					st.RX += t.RX
					st.TX += t.TX
					if t.LastSeen > st.LastSeen {
						st.LastSeen = t.LastSeen
					}
				}
			}
		}
		st.Endpoint = fmt.Sprintf("%d inbounds", used)
		b.state.Stats[p.ID] = st
	}
	b.state.ExitNodes, b.state.ExitStatus, b.state.ExitSlots = exitNodes(b.state.Config.Outbounds)
	for _, o := range b.state.Config.Outbounds {
		if o.Enabled && o.ExitNode != "" {
			st := b.state.Stats[o.ID]
			st.Status = b.state.ExitStatus[o.ExitNode]
			if st.Status == "" {
				st.Status = "Unavailable"
			}
			b.state.Stats[o.ID] = st
		}
	}
	var info []string
	for _, j := range []string{"sshd", "wgtb"} {
		out, e := command("", "fail2ban-client", "status", j)
		if e != nil {
			info = append(info, j+": jail unavailable")
		} else {
			info = append(info, strings.TrimSpace(string(out)))
		}
	}
	if _, e := command("", "nft", "list", "chain", "inet", "wgtb", "classify"); e == nil {
		info = append(info, "nftables: inet wgtb active")
	} else {
		info = append(info, "nftables: table unavailable")
	}
	b.state.Firewall = strings.Join(info, "\n")
	for _, o := range b.state.Config.Outbounds {
		if o.ExitNode == "" {
			if t, e := parseWG(o.Config, b.state.Config.Settings); e == nil {
				st := b.state.Stats[o.ID]
				st.Endpoint = t.Endpoint
				st.AllowedIPs = t.AllowedIPs
				st.DNS = t.DNS
				b.state.Stats[o.ID] = st
			}
		}
	}
}
func (b *broker) probeAll() {
	b.Lock()
	list := b.state.Config.Outbounds
	b.Unlock()
	for _, o := range list {
		if o.Enabled {
			b.probe(o.ID)
		}
	}
}
func (b *broker) probe(id string) (Stats, error) {
	b.Lock()
	c := b.state.Config
	b.Unlock()
	for _, o := range c.Outbounds {
		if o.ID != id || !o.Enabled {
			continue
		}
		dev := outName(id)
		target := "1.1.1.1"
		var err error
		if o.ExitNode != "" {
			dev, err = exitDevice(o)
		} else {
			var t Tunnel
			t, err = parseWG(o.Config, c.Settings)
			if err == nil {
				target = ""
				for _, s := range split(t.AllowedIPs) {
					p, _ := netip.ParsePrefix(s)
					for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
						if p.Contains(netip.MustParseAddr(ip)) {
							target = ip
							break
						}
					}
					if target != "" {
						break
					}
				}
				if target == "" {
					return Stats{}, errors.New("No probe target within AllowedIPs")
				}
			}
		}
		var ms float64
		if err == nil {
			out, e := command("", "ping", "-n", "-m", strconv.FormatUint(uint64(kernelMark(id)), 10), "-I", dev, "-c1", "-W2", target)
			if e == nil {
				_, tail, _ := strings.Cut(string(out), "time=")
				fmt.Sscan(tail, &ms)
			}
		}
		b.Lock()
		defer b.Unlock()
		m := b.usage[id]
		m.Checks++
		if ms > 0 {
			m.Success++
		}
		m.Latency = ms
		b.usage[id] = m
		st := b.state.Stats[id]
		st.Latency = ms
		st.Uptime = 100 * float64(m.Success) / float64(m.Checks)
		b.state.Stats[id] = st
		if e := writeJSON("usage.json", b.usage); e != nil {
			return st, e
		}
		return st, nil
	}
	return Stats{}, errors.New("Enable the outbound before checking it")
}
