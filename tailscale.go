package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

const exitConfigDir = "/etc/wireguard-tunnelbroker/exits"
const exitRuntimeDir = "/run/wireguard-tunnelbroker/exits"

var exitNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

type exitRegistration struct {
	Target    string `json:"target"`
	Interface string `json:"interface"`
	Namespace string `json:"namespace"`
	HostIP    string `json:"host_ip"`
	PeerIP    string `json:"peer_ip"`
}

type tailPeer struct {
	DNSName, ID            string
	TailscaleIPs           []string
	Online, ExitNodeOption bool
}
type tailStatus struct {
	BackendState   string
	TUN            bool
	Peer           map[string]tailPeer
	ExitNodeStatus *struct {
		ID     string
		Online bool
	}
}

// Use MagicDNS labels, not operating-system hostnames (often identical on VPS images).
func advertisedExits(raw []byte) map[string]string {
	result := map[string]string{}
	var status tailStatus
	if json.Unmarshal(raw, &status) != nil || status.BackendState != "Running" {
		return result
	}
	for _, peer := range status.Peer {
		name, _, _ := strings.Cut(strings.ToLower(peer.DNSName), ".")
		if !peer.ExitNodeOption || !exitNamePattern.MatchString(name) {
			continue
		}
		result[name] = "Needs setup"
		if !peer.Online {
			result[name] = "Offline"
		}
	}
	return result
}

func selectedExit(raw []byte, target string) error {
	var status tailStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		return err
	}
	if status.BackendState == "NeedsLogin" || status.BackendState == "NeedsMachineAuth" {
		return errors.New("Authorization required")
	}
	if status.BackendState != "Running" || !status.TUN || status.ExitNodeStatus == nil || !status.ExitNodeStatus.Online {
		return errors.New("Exit unavailable")
	}
	if target == "" {
		return errors.New("Missing exit target")
	}
	for _, peer := range status.Peer {
		if peer.ID == "" || peer.ID != status.ExitNodeStatus.ID || !peer.ExitNodeOption || !peer.Online {
			continue
		}
		dns := strings.TrimSuffix(peer.DNSName, ".")
		label, _, _ := strings.Cut(dns, ".")
		if strings.EqualFold(dns, target) || strings.EqualFold(label, target) {
			return nil
		}
		for _, ip := range peer.TailscaleIPs {
			if ip == target {
				return nil
			}
		}
	}
	return errors.New("Wrong exit selected")
}

func exitNames(name string) (string, string, error) {
	if !exitNamePattern.MatchString(name) {
		return "", "", fmt.Errorf("invalid exit name %q", name)
	}
	sum := sha256.Sum256([]byte(name))
	id := hex.EncodeToString(sum[:5])
	return "tb" + id, "tbex-" + id, nil
}

func exitRegistrationFor(name string) (exitRegistration, error) {
	iface, ns, err := exitNames(name)
	if err != nil {
		return exitRegistration{}, err
	}
	path := filepath.Join(exitConfigDir, name+".json")
	info, err := os.Lstat(path)
	if err != nil {
		return exitRegistration{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return exitRegistration{}, errors.New("exit registration must be a root-owned, non-writable regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return exitRegistration{}, err
	}
	var reg exitRegistration
	if err := json.Unmarshal(data, &reg); err != nil {
		return reg, err
	}
	// Older provisioners stored the target only in the companion environment file.
	if reg.Target == "" {
		data, _ := os.ReadFile(filepath.Join(exitConfigDir, name+".env"))
		for line := range strings.Lines(string(data)) {
			if v, ok := strings.CutPrefix(line, "exit_node="); ok {
				reg.Target = strings.TrimSpace(v)
			}
		}
	}
	host, hostErr := netip.ParseAddr(reg.HostIP)
	peer, peerErr := netip.ParseAddr(reg.PeerIP)
	if reg.Interface != iface || reg.Namespace != ns || hostErr != nil || peerErr != nil || !host.Is4() || !peer.Is4() || host == peer || netip.PrefixFrom(host, 30).Masked() != netip.PrefixFrom(peer, 30).Masked() {
		return reg, errors.New("exit registration mismatch")
	}
	return reg, nil
}

// exitDevice returns the host-side veth only while its dedicated daemon and
// selected exit node are online. Never fall back to the host's Tailscale device.
func (o Outbound) slot() string {
	if o.ExitSlot != "" {
		return o.ExitSlot
	}
	return o.ExitNode
}

func exitDevice(o Outbound) (string, error) {
	name := o.slot()
	reg, err := exitRegistrationFor(name)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join("/run/netns", reg.Namespace)); err != nil {
		return "", fmt.Errorf("exit namespace unavailable: %w", err)
	}
	iface, err := net.InterfaceByName(reg.Interface)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return "", fmt.Errorf("exit interface %s is down or missing", reg.Interface)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return "", err
	}
	found := false
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.Equal(net.ParseIP(reg.HostIP)) {
			found = true
		}
	}
	if !found {
		return "", errors.New("exit interface address mismatch")
	}
	link, err := command("", "ip", "-d", "-j", "link", "show", "dev", reg.Interface)
	if err != nil || !strings.Contains(string(link), `"info_kind":"veth"`) {
		return "", errors.New("exit interface is not a veth")
	}
	socket := filepath.Join(exitRuntimeDir, name, "tailscaled.sock")
	output, err := command("", "tailscale", "--socket="+socket, "status", "--json")
	if err != nil {
		return "", fmt.Errorf("exit daemon unavailable: %w", err)
	}
	target := reg.Target
	if o.ExitSlot != "" {
		target = o.ExitNode
	}
	if err := selectedExit(output, target); err != nil {
		return "", err
	}
	return reg.Interface, nil
}

// A switch is only attempted after the kernel has blocked all traffic to this slot.
// Resolve against the dedicated daemon and pass only a verified numeric peer IP.
func switchExit(o Outbound) bool {
	if _, e := exitRegistrationFor(o.ExitSlot); e != nil {
		return false
	}
	socket := "--socket=" + filepath.Join(exitRuntimeDir, o.ExitSlot, "tailscaled.sock")
	data, err := command("", "tailscale", socket, "status", "--json")
	if err != nil {
		return false
	}
	ip := exitTarget(data, o.ExitNode)
	if ip == "" {
		return false
	}
	_, err = command("", "tailscale", socket, "set", "--exit-node="+ip)
	return err == nil
}

func exitTarget(raw []byte, name string) string {
	var s tailStatus
	if json.Unmarshal(raw, &s) != nil || s.BackendState != "Running" || !s.TUN {
		return ""
	}
	var found string
	for _, p := range s.Peer {
		label, _, _ := strings.Cut(strings.ToLower(p.DNSName), ".")
		if !p.ExitNodeOption || !p.Online || label != name {
			continue
		}
		if found != "" {
			return ""
		}
		for _, v := range p.TailscaleIPs {
			if ip, e := netip.ParseAddr(v); e == nil && ip.Is4() {
				found = ip.String()
				break
			}
		}
	}
	return found
}

func exitNodes(outbounds []Outbound) ([]string, map[string]string, []string) {
	data, _ := command("", "tailscale", "status", "--json")
	states := advertisedExits(data)
	var slots []string
	entries, _ := os.ReadDir(exitConfigDir)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".json")
		if !exitNamePattern.MatchString(name) {
			continue
		}
		if _, e := exitRegistrationFor(name); e != nil {
			continue
		}
		slots = append(slots, name)
		if _, exists := states[name]; !exists {
			states[name] = "Registered"
		}
	}
	if len(slots) > 0 {
		for name, s := range states {
			if s == "Needs setup" {
				states[name] = "Available"
			}
		}
	}
	for _, o := range outbounds {
		if o.Enabled && o.ExitNode != "" {
			states[o.ExitNode] = "Ready"
			if _, e := exitDevice(o); e != nil {
				states[o.ExitNode] = e.Error()
			}
		}
	}
	var names []string
	for name := range states {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, states, slots
}

// exitUsage reports host-veth byte counters: RX is traffic returned to the
// broker and TX is traffic sent towards the exit (since interface creation).
func exitUsage(name string) (rx, tx int64) {
	reg, err := exitRegistrationFor(name)
	if err != nil {
		return 0, 0
	}
	read := func(counter string) int64 {
		data, err := os.ReadFile(filepath.Join("/sys/class/net", reg.Interface, "statistics", counter))
		if err != nil {
			return 0
		}
		var n int64
		fmt.Sscan(string(data), &n)
		return n
	}
	return read("rx_bytes"), read("tx_bytes")
}
