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
	Interface string `json:"interface"`
	Namespace string `json:"namespace"`
	HostIP    string `json:"host_ip"`
	PeerIP    string `json:"peer_ip"`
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
	host, hostErr := netip.ParseAddr(reg.HostIP)
	peer, peerErr := netip.ParseAddr(reg.PeerIP)
	if reg.Interface != iface || reg.Namespace != ns || hostErr != nil || peerErr != nil || !host.Is4() || !peer.Is4() || host == peer || netip.PrefixFrom(host, 30).Masked() != netip.PrefixFrom(peer, 30).Masked() {
		return reg, errors.New("exit registration mismatch")
	}
	return reg, nil
}

// exitDevice returns the host-side veth only while its dedicated daemon and
// selected exit node are online. Never fall back to the host's Tailscale device.
func exitDevice(name string) (string, error) {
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
	var status struct {
		BackendState   string
		TUN            bool
		ExitNodeStatus *struct{ Online bool }
	}
	if err := json.Unmarshal(output, &status); err != nil {
		return "", err
	}
	if status.BackendState != "Running" || !status.TUN || status.ExitNodeStatus == nil || !status.ExitNodeStatus.Online {
		return "", errors.New("exit node is not online in isolated daemon")
	}
	return reg.Interface, nil
}

// exitNodes lists configured exits; exitDevice must still be checked before use.
func exitNodes() []string {
	entries, err := os.ReadDir(exitConfigDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".json")
		if _, err := exitRegistrationFor(name); err == nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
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
