# Optional isolated Tailscale exits

WGTB discovers advertised exits from the host's `tailscale status --json`. The
host daemon is read only. Each **simultaneous** Tailscale outbound needs an
isolated `tailscaled` instance (a slot) and a Linux namespace. One authorized
slot can switch among many exits. Its machine name stays the same when the exit
changes. Root owns registrations in `/etc/wireguard-tunnelbroker/exits/`.

## Select or change an exit

1. Open **Outbounds**. Edit an existing Tailscale outbound to reuse its slot. For the first one, add an outbound, pick an exit by MagicDNS label and select the isolated daemon. Leave the WireGuard profile empty.
2. Save, then check the status. **Available** means advertised to the primary daemon. **Ready** means the isolated daemon reports a matching online peer and a kernel TUN. The isolated identity must have access to that exit. A disconnected or mismatched selection blocks matching flows. The latency check sends an IPv4 ping through the actual policy table; independently test IPv6 before redirecting it.
3. Add a routing rule selecting the desired clients, destinations and outbound. To send only IPv4 through an exit, use `0.0.0.0/0`. Blank destinations with no selected sets match both families. Without a matching rule traffic stays direct.

For concurrent exits provision another slot with a distinct name and /30. The
**Use original registration** option preserves older configurations where the
slot name is also the outbound alias and its target is pinned by the operator.
Use an explicit slot for switchable exits. Selecting an exit changes only that
slot's socket. WGTB installs the blocking policy before switching, validates the
selected peer ID, and retries during reconciliation. Slots remain logged in when
an outbound is disabled. Counters are host veth totals and can include daemon
transport, control traffic and probes; they are not client billing meters.

## Provision (operator/root, not from the broker)

Requires Linux, systemd, `iproute2`, `iptables` (including conntrack),
`tailscale`, `tailscaled`, `/dev/net/tun`, and IPv4 forwarding. Pick an unused
RFC1918 /30 **per exit**; HOST_IP and PEER_IP must be distinct usable addresses
in the same /30, which must not overlap other interfaces or routing domains.
UPLINK must be the physical host default-route interface (not the host
Tailscale interface). EXIT_NODE is an approved Tailscale exit-node IP or name.

```sh
sudo ./deploy/exit-provision office 100.101.102.103 eth0 10.212.0.1 10.212.0.2
sudo systemctl status tunnelbroker-exit@office.service
sudo ip netns exec tbex-$(printf %s office | sha256sum | cut -c1-10) \
  tailscale --socket=/run/wireguard-tunnelbroker/exits/office/tailscaled.sock status
```

The isolated daemon prints an authentication URL on its first start; authorize
the **new** machine in the tailnet. Check its logs with
`journalctl -u tunnelbroker-exit@office -f`. The service retries failed starts
after 15 seconds, persists state in `/var/lib/wireguard-tunnelbroker/exits/`,
and does not require or reuse the host daemon's socket. Registration paths and
service configuration must remain root-owned and not writable by the broker.

## Broker routing

The provisioner assigns a deterministic ULA /64 derived from the registered name to the veth pair, alongside the IPv4 /30. Both forwarding families, `ip6tables` and IPv6 NAT support are required. The namespace has only an IPv4 default for the daemon underlay. The exit node must support each family you select. Verify both separately before assigning production traffic.

`exitDevice` checks the selected target before installing a route; it yields the host
`tb<10-hex-digit>` veth name if the dedicated daemon is running, using a
kernel TUN and reporting a selected, online exit node. Send selected broker
traffic through the returned interface **via the registered peer_ip gateway**
(for example, `ip route replace <destination> via 10.212.0.2 dev <returned-interface> table <broker-table>`).
WGTB masquerades redirected traffic on the host veth; the namespace masquerades
again on `tailscale0`. Priority 1100 routes replies to the host end of the veth
before Tailscale's default lookup. MSS limits inside the namespace accommodate
the 1280 byte TUN without lowering the MTU of direct WireGuard traffic. For
large UDP packets allow ICMP packet too big and use a smaller client MTU if needed.

The operator service sets namespace and narrowly scoped host forwarding/NAT
iptables rules and enables IPv4 forwarding; it **does not** set host default
routes or host DNS. Run it as root with network namespace and firewall
privileges; the main broker does not need these and remains root + NET_ADMIN
only. Firewall rules and interfaces persist across service stop; delete them
manually when decommissioning an exit. Avoid assigning overlapping /30s and
ensure your host firewall permits the namespace's underlay via UPLINK.
