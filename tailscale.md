# Optional isolated Tailscale exits

The broker does not configure Tailscale. An operator provisions **one separate**
`tailscaled` and Linux network namespace per named exit. The primary host
Tailscale daemon, host default route and host DNS are left alone. The service
only reads root-owned registrations in `/etc/wireguard-tunnelbroker/exits/`.
An unprovisioned, disconnected, or unavailable exit cannot be selected with
`exitDevice` (it returns an error); `exitNodes` lists configured names, which
may temporarily be offline. `exitUsage` returns host-veth RX/TX byte counters
since veth creation (zero when unavailable), not accounting for Tailscale's
underlay overhead.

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

The isolated daemon may print an authentication URL on its first start; authorize
the **new** machine in the tailnet. Check its logs with
`journalctl -u tunnelbroker-exit@office -f`. The service retries failed starts
after 15 seconds, persists state in `/var/lib/wireguard-tunnelbroker/exits/`,
and does not require or reuse the host daemon's socket. Registration paths and
service configuration must remain root-owned and not writable by the broker.

## Broker routing

The provisioner assigns a deterministic ULA /64 derived from the registered name to the veth pair, alongside the IPv4 /30. Both forwarding families, `ip6tables` and IPv6 NAT support are required. The namespace has only an IPv4 default for the daemon underlay. The exit node must support each family you select. Verify both separately before assigning production traffic.

Use `exitDevice("office")` before installing a route; it yields the host
`tb<10-hex-digit>` veth name if the dedicated daemon is running, using a
kernel TUN and reporting a selected, online exit node. Send selected broker
traffic through the returned interface **via the registered peer_ip gateway**
(for example, `ip route replace <destination> via 10.212.0.2 dev <returned-interface> table <broker-table>`).
Apply SNAT for broker-origin packets to that registration's `host_ip` when
needed for return traffic; the namespace also masquerades forwarded packets
out `tailscale0`. Do not route the daemon's own underlay traffic into this
table. The broker must recheck availability and remove/disable its own route
on disconnect: existing kernel routes are not removed by `exitDevice`.

The operator service sets namespace and narrowly scoped host forwarding/NAT
iptables rules and enables IPv4 forwarding; it **does not** set host default
routes or host DNS. Run it as root with network namespace and firewall
privileges; the main broker does not need these and remains root + NET_ADMIN
only. Firewall rules and interfaces persist across service stop; delete them
manually when decommissioning an exit. Avoid assigning overlapping /30s and
ensure your host firewall permits the namespace's underlay via UPLINK.
