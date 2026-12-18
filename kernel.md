# Linux reconciliation

`apply` serializes reconciliation. Requires root/CAP_NET_ADMIN, Linux WireGuard,
iproute2 with JSON output, wireguard-tools, and nftables supporting inet NAT,
interval sets and auto-merge. Enable IPv4/IPv6 forwarding and configure reverse
path filtering appropriately outside the application. Existing host firewalls
must permit the WireGuard UDP listener and forwarded traffic: an accept here
does not override a drop in another host chain.

Reserved resources: `wgtb0`, outbound `wo<12-hex-ID>` interfaces, their addresses,
the entire nftables `inet wgtb` table, routing protocol 186, policy priorities
1000/1001, and marks/tables `0x57000000`–`0x57ffffff`. Do not allocate these to
other software. Hash collisions are rejected. No host firewall flush or global
Tailscale configuration is performed. Tailscale exits must already be provisioned
as isolated devices returned by `exitDevice`.

Replies to incoming tracked connections go direct to preserve the public address.
For client-initiated flows, ordered first-match rules combine destinations and referenced sets by union;
inbound selection is a source filter. Empty destinations mean all destinations;
an empty resolved category matches none. Unmatched traffic is direct. Disabled
or unavailable exits drop only their selected traffic. Other invalid configurations
use an ingress lockdown. Suspended
inbounds are removed from both WireGuard and the source filter. Isolation blocks
local input and forwarding from the inbound interface back to itself, except
for TCP to the active non-loopback panel listener. This exception follows the
bound socket, not a pending listener change, and precedes destination rules.

Optional `Settings.UDPListeners` are literal local IP:port pairs. The `wg_udp`
prerouting chain translates only outer UDP to the same local address on the
primary WireGuard port. It excludes `wgtb0` ingress and checks local destination
ownership so a client hosting the same UDP port keeps its own traffic.

Redirects use dedicated routing tables with unreachable defaults, terminal
policy prohibitions, and an output-device firewall check. Only redirected
traffic exiting its selected device is masqueraded. Direct traffic and WireGuard
transport packets explicitly consult main without replacing its default route;
public inbound prefixes therefore require upstream routing for direct service.
Private outbound addresses use noprefixroute. Outbound AllowedIPs remain the
cryptographic reachability limit even though their private table has defaults.

Firewall replacement is one atomic nft transaction; unchanged observed state is
not rewritten. Each run reads kernel state, syncs WireGuard using stdin, repairs
routes/rules/addresses, and removes obsolete tagged interfaces and peer routes.
Private keys never appear in command arguments or returned command errors.
Cross-subsystem updates are not atomic; on any failure an ingress drop table is
installed. This protects traffic if nft itself remains operational; no userspace
controller can guarantee isolation against simultaneous privileged firewall
tampering. Existing conntrack NAT mappings persist until expiration; policy
classification and output guards still run for each packet.

Stale policy rules and unreachable tables are retained as fail-closed reservations
after outbound removal. Disabled provisioned exits retain their external device
but lose the selected default route. Address/routing provisioning for those
external devices belongs to their provisioner. Large geo datasets cost memory
and parsing time on changed firewall batches. Tests use a command seam and do
not replace privileged network-namespace integration testing on the target host.
