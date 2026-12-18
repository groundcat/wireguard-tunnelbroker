# WireGuard Tunnelbroker (WGTB)

WGTB routes public IPv4 and IPv6 space to WireGuard clients. A phone can use a single address; a home router can receive a public IPv4 address and an IPv6 `/56` for its LANs. A client can host a website or game server on its own IP. **Direct traffic is routed both ways, with no NAT, port forwarding or application allowlist.**

The Go service manages a single Linux node. Linux WireGuard, routing policy and nftables handle packets. The browser UI is embedded in the binary. No Docker, JavaScript build, userspace packet proxy or DNS interception is required.

```text
Internet ─ provider gateway ─ Linux host ─ wgtb0 ─ client/router ─ LANs
                                 │
                  optional policy exits: WireGuard / isolated Tailscale
```

## Before installation

1. Have your upstream route each address pool to this machine. Use a **separate transport address** for SSH, the panel and the WireGuard endpoint. Do not assign the pools to the uplink as connected networks. Only include space available for allocation.
2. For BGP, establish sessions **outside WGTB**. Keep the provider's gateway as next hop, even with multihop reflectors. Advertise only authorized aggregates. Install persistent aggregate discard routes so unused addresses cannot loop upstream. WGTB installs more-specific peer routes. Check `birdc show protocols` and `birdc show route export PEER_NAME`, then test public return traffic from each range. For static upstream routing, equivalent discard routes are still useful.
3. Allow WireGuard UDP (default 51820), SSH and panel TCP from the intended management networks. Permit forwarding between the uplink and `wgtb0`, including new connections **towards** clients. Check cloud firewall and source-address filtering. Keep ICMP and ICMPv6 packet-too-big messages working.
4. Review [kernel resource reservations](kernel.md), especially routing policy and nftables, and `deploy/90-wgtb.sysctl`. The packaged deployment targets a dedicated Debian 13 node with BIRD 2, systemd, OpenSSH on port 22, and static gateway routes. An RA-only gateway may need `accept_ra=2` on the uplink before forwarding is enabled.

## Build and install

On a Linux build host with Go 1.25+:

```sh
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o wgtb .
```

Copy `wgtb` and `deploy/` to the target architecture. As root on the target, in that staging directory:

```sh
apt-get update
apt-get install bird2 wireguard-tools iproute2 nftables fail2ban python3-systemd ethtool iputils-ping qrencode openssl ca-certificates kmod
sh deploy/install
```

The installer enables forwarding, configures Fail2ban and installs systemd units. It does not configure BGP. The default unit expects the `bird` group. On a non-BIRD installation remove `SupplementaryGroups=bird` from the unit and reload systemd. Deployment uses journal-backed `sshd` and `wgtb` jails, with a one-hour ban after five failures in ten minutes. Serve the HTTPS panel directly: the jail uses the socket source, not proxy headers.

Initialize once. **Replace the documentation addresses** with your transport address and routed pools. The first argument after `init` is the endpoint distributed to clients, the second is the panel bind address. An endpoint without a port follows the configured WireGuard port. An explicit port is useful behind a port mapping.

```sh
cd /var/lib/wgtb
umask 077
transport=192.0.2.10
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout panel.key -out panel.crt -days 365 -subj /CN=wgtb \
  -addext "subjectAltName=IP:$transport"
openssl x509 -in panel.crt -noout -fingerprint -sha256
openssl rand -hex 24 > /root/wgtb-password
/usr/local/sbin/wgtb init "$transport" "$transport:8443" \
  198.51.100.0/24 2001:db8:1234::/48 < /root/wgtb-password
systemctl enable --now wgtb
systemctl status wgtb --no-pager
```

Open `https://<transport>:8443/`, verify the certificate fingerprint out of band, and sign in as `admin` with the generated password. A trusted certificate chain and matching private key can replace `panel.crt` and `panel.key`. Restart WGTB for certificate or panel listener changes. Login replaces the previous session; sessions expire after 12 hours or on service restart.

## Give a client public addresses

1. **Network:** confirm the pools. The badge checks that an established BIRD session exports that exact aggregate; it is not a global reachability test. An unconfirmed prefix can still work with static upstream routing. Adding a pool here never advertises it.
2. **Inbounds:** create an enabled peer. `auto` draws a random IPv4 `/32` and IPv6 `/56` from available space. Enter `auto/29` or `auto/64` for a different size, specify an aligned subnet, or clear one family. Disabled peers retain reservations. Use a blank expiration and 0 GB for unlimited service.
3. Download the profile or scan the QR in a WireGuard app. Both contain the client private key. The profile assigns one host address per family; the server routes the **entire** allocation to that peer. A peer behind NAT must initiate the first handshake. Keepalive defaults to 25 seconds.
4. For a website, publish an A or AAAA record for an address on the client. Bind the service and open the relevant **client** firewall port. Test from another connection. No WGTB port mapping is needed. For a UDP game server the same principle applies.

**Example router:** given `2001:db8:1234:ab00::/56`, the profile uses `2001:db8:1234:ab00::1/128`. Route `2001:db8:1234:ab01::/64` to LAN 1 and `2001:db8:1234:ab02::/64` to LAN 2, enable IPv6 forwarding and router advertisements there, and route replies sourced from that `/56` back over WireGuard. Disable masquerading for those networks. A routed IPv4 `/29` can similarly serve downstream hosts. WGTB does not configure the client router or provide DHCP-PD. The server's AllowedIPs enforce source ownership; the editor's Allowed IPs field controls destinations in the downloaded client profile. Restricting those destinations also limits which public senders a client accepts through the tunnel.

### Client sends bytes but receives none

Check `wg show wgtb0` for a recent handshake. If none appears, compare the client's endpoint and server public key with a fresh profile. During a reconnect, check for handshake packets on the server uplink, for example `tcpdump -ni eth0 'udp port 51820'`. If packets leave the client but never reach the uplink, test another UDP port before changing DNS, MTU or routing rules.

In **Settings → Extra WireGuard UDP listeners**, enter unused local address and port pairs such as `192.0.2.10:443, 192.0.2.10:51821`. Allow the selected UDP ports upstream. WGTB maps these addresses to the main kernel WireGuard socket using nftables. Do not use a port already reserved for another UDP service such as HTTP/3. TCP ports are independent. Set **Public endpoint** to the preferred address and port for future profile downloads. Existing clients must update `Endpoint` manually or import the refreshed profile; keep each device's own keys. Changing this setting does not push updates to devices.

## Routing and exits

- Add reusable **IP sets** from CIDRs and uppercase GeoIP categories. Data comes from [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat). WGTB checks hourly, updating after 24 hours, verifies the published SHA-256, decodes the protobuf locally, and keeps the previous cache on failure. No GeoSite or domain matching.
- Paste a single-peer WireGuard profile in **Outbounds**, or select a discovered [Tailscale exit](tailscale.md). Each independently authorized daemon can switch between exits; concurrent exits need separate daemons. WireGuard hooks and scripts are rejected. The configured outbound DNS resolves endpoint hostnames; use a numeric endpoint if a provider DNS server is only reachable inside the tunnel. Inbound DNS is delivered in the client profile. Neither setting changes host DNS or rewrites forwarded DNS traffic.
- **Routing:** first enabled match wins. Selected clients AND (inline destinations OR any selected set) must match. Empty client selection means all clients. No destinations or sets means all destinations. Example: direct to a business subnet, redirect a country's networks via an exit for two clients, then block a custom set. Everything else goes direct. The order buttons change precedence immediately.
- Replies to public connections tracked by Linux stay direct for symmetry. Redirected client-initiated flows use the exit's address. An unavailable or disabled selected exit does not intentionally fall back to direct. An exit must support the destination family and cover it in AllowedIPs. Existing NAT state can persist until connection expiry.
- Default isolation blocks access to other clients and host services through `wgtb0`, except the active HTTPS panel socket. Panel traffic stays local even with a catch-all exit rule. Admin authentication and Fail2ban still apply. Bind the panel to loopback for host-only administration. Isolation does not block internet users from reaching clients.

## Operations

| Need | Where to look |
| --- | --- |
| Peers, handshakes, traffic | Inbounds, `wg show wgtb0`, `ip route show dev wgtb0`, `ip -6 route show dev wgtb0` |
| Routing or drift | Utilities → Synchronize, `nft list table inet wgtb`, `ip rule`, `ip -6 rule` |
| Logs and bans | `journalctl -u wgtb -f`, `fail2ban-client status wgtb`, `fail2ban-client status sshd` |
| Upgrade | Build a replacement, install to `/usr/local/sbin/wgtb.next`, rename over `/usr/local/sbin/wgtb`, then `systemctl restart wgtb`. Keep the prior binary and state for rollback. |
| Restore | Utilities → Download backup / Restore backup. The JSON includes every WGTB setting, admin hash, peer keys and exit profiles. Protect it as a credential. For a complete host recovery also save TLS files, `usage.json`, BIRD, systemd, exit namespace identities and other host configuration separately. |

Configuration is stored in `/var/lib/wgtb/config.json` with mode 0600. A save validates, reconciles, and replaces the file atomically, attempting to restore the previous configuration on error. Kernel changes across several subsystems are not one transaction. A failed reconcile can temporarily block ingress. The controller retries roughly every 30 seconds, including after a missing device or exit. BIRD handles reconnection independently. Stopping the panel leaves the last kernel state forwarding; disable peers before maintenance if forwarding must stop.

Monthly transferred bytes are sampled from WireGuard approximately every five seconds, counting both directions. A quota is decimal GB and can overshoot between samples. Expiry is at 00:00 UTC on the selected date. Meters survive restarts, roll over at UTC month boundaries and are separate from configuration backups. Prefix figures sum peer traffic, so dual-stack peers count toward both aggregates. Do not sum the two. Outbound uptime is the month's ICMP probe success ratio, not an SLA: the target is `1.1.1.1` or `2606:4700:4700::1111` if allowed. A provider can block ICMP while forwarding other traffic.

**Performance:** initialization and zero-valued global MTUs derive a conservative value from the default uplink(s), normally 1420 on Ethernet. Reduce it for smaller paths; per-profile overrides take priority. The installer enables supported UDP GRO forwarding and GSO features, raises socket buffer limits, retains hardware multiqueue and uses FQ-CoDel as the default queue discipline. Software steering is conditional on CPU and queue counts. There is no guessed bandwidth cap or automatic CAKE shaping; tune a measured bottleneck separately. See [kernel behavior](kernel.md), [input validation](validation.md) and [maintainer instructions](AGENTS.md).
