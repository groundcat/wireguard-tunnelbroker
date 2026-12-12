# WGTB maintainer instructions

Keep this file living: update the map, commands and invariants in the same commit as changes to those contracts. Verify examples against a clean checkout. Keep machine identities and live credentials out of the tree.

## Commands

| Task | Command |
| --- | --- |
| Format | `gofmt -w *.go` |
| Static checks | `go vet ./...` |
| Tests | `go test -race ./...` |
| Build | `CGO_ENABLED=0 go build -trimpath -o wgtb .` |

## Map

- `types.go`: exported field names are the JSON contract for storage, backups and UI. Update `web/` and round-trip tests together. Keep the state response separate from full export.
- `main.go`: TLS panel, single admin session, atomic config persistence, reconciliation on save. `monitor.go`: meters, UTC rollover, BIRD observations and active probes.
- `validation.go`: normalize and validate all input before privileged work. Never accept shell hooks. `kernel.go`: reconcile only WGTB-owned interfaces, routes, rules and nftables objects. `tailscale.go`: discover exits read-only on the host; retarget only registered isolated sockets after blocking old flows. One enabled exit per slot. Check `tailscale.md` and `deploy/exit-run` together.
- `geo.go`: verify and decode updates before replacing the disk cache. Keep offline tests deterministic.
- `deploy/`: host integration. BGP is provider-specific and provisioned independently. Never edit or restart BIRD from the app.

## Routing invariants

1. Direct means public routed addresses in both directions, including unsolicited inbound TCP/UDP and delegated subnets. No direct SNAT, NAT66 or port lists. Source ownership is enforced by WireGuard AllowedIPs.
2. A selected redirect must fail closed, including after interface loss. Only explicit redirects may masquerade. Never take over the default route or host DNS.
3. Keep the packet path in Linux. Preserve handshakes and counters across unrelated changes. Test first-match order, v6-only clients and rollback when changing reconciliation.
4. Do not log key material or pass it in argv. Treat exports, profiles, QR codes and state as secrets. Use private `tmp/` for local deployment artifacts; check staged paths before publishing.

## Verification

Run the checks above before publishing. Use an authorized disposable server or namespace for privileged tests. Exercise a downloaded profile, verify direct source and public return traffic, check both Fail2ban jails and clean up test peers. Report live checks separately from unit tests and note unavailable providers. Keep documentation and deployment steps current.
