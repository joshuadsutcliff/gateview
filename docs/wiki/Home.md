# Gateview Wiki

Gateview is a local-first Rust firewall analyzer, visual topology studio, policy test runner, and read-only MCP server for homelabs and MSPs. It runs as a single portable binary on macOS, Windows, Linux, or inside a hardened Docker container with bundled SQLite, pure-Rust TLS (`rustls`), and an embedded zero-dependency web console.

![Gateview Visual Topology Studio](../screenshots/topology-dark.png)

## Supported Firewall & Policy Formats (8 Formats)

- **OPNsense** (`config.xml` + live REST API + lossless XML write-back + experimental 60s rollback push)
- **pfSense** (`config.xml` + lossless XML write-back)
- **UniFi Network** (Zone-Based Firewall JSON exports)
- **MikroTik RouterOS** (`.rsc` `/export` configs)
- **Ubiquiti EdgeRouter & VyOS** (`config.boot`)
- **Proxmox VE Firewall** (`/etc/pve/firewall/*.fw`)
- **Linux `nftables` & `ufw`** (`nft list ruleset`, `ufw status numbered`, `user.rules`)
- **Tailscale ACLs & Grants** (`policy.hujson` with comment and trailing-comma support)

## What You Can Do With Gateview `v0.9.0`

1. **Visualize complex rulebases:** Turn flat tables into scale-proof zone topologies with collapsible semantic tiers, traffic-weighted edges, dead-rule decay ghosts, Trust Violations, Blast Radius projections, and native `.drawio` export.
2. **Test firewall intent like unit tests:** Save Policy Assertions (`BLOCK IOT -> MGMT:*`, `ALLOW IOT -> 10.0.0.2:53/udp`) and run them automatically on upload, sync, and live inside What-If Sandbox.
3. **Give coding agents safe read-only access:** Launch `gateview --mcp` (or `gateview --mcp --snapshot-config <file>`) to expose 9 strictly read-only JSON-RPC 2.0 tools backed by `pf-core` with zero secret exposure.
4. **Audit, consolidate, and preview edits safely:** Score configs across four compliance profiles, inspect WAN reachability on the External Exposure Board, preview safe rule consolidation in memory, author/edit rules in What-If, and export lossless patched `config.xml` files.
5. **Run 24/7 in your homelab:** Deploy the non-root Docker container with fail-closed non-loopback auth (`GATEVIEW_AUTH_TOKEN` or reverse-proxy user headers), scheduled polling, DNS/DHCP hostname resolution, and sanitized Git-Ops drift commits.

## Start Here

- New to Gateview? Read [Installation](Installation) and [Getting Started](Getting-Started).
- Importing UniFi, MikroTik, EdgeRouter, Proxmox, `nftables`, or Tailscale? See [Multi-Vendor Configs](Multi-Vendor-Configs).
- Writing Policy Assertions or wiring Claude/Codex/AGY? See [Policy Assertions and MCP](Policy-Assertions-and-MCP).
- Hosting 24/7 on a Pi 5 or Proxmox LXC? Read [Docker and Git-Ops](Docker-and-GitOps) and [Security Architecture](Security-Architecture).
