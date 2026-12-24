<a id="readme-top"></a>

<div align="center">
  <h1>Gateview</h1>
  <p><strong>Local-first Rust firewall analyzer, visual topology studio, policy test runner, and read-only MCP server for homelabs and MSPs.</strong></p>

[![Latest release][release-shield]][release-url]
[![License][license-shield]][license-url]
[![Platforms][platforms-shield]][install-anchor]
[![Rust][rust-shield]][build-anchor]

  <p>
    <a href="#installation--quick-start"><strong>Download v0.9.0</strong></a>
    &nbsp;&middot;&nbsp;
    <a href="https://joshuasutcliff.com/projects/gateview"><strong>Project Page</strong></a>
    &nbsp;&middot;&nbsp;
    <a href="https://github.com/joshuadsutcliff/gateview/wiki"><strong>Wiki</strong></a>
    &nbsp;&middot;&nbsp;
    <a href="docs/docker-deployment.md"><strong>Docker Guide</strong></a>
    &nbsp;&middot;&nbsp;
    <a href="CHANGELOG.md"><strong>Changelog</strong></a>
    &nbsp;&middot;&nbsp;
    <a href="https://github.com/joshuadsutcliff/gateview/issues/new?template=bug_report.md"><strong>Report Bug</strong></a>
    &nbsp;&middot;&nbsp;
    <a href="https://github.com/joshuadsutcliff/gateview/issues/new?template=feature_request.md"><strong>Request Feature</strong></a>
  </p>
</div>

<p align="center">
  <img src="docs/screenshots/topology-dark.png" alt="Gateview visual topology studio showing a 19-zone OPNsense enterprise firewall grouped into collapsible semantic tiers">
  <br>
  <sub>Visual Topology Studio analyzing a 19-zone, 97-rule synthetic OPNsense firewall in Dark theme.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/gateview-tour.gif" alt="Animated tour of Gateview v0.9.0 across Topology, Zone Matrix, External Exposure Board, Policy Assertions, Multi-Vendor Tailscale, Fleet Git-Ops, and 3D Geo-IP">
  <br>
  <sub>Animated tour of Gateview v0.9.0 across Topology, Zone Matrix, Exposure Board, Policy Assertions, Multi-Vendor Tailscale, Fleet Git-Ops, and Geo-IP 3D Globe.</sub>
</p>

<details>
  <summary><strong>Table of Contents</strong></summary>
  <ol>
    <li><a href="#what-gateview-does">What Gateview Does</a></li>
    <li><a href="#why-use-gateview">Why Use Gateview</a></li>
    <li><a href="#core-workspace-views-v090">Core Workspace Views</a></li>
    <li><a href="#read-only-mcp-server-gateview---mcp">Read-Only MCP Server</a></li>
    <li><a href="#docker-deployment-247-homelab-hosting">Docker Deployment</a></li>
    <li><a href="#security-architecture">Security Architecture</a></li>
    <li><a href="#installation--quick-start">Installation &amp; Quick Start</a></li>
    <li><a href="#configuration">Configuration</a></li>
    <li><a href="#platform-scope--known-limits">Platform Scope &amp; Known Limits</a></li>
    <li><a href="#documentation--license">Documentation &amp; License</a></li>
  </ol>
</details>

---

## What Gateview Does

1. **Map firewall topology across 8 formats:** Auto-detect OPNsense, pfSense, UniFi ZBF, MikroTik (`.rsc`), EdgeRouter/VyOS (`config.boot`), Proxmox (`.fw`), `nftables`/`ufw`, and Tailscale (`.hujson`) configs, render zone graphs with traffic weights, and export editable `.drawio` files.
2. **Simulate packets & zone reachability:** Compute `pf`-accurate source-to-destination matrices across NAT/RDR, floating `quick` rules, and nested aliases, and trace synthetic packets rule by rule.
3. **Unit-test firewall policy before deploying:** Save plain-English Policy Assertions (`BLOCK IOT -> MGMT:*`), author or reorder rules in What-If Sandbox, and catch `PASS -> FAIL` regressions live.
4. **Audit security & WAN exposure:** Run Standard Hygiene, Cyber Insurance, CIS, and PCI-DSS checks, review every WAN-reachable path on the Exposure Board, spot dead rules, and preview safe rule merges.
5. **Track fleet drift & Geo-IP logs:** Poll firewalls on a schedule, diff snapshots, commit secret-stripped configs to Git-Ops, and view filter logs on an offline 2D map or 3D globe.
6. **Give AI agents read-only visibility (`gateview --mcp`):** Expose 9 read-only MCP tools so coding agents can trace packets and audit rules without touching credentials or live routers.

## Why Use Gateview

- **See what flat router tables hide:** Built-in firewall screens mask shadowed rules, `quick` precedence, and cross-VLAN exposure. Gateview makes them visible in seconds.
- **One binary, zero cloud dependency:** Compiles to a single portable Rust binary or non-root Docker container with bundled SQLite, pure-Rust TLS (`rustls`), and an embedded web console.
- **Fail-closed local security:** Binds to `127.0.0.1:8787` with zero telemetry and zero CDN requests. Non-loopback binds refuse startup unless token or trusted proxy auth is configured.
- **Safe by default:** Live OPNsense rule push returns `HTTP 403` unless explicitly enabled with `GATEVIEW_ENABLE_LIVE_PUSH=1`, while dry-run plans and lossless XML export stay safe to test offline.

---

## Core Workspace Views (`v0.9.0`)

### Visual Topology Studio, Traffic Weighting & `.drawio` Export

Gateview maps interfaces, VLANs, VPN tunnels, and floating rules across 11 layouts with collapsible semantic tiers (`12+` zones), boundary port spreading (`edgeports`), Sugiyama barycenter ordering, staggered outer hairpin corridors, **Allow / Trust Violations / Blast Radius** views, **Traffic Weight** & **Dead-Rule Decay** overlays, Dark/Light themes, and native uncompressed `html=0` `.drawio` export.

<p align="center">
  <img src="docs/screenshots/topology-light.png" alt="Gateview visual topology studio in Light theme">
  <br>
  <sub>Light theme with collapsible semantic tiers, orthogonal outer hairpin corridors, and instant inspector overview.</sub>
</p>

### Multi-Vendor Config Auto-Detection (8 Formats)

Drop any OPNsense/pfSense `.xml`, UniFi ZBF `.json`, MikroTik `.rsc`, EdgeRouter/VyOS `config.boot`, Proxmox `.fw`, `nftables`/`ufw`, or Tailscale `policy.hujson` file into **Connect / Upload** or pass `--snapshot-config <path>` to `gateview --mcp`. Hostnames from DHCP leases, Unbound overrides, Tailscale `hosts`, and optional Pi-hole/Tailscale JSON imports enrich Topology, Packet Tester, Rules, Exposure Board, and Geo-IP logs.

<p align="center">
  <img src="docs/screenshots/multivendor-tailscale.png" alt="Gateview analyzing a Tailscale policy.hujson mesh ACL configuration">
  <br>
  <sub>Multi-vendor auto-detection rendering a Tailscale ACL/Grants mesh alongside OPNsense, UniFi, MikroTik, EdgeOS, and Proxmox configs.</sub>
</p>

### FreeBSD `pf`-Accurate Zone Matrix & Packet Path Simulator

Compute exact `ALLOW ALL`, `PARTIAL`, `BLOCKED`, and implicit `DENY` verdicts across every zone pair, trace synthetic packets across NAT/RDR, floating `quick` rules, and per-interface rules, and click **Save as Assertion** on any verified trace to lock it in as a permanent firewall test.

<p align="center">
  <img src="docs/screenshots/zone-matrix.png" alt="Gateview Zone Matrix showing source-to-destination firewall verdicts across 18 VLANs">
  <br>
  <sub>Zone Matrix showing exact source-to-destination policy verdicts and permitted port summaries.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/packet-tester.png" alt="Gateview Packet Path Simulator tracing a blocked IoT TCP 443 flow">
  <br>
  <sub>Packet Path Simulator tracing an IoT-to-Servers TCP/443 packet stopped by floating quick rule #4.</sub>
</p>

### Policy Assertions, What-If Rule Authoring, Consolidation & Exposure Board

Audit firewall hygiene across four profiles (**Standard Hygiene**, **Cyber Insurance**, **CIS Benchmark**, **PCI-DSS**), inspect all WAN-reachable paths on the **External Exposure Board**, preview safe **Rule Consolidation** merges, filter **Zero-Hit Decay** rules across 30/60/90-day windows, and author/edit/reorder rules inside the **What-If Sandbox** while watching live **Policy Assertion** `PASS -> FAIL` regression checks.

<p align="center">
  <img src="docs/screenshots/exposure-board.png" alt="Gateview External Exposure Board listing WAN-reachable NAT forwards and filter rules with risk tiers">
  <br>
  <sub>External Exposure Board summarizing WAN-reachable services, Geo-IP coverage, logging gaps, and risk tiers.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/assertions-whatif.png" alt="Gateview Policy Assertions and What-If Sandbox with inline rule authoring and experimental push controls">
  <br>
  <sub>Rules &amp; Audit with Policy Assertions, What-If Sandbox inline authoring, lossless XML write-back, and gated Experimental OPNsense push.</sub>
</p>

### MSP Fleet, Sanitized Git-Ops Drift Backups & Offline Geo-IP

Poll client firewalls on a schedule with same-day unchanged poll coalescing and bounded retention, diff snapshots rule-by-rule, trigger `ntfy`/Slack/JSON webhooks, auto-commit secret-stripped configs (`sanitize_xml.rs`) to a confined Git-Ops repository, and stream live or RFC 5737 demo filter logs onto an offline 2D World Map or 3D Rotating Globe.

<p align="center">
  <img src="docs/screenshots/fleet-gitops.png" alt="Gateview Fleet and Snapshots workspace showing snapshot history, push audit log, and Git-Ops drift backups">
  <br>
  <sub>Fleet &amp; Snapshots with scheduled target tracking, local push audit log, and sanitized Git-Ops drift backups.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/geoip-globe.png" alt="Gateview Geo-IP 3D rotating globe showing traffic arcs across continents">
  <br>
  <sub>Offline 3D Globe view with live filter log stream, country staging bar, and one-click Trace jump.</sub>
</p>

---

## Read-Only MCP Server (`gateview --mcp`)

Give coding agents deterministic firewall analysis without exposing credentials or live mutation routes:

```bash
# Query saved SQLite snapshots (strictly read-only, never creates DB files)
gateview --mcp

# Inspect any supported firewall config directly with zero database
gateview --mcp --snapshot-config /path/to/config.xml
```

Exposes 9 read-only tools: `get_snapshot_summary`, `get_zone_matrix`, `trace_packet`, `list_findings`, `diff_snapshots`, `run_whatif`, `explain_rule`, `run_assertions`, and `get_exposure_board`.

---

## Docker Deployment (24/7 Homelab Hosting)

Run Gateview continuously on a Raspberry Pi 5, Proxmox LXC, or Docker host behind Tailscale:

```bash
export GATEVIEW_AUTH_TOKEN="$(openssl rand -hex 32)"
docker compose up -d
curl -fsS http://127.0.0.1:8787/api/health
```

The container runs as non-root UID `10001`, supports read-only rootfs (`--cap-drop=ALL`), cross-compiles cleanly for `linux/amd64` and `linux/arm64`, and fails closed if bound non-loopback without `GATEVIEW_AUTH_TOKEN` or `GATEVIEW_TRUST_PROXY_USER_HEADER`. See [docs/docker-deployment.md](docs/docker-deployment.md) for full setup and Tailscale Serve configuration.

---

## Security Architecture

| Control | How Gateview Enforces It |
|---|---|
| **Loopback default + fail-closed auth** | Defaults to `127.0.0.1:8787`. Non-loopback binds refuse startup unless `GATEVIEW_AUTH_TOKEN` or `GATEVIEW_TRUST_PROXY_USER_HEADER` is configured. |
| **OS CSPRNG & HMAC sessions** | Uses `getrandom` on all platforms, constant-time token compare, and HMAC-SHA256 `HttpOnly; SameSite=Strict` 24-hour session cookies. |
| **Strict Content-Security-Policy** | `script-src 'self'` with zero `'unsafe-inline'` scripts on `/` and `/login`, plus SHA-256 hash CSP on exported HTML reports. |
| **CSRF protection** | Per-boot random `X-Gateview-Token` required on every `POST`, `PUT`, and `DELETE` route. |
| **Experimental live-push gate** | Live OPNsense push (`/api/whatif/push-apply`, live Geo-IP push) returns HTTP 403 unless `GATEVIEW_ENABLE_LIVE_PUSH=1` is set. Dry-run plans stay always on. |
| **Confined keys & Git-Ops sanitization** | OPNsense API key reads are confined to `~/.config/gateview/`. `sanitize_xml.rs` redacts passwords, hashes, private keys, PSKs, API keys, and PEM blocks before Git-Ops commits. |
| **Safe SQLite migrations (`v0 -> v5`)** | Transactional `schema_migrations` upgrades create atomic `VACUUM INTO` backups before migrating and keep `DELETE` journal mode for read-only `--mcp`. |

---

## Installation & Quick Start

Download `v0.9.0` for your OS from [GitHub Releases](https://github.com/joshuadsutcliff/gateview/releases/latest):

| Platform | Package | Launch |
|---|---|---|
| **macOS** (Universal `arm64` + `x86_64`) | `Gateview-Mac-Universal-0.9.0.dmg` | Drag `Gateview.app` to Applications. Signed with Apple Developer ID. |
| **macOS CLI** (Universal) | `Gateview-Mac-Universal-CLI-0.9.0.tar.gz` | Extract and run `./gateview` (or `./gateview --mcp`). |
| **Windows** (`x86_64`) | `Gateview-Windows-Portable-0.9.0.zip` | Extract and run `gateview.exe`. |
| **Linux** (`x86_64`) | `Gateview-Linux-Portable-0.9.0.tar.gz` | Extract and run `./gateview`. |

### Build from Source

Requires Rust Edition 2024 (`rustc >= 1.85`):

```bash
git clone https://github.com/joshuadsutcliff/gateview.git
cd gateview
cargo test --workspace --no-fail-fast   # 102 automated tests
cargo run --release -p gateview-server
```

---

## Configuration

| Environment Variable | Default | Purpose |
|---|---|---|
| `GATEVIEW_BIND` | `127.0.0.1:8787` | Listen address and port (non-loopback requires auth) |
| `GATEVIEW_AUTH_TOKEN` | unset | Shared secret (16+ chars recommended) for Bearer and `/login` cookie auth |
| `GATEVIEW_TRUST_PROXY_USER_HEADER` | unset | Trusted reverse-proxy user header (e.g. `Tailscale-User-Login`) |
| `GATEVIEW_ENABLE_LIVE_PUSH` | unset | Set to `1` to opt into Experimental live OPNsense rule and Geo-IP push |
| `GATEVIEW_NO_BROWSER` | unset | Set to `1` to run headless without opening a browser |
| `GATEVIEW_DATA_DIR` | `~/.local/share/gateview` | SQLite database directory (`%USERPROFILE%\.local\share\gateview` on Windows) |
| `GATEVIEW_GITOPS_DIR` | `<data_dir>/gitops` | Confined root directory for sanitized Git-Ops drift commits |
| `GATEVIEW_GEOIP_MMDB` | unset | Path to a local MaxMind `GeoLite2-Country.mmdb` file |
| `GATEVIEW_OPNSENSE_URL` | unset | Optional OPNsense URL to seed on startup |
| `GATEVIEW_API_KEY_FILE` | `~/.config/gateview/opnsense.key` | Default OPNsense key file inside `~/.config/gateview/` |

## Platform Scope & Known Limits

- **OPNsense & pfSense write scope:** Lossless XML write-back supports OPNsense and pfSense `config.xml` snapshots. Live API push targets OPNsense MVC rules only. UniFi, MikroTik, EdgeRouter/VyOS, Proxmox, `nftables`/`ufw`, and Tailscale configs run in read-only analysis and in-memory What-If mode.
- **Experimental live push:** Live OPNsense rule push and 60-second rollback are verified against mock HTTP fault harnesses (truncated apply bodies, concurrent staging, aborted apply) and remain off by default (`GATEVIEW_ENABLE_LIVE_PUSH=1`) until exercised on live OPNsense 26.x hardware.
- **Remote Git-Ops SSH push:** Local sanitized Git-Ops commits are fully tested (including hardened UID `10001` Docker). Optional `auto_push` to remote SSH repositories defaults to `false` and has not been tested against live remote SSH servers.

## Documentation & License

See the [Gateview Wiki](https://github.com/joshuadsutcliff/gateview/wiki) and [docs/docker-deployment.md](docs/docker-deployment.md) for complete guides.

MIT. See [LICENSE](LICENSE).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- MARKDOWN LINKS & IMAGES -->
[release-shield]: https://img.shields.io/github/v/release/joshuadsutcliff/gateview?label=latest%20release
[release-url]: https://github.com/joshuadsutcliff/gateview/releases/latest
[license-shield]: https://img.shields.io/badge/license-MIT-green
[license-url]: LICENSE
[platforms-shield]: https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux%20%7C%20Docker-0A84FF
[install-anchor]: #installation--quick-start
[rust-shield]: https://img.shields.io/badge/rust-edition%202024-orange
[build-anchor]: #build-from-source
