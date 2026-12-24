# Gateview

<p align="center">
  <strong>Local-first Rust firewall analyzer, visual topology studio, and policy auditor for OPNsense and pfSense.</strong>
</p>

<p align="center">
  <a href="https://github.com/joshuadsutcliff/gateview/releases/latest"><img src="https://img.shields.io/github/v/release/joshuadsutcliff/gateview?label=latest%20release" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-0A84FF" alt="Platforms: macOS, Windows, Linux">
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/rust-edition%202024-orange" alt="Rust 2024"></a>
</p>

<p align="center">
  <img src="docs/screenshots/topology-dark.png" alt="Gateview visual topology studio showing a 19-zone OPNsense enterprise firewall grouped into collapsible semantic tiers with routed allow and block curves">
  <br>
  <sub>Visual Topology Studio analyzing a 19-zone, 97-rule synthetic OPNsense firewall in Dark theme.</sub>
</p>

<p align="center">
  <a href="https://github.com/joshuadsutcliff/gateview/releases/latest"><strong>Download v0.5.0</strong></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/joshuadsutcliff/gateview/wiki"><strong>Read the Wiki</strong></a>
  &nbsp;·&nbsp;
  <a href="CHANGELOG.md"><strong>Changelog</strong></a>
  &nbsp;·&nbsp;
  <a href="https://joshuasutcliff.com/projects/gateview"><strong>Project Page</strong></a>
</p>

---

## Why Gateview?

Firewall administrators and MSP engineers routinely audit OPNsense and pfSense configs with hundreds of rules, dozens of VLANs, nested aliases, NAT rewrites, and floating rules. Standard web interfaces display flat per-interface tables. Flat tables hide shadowed rules, mask floating `quick` precedence, and turn compliance audits into manual spreadsheet work.

Gateview compiles to a single local binary with bundled SQLite, pure-Rust TLS (`rustls`), and an embedded zero-dependency web console. Point it at an offline `config.xml` backup or connect over the local OPNsense REST API.

- **Local-first by default:** Binds strictly to `127.0.0.1:8787` with zero cloud accounts, zero telemetry, and zero external CDN requests.
- **FreeBSD `pf`-accurate evaluation:** Evaluates floating `quick` rules before per-interface rules, expands nested aliases with cycle guards, and applies inbound NAT port-forward rewrites during packet traces.
- **Preview changes before touching production:** Test rule toggles, reorders, and pruning inside the in-memory What-If Sandbox, then export a lossless patched `config.xml` with anti-lockout warnings.
- **Built for real enterprise density:** Collapsible semantic tiers, boundary port spreading, Sugiyama barycenter ordering, and staggered outer corridors keep 19-zone, 100+ rule configs legible.

---

## Core Workspace Views

### Visual Topology Studio & `.drawio` Export

Gateview maps every interface, VLAN, VPN tunnel, and floating rule into interactive layouts (Layered Spine, Concentric Trust Rings, Bus, Ring, Star, Tree, Hybrid, Sankey, Chord, and more). Dense configs automatically group into collapsible semantic tiers (`WAN / Edge`, `VPN`, `DMZ / Untrusted`, `User VLANs`, `App / Data Tier`, `Mgmt`). Switch between **Allow / Reachability**, **Trust Violations**, and **Blast Radius** projections, toggle Dark or Light themes, and export clean uncompressed `.drawio` diagrams directly from the toolbar.

<p align="center">
  <img src="docs/screenshots/topology-light.png" alt="Gateview visual topology studio in Light theme">
  <br>
  <sub>Light theme with collapsible semantic tiers, orthogonal outer hairpin corridors, and instant inspector overview.</sub>
</p>

### FreeBSD `pf`-Accurate Zone Matrix

Every `source -> destination` cell computes its live policy verdict (`ALLOW ALL`, `PARTIAL`, `BLOCKED`, or implicit `DENY`) with summarized port badges and pass/block rule counts. Click any cell to inspect backing rules in the side drawer or launch a pre-filled packet simulation.

<p align="center">
  <img src="docs/screenshots/zone-matrix.png" alt="Gateview Zone Matrix showing source-to-destination firewall verdicts across 18 VLANs and interfaces">
  <br>
  <sub>Zone Matrix showing exact source-to-destination policy verdicts and permitted port summaries.</sub>
</p>

### Packet Path Simulator

Trace any synthetic packet (`ingress interface`, `source IP`, `destination IP`, `protocol`, `destination port`) through NAT/RDR, Floating Rules, and Interface Rules. Gateview highlights the winning rule, explains why `quick` short-circuited later rules, and flags unresolved external aliases.

<p align="center">
  <img src="docs/screenshots/packet-tester.png" alt="Gateview Packet Tester tracing an IoT TCP 443 flow blocked by a floating quick RFC1918 isolation rule">
  <br>
  <sub>Packet Path Simulator tracing an IoT-to-Servers TCP/443 packet stopped by floating quick rule #4.</sub>
</p>

### Compliance Audits, What-If Sandbox & Lossless XML Write-Back

Audit firewall hygiene out of 100 across four selectable profiles: **Standard Hygiene**, **Cyber Insurance**, **CIS Benchmark**, and **PCI-DSS**. Record expiring risk acceptances with justification, run the **Safe-to-Prune** assistant to surface shadowed and disabled rules, or enter the **What-If Sandbox** to toggle, reorder, and delete rules in memory. When satisfied, click **Export Patched XML** to generate a lossless `config.xml` that preserves untouched OPNsense/pfSense sections and warns before LAN lockout.

<p align="center">
  <img src="docs/screenshots/whatif-sandbox.png" alt="Gateview Rules and Audit view with What-If Sandbox active, compliance findings, rule toggles, and Export Patched XML button">
  <br>
  <sub>Rules &amp; Audit view in What-If Sandbox mode with inline findings, Accept Risk controls, and lossless XML export.</sub>
</p>

### MSP Fleet Inventory, Snapshots & Drift Diffing

Register multiple client OPNsense targets, poll on a schedule, store snapshots in local SQLite, and diff any two captures rule-by-rule and alias-by-alias. Fire drift alerts to `ntfy`, Slack, or custom JSON webhooks, and export printable HTML-to-PDF reports or Markdown audit briefs.

<p align="center">
  <img src="docs/screenshots/fleet-snapshots.png" alt="Gateview Fleet and Snapshots view showing saved firewall snapshots and a live rule-by-rule diff drawer">
  <br>
  <sub>Saved snapshot history and side-by-side rule and alias diff viewer.</sub>
</p>

### Offline Geo-IP World Map & 3D Globe

Stream OPNsense filter logs (`/api/diagnostics/firewall/log`) or inspect built-in RFC 5737 demo traffic on a 100% offline 2D World Map or 3D Rotating Globe. Point `GATEVIEW_GEOIP_MMDB` at a local MaxMind `GeoLite2-Country.mmdb` file for offline country lookups. Click any country marker or summary chip to stage a blocklist, preview the diff, jump from any log row into Packet Tester via **Trace**, and push the managed `Gateview_GeoIP_Block` alias (and optional WAN block rule) to OPNsense on demand.

<p align="center">
  <img src="docs/screenshots/geoip-map.png" alt="Gateview Geo-IP 2D world map showing live allowed and blocked traffic arcs alongside a filterable log stream">
  <br>
  <sub>Offline 2D Geo-IP map with live log stream, country staging bar, and one-click Trace jump.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/geoip-globe.png" alt="Gateview Geo-IP 3D rotating globe showing traffic arcs across continents">
  <br>
  <sub>Interactive 3D Globe view with pause/spin controls, zoom, and live blocklist staging.</sub>
</p>

---

## Security Architecture

Gateview is engineered for sensitive firewall configs that should never leave your workstation:

| Control | How Gateview Enforces It |
|---|---|
| **Localhost-only bind** | Defaults to `127.0.0.1:8787` (override via `GATEVIEW_BIND`). |
| **Strict Content-Security-Policy** | `script-src 'self'` with zero `'unsafe-inline'` scripts on the console, plus SHA-256 hash CSP on exported HTML reports. |
| **CSRF protection** | Per-boot random `X-Gateview-Token` required on every mutating route (`POST`, `PUT`, `DELETE`). |
| **API key confinement** | OPNsense API key file reads are confined inside `~/.config/gateview/` (`%USERPROFILE%\.config\gateview\` on Windows). |
| **Explicit TLS opt-in** | Certificate verification stays enabled unless `insecure_tls` is explicitly checked per firewall target. |
| **Safe SQLite migrations** | Transactional `schema_migrations` upgrades create an atomic `VACUUM INTO` backup before migrating legacy databases. |
| **Zero external requests** | All fonts, world geometry, icons, and scripts are embedded in the binary. Outbound calls happen only when you sync a configured firewall or trigger a webhook alert. |

---

## Installation & Quick Start

Download the latest release for your OS from [GitHub Releases](https://github.com/joshuadsutcliff/gateview/releases/latest):

| Platform | Package | Launch |
|---|---|---|
| **macOS** (Universal `arm64` + `x86_64`) | `Gateview-Mac-Universal-0.5.0.dmg` | Drag `Gateview.app` to Applications and open it. Signed with Apple Developer ID. |
| **macOS CLI** (Universal) | `Gateview-Mac-Universal-CLI-0.5.0.tar.gz` | Extract and run `./gateview`. |
| **Windows** (`x86_64`) | `Gateview-Windows-Portable-0.5.0.zip` | Extract and run `gateview.exe`. |
| **Linux** (`x86_64`) | `Gateview-Linux-Portable-0.5.0.tar.gz` | Extract and run `./gateview`. |

Starting Gateview launches the local HTTP server on `http://127.0.0.1:8787` and opens your default browser automatically. Launching it again while already running opens a new tab to the active server.

### Build from Source

Requires Rust (Edition 2024, `rustc >= 1.85`):

```bash
git clone https://github.com/joshuadsutcliff/gateview.git
cd gateview
cargo run --release -p gateview-server
```

---

## Configuration

| Environment Variable | Default | Purpose |
|---|---|---|
| `GATEVIEW_BIND` | `127.0.0.1:8787` | Listen address and port |
| `GATEVIEW_NO_BROWSER` | unset | Set to `1` to run headless without opening a browser window |
| `GATEVIEW_DATA_DIR` | `~/.local/share/gateview` | SQLite database directory (`%USERPROFILE%\.local\share\gateview` on Windows) |
| `GATEVIEW_GEOIP_MMDB` | unset | Path to a local MaxMind `GeoLite2-Country.mmdb` file for live public IP lookups |
| `GATEVIEW_OPNSENSE_URL` | unset | Optional OPNsense URL to seed on startup |
| `GATEVIEW_API_KEY_FILE` | `~/.config/gateview/opnsense.key` | Default OPNsense key file inside `~/.config/gateview/` |

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `1` – `6` | Switch views (Topology, Zone Matrix, Packet Tester, Rules & Audit, Fleet & Snaps, Geo-IP Live) |
| `/` | Focus the active filter or search input |
| `Esc` | Close open dialogs or drawers |
| `Alt + \` | Expand or collapse the left navigation rail |

---

## Workspace Architecture

```text
gateview/
├── crates/
│   ├── pf-core/           # Pure-Rust XML/API parsers, alias resolver, pf simulator, matrix, auditor, diff, XML patcher
│   └── gateview-server/   # Axum HTTP server, bundled SQLite migrations, OPNsense client, MMDB Geo-IP, reports
├── web/                   # Zero-dependency console UI (index.html, app.css, app.js, topology.js, geoip.js, theme.js, world-110m.js)
├── fixtures/              # Synthetic OPNsense, pfSense, and multi-VLAN test configs
└── docs/                  # Engine specs (pf-core-spec.md, xml-writeback.md) and screenshots
```

See the [Gateview Wiki](https://github.com/joshuadsutcliff/gateview/wiki) for full setup guides, compliance profile definitions, OPNsense API permissions, XML write-back safety checks, and troubleshooting.

## Testing

```bash
cargo test --workspace --no-fail-fast
```

## License

MIT. See [LICENSE](LICENSE).
