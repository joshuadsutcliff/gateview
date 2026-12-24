# Changelog

All notable changes to Gateview are documented in this file.

## [0.9.0] - 2026-12-24

Major homelab and multi-vendor expansion: Policy Assertions, read-only `gateview --mcp`, DNS/DHCP hostname enrichment, Traffic-Weighted Topology with dead-rule decay, Rule Consolidation, External Exposure Board, full What-If rule authoring with experimental OPNsense rollback push, multi-vendor firewall parsers across 8 formats, official Docker packaging with fail-closed non-loopback auth, and sanitized Git-Ops drift backups.

### Added
- **Policy Assertions ("Firewall Unit Tests"):** Pure-Rust `PolicyAssertion` model and evaluator (`crates/pf-core/src/assertions.rs`), SQLite `policy_assertions_v2` migration, CSRF-protected `/api/assertions*` CRUD/import/run endpoints, live PASS-to-FAIL regression badges inside What-If Sandbox, and one-click **Save as Assertion** from Packet Tester.
- **Read-Only `gateview --mcp` Server:** Stdio JSON-RPC 2.0 MCP server exposing 9 strictly read-only tools (`get_snapshot_summary`, `get_zone_matrix`, `trace_packet`, `list_findings`, `diff_snapshots`, `run_whatif`, `explain_rule`, `run_assertions`, `get_exposure_board`) with `--snapshot-config <path>` (and `--snapshot-xml` alias), strict secret/host-note/path redaction, and zero DB file creation on read-only mounts.
- **DNS/DHCP Hostname Enrichment:** Extracts static DHCP mappings and Unbound overrides from XML, supports best-effort OPNsense API host lookup, adds SQLite `host_directory_v3` and `/api/hosts*` endpoints (supporting simple JSON, Pi-hole/DHCP exports, and Tailscale `status --json`), and surfaces hostnames across Topology, Packet Tester, NAT Swimlanes, Rules, Exposure Board, and Geo-IP logs.
- **Traffic-Weighted Topology & Dead-Rule Decay:** Scales topology edge widths logarithmically from live hit counts, styles sustained zero-hit rules across 30/60/90-day windows as dashed ghost edges (staying honest across OPNsense reboots and sparse snapshots), and adds Zero-Hit Decay filters in Rules & Audit and Safe-to-Prune.
- **Rule Consolidation Suggestions & External Exposure Board:** Detects mergeable adjacent rules safely without crossing conflicting blocks (`consolidate.rs`) with one-click What-If preview, and summarizes all WAN-reachable NAT/filter paths by risk tier (`exposure.rs`).
- **Live Rule Authoring & Experimental OPNsense Rollback Push:** Adds inline rule creation and field editing inside What-If Sandbox, full-field lossless `config.xml` write-back (`write_xml.rs`), pre-flight safety gates (`push_plan.rs`), SQLite `push_audit_log_v4`, and staged OPNsense MVC push with a 60-second confirm-or-revert rollback timer gated behind `GATEVIEW_ENABLE_LIVE_PUSH=1` (`Experimental`, off by default).
- **Multi-Vendor Config Auto-Detection (8 Formats):** Pure-Rust parsers and synthetic fixtures for **UniFi Zone-Based Firewall** (`.json`), **MikroTik RouterOS** (`.rsc`), **EdgeRouter / VyOS** (`config.boot`), **Proxmox VE Firewall** (`.fw`), **Linux `nftables` / `ufw`** (`.nft`, `.rules`), and **Tailscale ACL / Grants** (`.hujson`), alongside OPNsense and pfSense XML via `/api/upload-config` and `--snapshot-config`.
- **Official Headless Docker Container & Fail-Closed Non-Loopback Auth:** Multi-stage cross-compiling `Dockerfile` (non-root UID `10001`, read-only rootfs compatible, `/api/health`), `docker-compose.yml`, `docs/docker-deployment.md`, and fail-closed non-loopback auth (`GATEVIEW_AUTH_TOKEN` Bearer + HMAC-signed `HttpOnly; SameSite=Strict` session cookies with OS CSPRNG via `getrandom`, or `GATEVIEW_TRUST_PROXY_USER_HEADER`).
- **Sanitized Git-Ops Drift Backups:** Pure-Rust `sanitize_xml.rs` secret redaction (passwords, hashes, private keys, PSKs, API keys, cookies), SQLite `gitops_settings_v5`, path-confined `gitops.rs` commits with subprocess timeouts and stale `.git/*.lock` recovery, and a Git-Ops card in Fleet & Snaps.

### Hardening & 24/7 Reliability
- Same-UTC-day unchanged poll coalescing, bounded auto-snapshot retention (`180` per host preserving active, manual XML, and target-latest rows), `push_audit_log` retention (`500` rows), panic-isolated scheduled polling, and expired-session / post-restart What-If edit preservation.
- Verified `102/102` automated tests (`61` `pf-core`, `35` `gateview-server`, `6` `mcp_e2e`), real `v0.5.0 -> v0.9.0` (`v1 -> v5`) SQLite migration, and hardened `linux/amd64` Docker smoke suite.

### Known Limits
- Live OPNsense rule push and rollback are verified against mock HTTP fault harnesses and gated behind `GATEVIEW_ENABLE_LIVE_PUSH=1` (`Experimental`) until exercised on live OPNsense 26.x hardware.
- Lossless XML write-back applies to OPNsense and pfSense XML snapshots; live push targets OPNsense MVC APIs only. Other vendor configs operate in read-only analysis and in-memory What-If mode.
- Remote Git-Ops SSH `auto_push` is opt-in (`false` by default) and has not been tested against live remote SSH servers.

## [0.5.0] - 2026-12-24

First tagged GitHub release of Gateview, consolidating the core `pf` engine, console UI/UX overhaul, topology visualization rebuild, Geo-IP live traffic workspace, lossless XML write-back, and MSP fleet management.

### Added
- **Core `pf-core` Engine**: Pure-Rust OPNsense and pfSense XML parser, OPNsense 26.1 REST API parser, nested alias resolver with cycle detection, ordered FreeBSD `pf` packet simulator (floating `quick` rules, per-interface rules, NAT port-forward rewrites), reachability zone matrix, and snapshot diff engine.
- **Compliance & What-If Sandbox**: Four audit profiles (Standard Hygiene, Cyber Insurance, CIS Benchmark, PCI-DSS), expiring risk acceptances, Safe-to-Prune assistant, and in-memory What-If Sandbox with live score and matrix deltas.
- **Lossless XML Write-Back**: `patch_config_xml` patches rule toggles, reorders, and pruning back into original OPNsense/pfSense `config.xml` files while preserving untouched sections and emitting anti-lockout warnings.
- **Topology Visualization Overhaul**: Zero-dependency JS layout and routing engine with boundary port spreading (`edgeports`), Sugiyama barycenter ordering, staggered outer hairpin corridors, deterministic AABB overlap resolution, collapsible semantic tiers for dense configs, multi-view projections (`Allow / Reachability`, `Trust Violations`, `Blast Radius`), reduced-motion support, and uncompressed `html=0` `.drawio` export.
- **Geo-IP & Live Traffic**: Offline 2D World Map and 3D Rotating Globe with local MaxMind MMDB lookup (`GATEVIEW_GEOIP_MMDB`), RFC 5737 demo traffic, country/continent staging UX with diff preview, Packet Tester jump-to-explain, and managed `Gateview_GeoIP_Block` alias/rule push to OPNsense.
- **MSP Fleet & Reporting**: Multi-client target inventory, scheduled polling, drift alerts (`ntfy`, Slack, JSON webhooks), SQLite snapshot history with transactional `schema_migrations` and `VACUUM INTO` backups, printable HTML-to-PDF reports, and Markdown briefs.

### Security & Hardening
- Local-only bind (`127.0.0.1:8787` default) with zero external CDN requests.
- Externalized `web/theme.js`, `web/app.css`, and `web/app.js` to enforce strict `script-src 'self'` CSP without `'unsafe-inline'`, plus SHA-256 CSP for printable reports.
- Per-boot random `X-Gateview-Token` CSRF header on mutating routes, `~/.config/gateview/` API key file confinement, opt-in TLS bypass, Brotli/gzip compression, weak ETags (`304 Not Modified`), and pooled `reqwest::Client` instances with `5s` connect timeouts.
