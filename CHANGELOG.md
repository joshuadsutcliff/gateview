# Changelog

All notable changes to Gateview are documented in this file.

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
