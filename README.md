# Gateview

Local-only Rust firewall analyzer and visual policy mapper for OPNsense and pfSense.

## Architecture
- `crates/pf-core`: Pure Rust XML parser, alias resolver, FreeBSD `pf` packet evaluator, reachability matrix builder, and rule auditor.
- `crates/gateview-server`: Local HTTP server (`127.0.0.1`) with embedded web UI, SQLite snapshot history, live OPNsense REST API sync, and PDF audit export.
- `web/`: Interactive zone matrix, topology graph, packet tester, and rule hygiene UI.

See `docs/pf-core-spec.md` for the core engine specification.
