# Gateview: pf-core Design Specification

## Goal
Parse OPNsense and pfSense `config.xml` files (and live OPNsense REST API data) into a unified packet-filter model. Answer three operational questions locally without sending firewall data to a remote server:
1. What traffic can pass between every pair of interfaces and VLANs?
2. Given a test packet `(src_ip, dst_ip, protocol, dst_port, ingress_if)`, which exact rule matches and why?
3. Which rules are shadowed, duplicated, unused, or overly broad?

## Crate Layout
- `crates/pf-core`: Pure Rust library (`no_std`-friendly core types, zero HTTP/SQLite deps, WASM-compilable).
  - `model`: Canonical `FirewallSnapshot`, `Interface`, `Vlan`, `Alias`, `FilterRule`, `NatRule`, `RuleAction`, `AddressSpec`, `PortSpec`.
  - `parse::opnsense`: Parses OPNsense `config.xml` (legacy `<filter><rule>` and MVC `<OPNsense><Firewall><Filter>` sections, `<aliases>`, `<interfaces>`, `<vlans>`, `<nat>`).
  - `parse::pfsense`: Parses pfSense `config.xml` into the same canonical `FirewallSnapshot`.
  - `resolve`: Expands nested aliases (with cycle detection), interface networks (`lan`, `wan`, `opt1` -> CIDR), and port ranges.
  - `eval`: Simulates FreeBSD `pf` rule order:
    1. Inbound NAT / Port Forward (`rdr`) translation.
    2. Floating rules (respecting `quick` vs. last-match semantics and direction `in`/`out`).
    3. Interface group rules.
    4. Per-interface rules (first-match `quick` default in OPNsense/pfSense).
    5. Implicit default deny.
  - `audit`: Detects shadowed rules, duplicate rules, disabled rules, `any -> any` pass rules, and zero-hit rules (when live hit stats exist).
  - `matrix`: Builds the `Interface/VLAN x Interface/VLAN` reachability matrix with allowed port summaries.
- `crates/gateview-server`: Single local binary (`axum` + embedded static web UI + SQLite) bound to `127.0.0.1`.
  - Live OPNsense REST API client (`/api/firewall/filter/searchRule`, `/api/firewall/filter_util/ruleStats`, `/api/diagnostics/firewall/pf_states`).
  - SQLite snapshot store for multi-firewall MSP inventory and config diffs over time.
  - PDF / Markdown compliance audit export.
- `web/`: Modern interactive frontend (zone matrix, Nexus/KDE-style topology and flow graph, packet tester, rule audit table).
