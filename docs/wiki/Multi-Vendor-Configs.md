# Multi-Vendor Firewall Configs

Gateview `v0.9.0` auto-detects and parses 8 firewall and policy formats directly in pure Rust (`crates/pf-core/src/parse_config.rs`) with zero external dependencies.

![Gateview Multi-Vendor Topology analyzing Tailscale Policy](../screenshots/multivendor-tailscale.png)

## Supported Formats & Capabilities

| Vendor / Format | Extensions | Host Extraction | Topology, Matrix, Trace, Assertions, Audit & What-If | Lossless XML Write-Back | Live API Sync / Push |
|---|---|---|---|---|---|
| **OPNsense** | `.xml` | DHCP staticmaps + Unbound overrides | Full | Yes | Yes (live push is Experimental, opt-in) |
| **pfSense** | `.xml` | DHCP staticmaps + Unbound overrides | Full | Yes | Offline XML |
| **UniFi Zone-Based Firewall** | `.json` | Fixed IP client leases | Full | Read-only | Offline JSON |
| **MikroTik RouterOS** | `.rsc` | `/ip dhcp-server lease` | Full | Read-only | Offline `.rsc` |
| **EdgeRouter / VyOS** | `.boot`, `.conf` | DHCP `static-mapping` | Full | Read-only | Offline `config.boot` |
| **Proxmox VE Firewall** | `.fw` | Aliases & IPsets | Full | Read-only | Offline `.fw` |
| **Linux `nftables` / `ufw`** | `.nft`, `.rules`, `.txt` | Sets & rules | Full | Read-only | Offline export |
| **Tailscale ACLs / Grants** | `.hujson`, `.json` | `hosts` table | Full | Read-only | Offline HuJSON |

## Uploading Any Supported Config

1. Click **Connect / Upload** in the top-right command strip and open **Upload Config**.
2. Drop any supported `.xml`, `.json`, `.hujson`, `.rsc`, `.boot`, `.conf`, `.fw`, `.nft`, `.rules`, or `.txt` file.
3. Gateview auto-detects the vendor from file contents and filename hints, extracts interfaces/zones, aliases, NAT rules, filter rules, and hostnames, and renders the full workspace.

## Capability Honesty

Non-OPNsense and non-XML snapshots support the entire analysis workflow (Topology, `.drawio` export, Zone Matrix, Packet Tester, Policy Assertions, Compliance Audits, Rule Consolidation, External Exposure Board, in-memory What-If Sandbox, and `--mcp`). OPNsense-only write controls (**Export Patched XML** and **Push Live**) disable cleanly with an explicit read-only explanation instead of failing silently.

## Synthetic Sample Fixtures

Test configs for all vendors live in `fixtures/`:

- `fixtures/opnsense-sample.xml`, `fixtures/pfsense-sample.xml`, `fixtures/homelab-complex-test.xml`
- `fixtures/unifi-zbf-sample.json`
- `fixtures/mikrotik-sample.rsc`
- `fixtures/edgerouter-sample.boot`
- `fixtures/proxmox-sample.fw`
- `fixtures/nftables-sample.nft`
- `fixtures/tailscale-policy-sample.hujson`
