# Policy Assertions and Read-Only MCP

Gateview `v0.9.0` introduces saved **Policy Assertions** ("Firewall Unit Tests") and a strictly **read-only `gateview --mcp`** stdio server so coding agents can answer firewall questions with deterministic `pf-core` traces instead of guessing.

![Gateview Policy Assertions and What-If Sandbox](../screenshots/assertions-whatif.png)

## Policy Assertions (Firewall Unit Tests)

Every assertion defines an expected verdict for a synthetic flow:

- `name` (plain-English label, for example `Block IoT to Management`)
- `src_zone` (interface ID or display name), `src_ip`, `dst_ip`, `protocol` (`tcp`, `udp`, `icmp`, or `any`), optional `dst_port`
- `expected_action` (`Pass` or `Block`)

### Workflows

1. **One-click capture from Packet Tester:** Run any packet trace in **Packet Tester** and click **Save as Assertion** to lock that verified path in SQLite (`policy_assertions`).
2. **Live What-If regression checks:** Toggle, reorder, create, or delete rules inside **What-If Sandbox**. Gateview recalculates every assertion live and highlights any `PASS -> FAIL` regression before you export XML or stage a push.
3. **Import and export suites:** Share or version-control assertion sets as validated JSON via **Rules & Audit** or `POST /api/assertions/import`.

## Read-Only `gateview --mcp` Server

Run Gateview as a local stdio JSON-RPC 2.0 MCP server (never starts HTTP, never opens a browser, writes diagnostics only to `stderr`, and never creates or mutates SQLite files):

```bash
# Query your saved Gateview SQLite database (read-only)
gateview --mcp

# Inspect any supported firewall config directly with zero database
gateview --mcp --snapshot-config /path/to/config.xml
gateview --mcp --snapshot-config /path/to/tailscale-policy.hujson
```

### Exposed Read-Only Tools (9)

| Tool | Purpose |
|---|---|
| `get_snapshot_summary` | Active snapshot metadata, compliance score, counts, and saved snapshot list |
| `get_zone_matrix` | Full or filtered `source -> destination` reachability matrix |
| `trace_packet` | FreeBSD `pf` packet simulation with NAT/RDR, winning rule trace, and resolved hostnames |
| `list_findings` | Compliance findings (`standard`, `cyber_insurance`, `cis`, `pci_dss`) with active risk acceptances |
| `diff_snapshots` | Rule and alias diff between two snapshot IDs |
| `run_whatif` | Purely in-memory rule edit simulation returning score, finding, and assertion deltas |
| `explain_rule` | Full breakdown of a rule by order/ID, expanded aliases, shadow status, and findings |
| `run_assertions` | Evaluate saved or ad-hoc `PolicyAssertion` items against the active snapshot |
| `get_exposure_board` | External Exposure Board summarizing WAN-reachable NAT/filter paths and risk tiers |

### Security Guarantees in `--mcp` Mode

- Zero live OPNsense push, Git-Ops commit, or auth mutation tools are exposed over MCP.
- OPNsense API key files, secret values, local filesystem paths (`--snapshot-config`), and host directory notes are strictly redacted from responses.
- Ignores `GATEVIEW_BIND` and `GATEVIEW_AUTH_TOKEN` because no HTTP socket opens.
