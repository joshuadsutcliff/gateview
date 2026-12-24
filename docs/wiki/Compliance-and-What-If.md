# Compliance Audits, Exposure Board, Consolidation, and What-If

Gateview audits firewall rulebases out of 100, maps externally exposed WAN services, proposes safe rule merges, and lets you author and test rule changes in memory before touching production.

![Gateview External Exposure Board](../screenshots/exposure-board.png)

## Compliance Profiles

Select a profile from **Rules & Audit**:

- **Standard Hygiene:** Shadowed/unreachable rules, CIDR and port-range subset shadowing, WAN allow-any rules, unresolved external aliases, disabled rules, and zero-hit rules on live API snapshots.
- **Cyber Insurance:** Exposed remote administration ports on WAN (RDP `3389`, SSH `22`, SMB `445`, WinRM) and unlogged block rules.
- **CIS Benchmark:** Explicit logging on block/reject rules and strict ingress hygiene.
- **PCI-DSS:** Unrestricted egress (`any -> any`) from sensitive segments, cleartext protocols, and missing WAN logging.

## External Exposure Board

Open **External Exposure** inside **Rules & Audit** to see every path reachable from WAN or untrusted zones:

- Correlates inbound NAT/RDR port forwards with matching WAN pass rules and resolved hostnames.
- Flags high-risk exposed ports (`22`, `3389`, `445`, `5900`, `23`, `80`, `21`, database ports), logging gaps, and whether Geo-IP blocking sits ahead of the rule.
- Assigns a clear risk tier (`Critical`, `High`, `Medium`, `Low`) with one-click **Trace Packet** and **Inspect Rule** jumps.

## Rule Consolidation & Zero-Hit Decay

- **Safe Rule Consolidation:** Detects adjacent rules on the same interface, action, direction, quick flag, source, and destination that differ only by port or host IP without crossing an intervening conflicting rule. Click **Preview in What-If** to verify exact score and assertion deltas in memory.
- **Zero-Hit Decay:** Filter by 30d, 60d, 90d, or Any Zero-Hit across historical snapshots. Decay stays honest across OPNsense reboots and missing stats (`Unknown` when hit counts are absent).

## What-If Sandbox, Rule Authoring & Experimental Live Push

Click **What-If Sandbox** to:

- Toggle, reorder, delete, **create new rules**, or **edit rule fields inline**.
- Watch live **Policy Assertion deltas** (`PASS -> FAIL` regressions highlighted immediately), Compliance Score deltas, External Exposure deltas, and Zone Matrix updates.
- Click **Export Patched XML** on OPNsense or pfSense XML snapshots for lossless write-back with anti-lockout checks.
- Click **Push Live (Experimental)** on live OPNsense MVC snapshots to inspect a dry-run diff and pre-flight safety checklist. Live mutations (`/api/whatif/push-apply`) are disabled by default and require `GATEVIEW_ENABLE_LIVE_PUSH=1`, using OPNsense's 60-second confirm-or-auto-revert rollback window and recording every push in SQLite `push_audit_log`.
