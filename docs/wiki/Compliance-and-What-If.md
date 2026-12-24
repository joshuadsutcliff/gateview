# Compliance Audits and What-If Sandbox

Gateview audits firewall rulebases out of 100 and lets you test changes in memory before touching a production appliance.

![Gateview Rules and Audit in What-If Sandbox mode](../screenshots/whatif-sandbox.png)

## Compliance Profiles

Select a profile from the top-left dropdown in **Rules & Audit**:

- **Standard Hygiene:** Flags shadowed/unreachable rules, CIDR and port-range subset shadowing, WAN allow-any rules, unresolved external aliases, disabled rules, and zero-hit rules on live API snapshots.
- **Cyber Insurance:** Adds strict checks for exposed remote administration ports on WAN (RDP `3389`, SSH `22`, SMB `445`, WinRM) and unlogged block rules.
- **CIS Benchmark:** Enforces explicit logging on block/reject rules and strict ingress hygiene.
- **PCI-DSS:** Flags unrestricted egress (`any -> any`) from sensitive segments, cleartext protocols, and missing WAN logging.

## Risk Acceptances

Not every audit finding should be removed immediately. Click **Accept Risk** on any finding card to record:

- The rule ID and finding code
- A business justification
- The reviewer name (`accepted_by`)
- An optional expiration date (`YYYY-MM-DD`)

Active acceptances suppress the finding from the active score until expiration. Expired acceptances automatically resurface so stale exceptions are reviewed.

## Safe-to-Prune Assistant

Click **Safe-to-Prune** to group disabled rules and rules provably shadowed by earlier `quick` rules (including CIDR-subset and port-range-subset shadowing). Use this list as a starting point for rulebase cleanup inside the What-If Sandbox.

## What-If Sandbox

Click **What-If Sandbox** to enter in-memory simulation mode:

- Toggle rules on or off with checkboxes.
- Reorder rules with the up/down arrows.
- Remove shadowed or obsolete rules.

Gateview recalculates the compliance score, resolved/new findings, and zone matrix deltas live without touching your firewall. When you are ready to apply offline changes, click **Export Patched XML**.
