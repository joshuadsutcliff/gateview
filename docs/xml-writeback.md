# Gateview XML Write-Back Design

## Goal

Let engineers test firewall rule changes in the Gateview What-If Sandbox (toggle, reorder, prune) and export a validated, lossless `config.xml` that restores cleanly into OPNsense or pfSense.

## Phase 1: Lossless XML Patching (Implemented)

### Storage
- `snapshots.raw_xml` in SQLite stores the original uploaded `config.xml` verbatim alongside the parsed `FirewallSnapshot` JSON.
- `SnapshotBundle.has_raw_xml` tells the UI when XML write-back export is available.

### Patch Engine (`crates/pf-core/src/write_xml.rs`)
- `patch_config_xml(original_xml, edited_rules)` locates exact byte spans for:
  - Legacy `<filter>...</filter>` (`<rule>` elements)
  - OPNsense MVC `<OPNsense><Firewall><Filter><rules>...</rules>` (`<rule uuid="...">` elements)
- Everything outside those rule containers (`<system>`, `<interfaces>`, `<vlans>`, `<dhcpd>`, `<certs>`, `<ca>`, `<unbound>`, `<nat>`, `<aliases>`, `<wireguard>`, `<ipsec>`, plugin blocks, comments) stays byte-for-byte untouched.
- Non-`<rule>` children inside `<filter>` (such as pfSense `<separator>` blocks) stay intact.
- Existing rules keep their original XML sub-elements (`<tracker>`, `<created>`, `<updated>`, `<statetype>`, `<source>`, `<destination>`). Only changed fields (`enabled`/`<disabled/>`, `action`, `description`, `log`) are patched.
- Reordering emits the patched `<rule>` fragments in the sandbox order. Pruned rules are omitted. New rules serialize into standard legacy `<rule>` XML.

### Validation and Safety Guardrails
1. **Round-trip parse check:** Every patched XML passes through `parse_config_xml` before returning. Any parse error rejects the export.
2. **Anti-lockout check:** Warns if an enabled `lan` interface has zero remaining enabled `Pass` rules, or if all rules are disabled or removed. The UI asks for explicit confirmation before downloading when warnings are present.
3. **CSRF protection:** `POST /api/xml/export` requires the per-boot `X-Gateview-Token` header.

### Operator Restore Workflow
1. Upload a backup `config.xml` into Gateview.
2. Open **What-If Sandbox**, toggle, reorder, or prune rules, and verify the Score, Audit, and Matrix delta.
3. Click **Export Patched config.xml** to download `<hostname>-gateview-patched.xml`.
4. Apply on the firewall:
   - **OPNsense:** `System > Configuration > Backups > Restore` (optionally restrict restore area to `Firewall Rules`).
   - **pfSense:** `Diagnostics > Backup & Restore > Restore Backup` (optionally restrict restore area to `Firewall Rules`).

## Phase 2: Live OPNsense MVC Rule Push (Future)

OPNsense does not expose a full `config.xml` restore endpoint over the standard REST API. Direct live write-back targets the MVC Filter API instead:
- `POST /api/firewall/filter/setRule/{uuid}` for edits and enable/disable toggles.
- `POST /api/firewall/filter/addRule` and `POST /api/firewall/filter/delRule/{uuid}` for additions and pruning.
- `POST /api/firewall/filter/apply/{rollback_revision}` with OPNsense's built-in 60-second automatic rollback timer so a misconfigured rule cannot lock out the operator.
