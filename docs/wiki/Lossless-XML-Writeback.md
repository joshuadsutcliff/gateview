# Lossless XML Write-Back

When your active snapshot came from an uploaded OPNsense or pfSense `config.xml`, Gateview stores the original raw XML locally in SQLite so the What-If Sandbox can export a lossless patched config.

## How `patch_config_xml` Works

Gateview does not regenerate the entire firewall XML from scratch. Instead, `crates/pf-core/src/write_xml.rs` patches only the `<filter>` rule nodes inside the original document:

- Preserves untouched sections byte-for-byte: `<system>`, `<interfaces>`, `<vlans>`, `<aliases>`, `<nat>`, `<dhcpd>`, `<unbound>`, `<openvpn>`, `<wireguard>`, `<cert>`, and plugin blocks.
- Applies rule enable/disable toggles (`<disabled/>`), rule reordering, and rule removals cleanly.
- Re-parses the patched XML through `parse_config_xml` before returning the download so syntax errors are caught immediately.

## Anti-Lockout Safety Checks

Before offering the download, Gateview validates the resulting rulebase and surfaces explicit warnings if:

- A `lan` interface exists and is enabled, but no enabled pass rule remains on `lan` (potential admin lockout).
- Every firewall rule in the patched config has been disabled or removed.

If a warning triggers, Gateview opens a confirmation dialog explaining the exact risk before permitting **Download Anyway**.

## Safe Deployment Workflow

1. Take a fresh OPNsense/pfSense backup and upload it into Gateview.
2. Make edits inside **What-If Sandbox** and verify the score, findings, and Packet Tester traces.
3. Click **Export Patched XML** and inspect the diff against your original `config.xml` (`diff -u original.xml patched.xml`).
4. Restore the patched XML through OPNsense (**System > Configuration > Backups > Restore**) or pfSense (**Diagnostics > Backup & Restore**) during a maintenance window with console or out-of-band access available.

For low-level XML node rules and edge cases, see [docs/xml-writeback.md](https://github.com/joshuadsutcliff/gateview/blob/main/docs/xml-writeback.md).
