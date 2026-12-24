# Getting Started

Gateview opens with an embedded sample OPNsense snapshot so you can explore every workspace view immediately without connecting a live firewall.

## Option 1: Analyze an Offline `config.xml` Backup

1. Export a backup from OPNsense (**System > Configuration > Backups**) or pfSense (**Diagnostics > Backup & Restore**).
2. Click **Connect / Upload** in the top-right command strip.
3. Switch to the **Upload config.xml** tab, pick your client label, and select or drop the `.xml` file.
4. Gateview parses interfaces, VLANs, aliases, NAT port forwards, and filter rules into a new SQLite snapshot and loads it immediately.

Uploaded XML is stored locally inside your SQLite database so you can later export a lossless patched `config.xml` from the What-If Sandbox.

## Option 2: Connect to a Live OPNsense Firewall

1. In OPNsense, create a dedicated user under **System > Access > Users** and generate an API key/secret pair (`key=` and `secret=`).
2. Save the key file inside `~/.config/gateview/` (for example `~/.config/gateview/opnsense.key`) with `chmod 600`:

```ini
key=YOUR_OPNSENSE_API_KEY
secret=YOUR_OPNSENSE_API_SECRET
```

3. Click **Connect / Upload** in Gateview, enter your firewall URL (for example `https://192.168.1.1`), and supply either the confined key file path or paste credentials for a one-off sync.
4. Leave **Allow self-signed / insecure TLS** unchecked if your firewall uses a trusted certificate. Check it only for lab or self-signed LAN appliances.

## Navigating the Console

Use the left tactical icon rail or press keys `1` through `6`:

| Key | Workspace | Purpose |
|---|---|---|
| `1` | **Topology** | Visual zone graph, semantic tier drill-down, `.drawio` export |
| `2` | **Zone Matrix** | Source-to-destination `pf` policy matrix and cell rule inspector |
| `3` | **Packet Tester** | Synthetic packet trace across NAT, floating, and interface rules |
| `4` | **Rules & Audit** | Compliance scoring, risk acceptances, Safe-to-Prune, What-If Sandbox |
| `5` | **Fleet & Snaps** | Multi-client targets, scheduled polling, snapshot diffing, webhooks |
| `6` | **Geo-IP Live** | Offline 2D map, 3D globe, live log stream, Geo-IP alias staging |

Press `/` to focus search/filter boxes, `Esc` to dismiss modals and drawers, and `Alt + \` to expand or collapse the navigation rail.
