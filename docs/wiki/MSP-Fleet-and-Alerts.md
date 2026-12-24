# MSP Fleet, Snapshots, and Drift Alerts

The **Fleet & Snaps** workspace lets firewall administrators and MSP engineers manage multiple OPNsense appliances from a single local SQLite database.

![Gateview Fleet and Snapshots Diff Viewer](../screenshots/fleet-snapshots.png)

## Enrolling Fleet Targets

1. Save each client's OPNsense API key file inside `~/.config/gateview/` (for example `~/.config/gateview/client-a.key`).
2. Open **Fleet & Snaps > Fleet & Drift** and add a target with:
   - Client name and optional site name
   - OPNsense base URL (`https://...`)
   - Key filename inside `~/.config/gateview/`
   - Poll interval in minutes (`0` for manual-only sync)
   - Explicit TLS opt-in only when self-signed certificates are used
3. Click **Sync All** or let the background scheduler (runs every 60 seconds) poll due targets automatically.

## Snapshot History and Diffing

Every XML upload and live API sync saves an immutable snapshot in SQLite (`gateview.db`).

1. Switch to **Snapshots & Diff**.
2. Pick any two snapshots in the **Compare** dropdowns and click **Run Diff**.
3. The **Snapshot Diff Viewer** lists added rules (`+`), removed rules (`-`), modified rules (`~`), and alias deltas (`+added/-removed`).

## Drift Alerts (`ntfy`, Slack, JSON Webhooks)

Configure outbound webhook alerts in **Fleet & Snaps** to receive notifications when a scheduled poll detects rule or alias drift, or when a firewall's compliance score drops below your threshold:

- **ntfy:** Point at your self-hosted or public `ntfy` topic URL.
- **Slack:** Paste an Incoming Webhook URL.
- **Custom JSON:** Sends a structured JSON payload containing client name, hostname, score delta, and rule diff counts.

Click **Send Test** to verify webhook delivery before saving.

## Report Exports

From **Export** in the command strip, generate:

- **HTML / PDF Audit Report (`/api/export/report`):** Self-contained, print-ready executive and technical audit report locked down with a SHA-256 script CSP.
- **Markdown Audit Brief (`/api/export/markdown`):** Clean Markdown summary suitable for Obsidian, tickets, or Git repositories.
- **`.drawio` Topology Diagram:** Native uncompressed diagram for architectural docs.
