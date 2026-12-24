# Geo-IP and Live Traffic

The **Geo-IP Live** workspace maps live OPNsense filter log events onto a 100% offline 2D World Map or 3D Rotating Globe and helps stage managed country blocklists.

![Gateview Geo-IP 2D World Map](../screenshots/geoip-map.png)

## 2D Map, 3D Globe, and Split View

- Switch between **Split**, **Map**, and **Logs** panes in the top toolbar.
- Toggle **2D** (flat equirectangular world map) or **3D** (interactive rotating globe with **Pause Spin** and zoom controls).
- Switch between **Live** (polls `/api/diagnostics/firewall/log` from the active OPNsense target) and **Demo** (built-in RFC 5737 synthetic probe traffic for offline testing and demos).

![Gateview Geo-IP 3D Rotating Globe](../screenshots/geoip-globe.png)

## Offline MaxMind MMDB Setup

Gateview never sends IP addresses to third-party Geo-IP APIs. To resolve live public IPs to countries locally:

1. Download `GeoLite2-Country.mmdb` (or `GeoIP2-Country.mmdb`) from MaxMind.
2. Place it at `~/.config/gateview/GeoLite2-Country.mmdb` (or `%USERPROFILE%\.config\gateview\GeoLite2-Country.mmdb` on Windows), or set `GATEVIEW_GEOIP_MMDB=/path/to/GeoLite2-Country.mmdb`.
3. Restart Gateview.

When no MMDB file is present, Gateview explicitly labels public IPs as `UNKNOWN` rather than guessing countries.

## Staging and Pushing `Gateview_GeoIP_Block`

1. Click any country marker on the map or click **Stage** on a country summary chip at the bottom bar.
2. Click **Trace** on any log row to jump straight into **Packet Tester** pre-filled with that source IP, destination IP, and port.
3. Click **Push...** to open the dry-run diff modal:
   - Inspect exact `added`, `removed`, and `unchanged` country codes against the live OPNsense `Gateview_GeoIP_Block` alias.
   - Choose **Alias only** or **Alias + WAN block rule** mode.
   - Copy the generated OPNsense API snippet or hold **Hold to Push Alias** to push directly to your configured OPNsense target.
