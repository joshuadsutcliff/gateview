# Troubleshooting and FAQ

## Live OPNsense Push Returns HTTP 403

Live firewall mutations (`/api/whatif/push-apply`, `/api/whatif/push-confirm`, and live `/api/geoip/push-opnsense`) are **Experimental** and disabled by default to prevent accidental lockouts. Dry-run planning (`push-plan`) and **Export Patched XML** work without the flag. To opt in, start Gateview with `GATEVIEW_ENABLE_LIVE_PUSH=1`.

## Gateview Refuses to Start on `0.0.0.0:8787`

Non-loopback binds fail closed by design. Set `GATEVIEW_AUTH_TOKEN` (16+ characters recommended) or `GATEVIEW_TRUST_PROXY_USER_HEADER` (for example `Tailscale-User-Login` behind Tailscale Serve), or bind `127.0.0.1:8787` for local-only use.

## OPNsense API Connection Fails With TLS Error

OPNsense uses a self-signed GUI certificate by default. Trust your internal CA on your workstation (recommended), or explicitly check **Allow self-signed / insecure TLS** on the target.

## Geo-IP Shows `UNKNOWN` for Public IPs

Gateview never sends IP addresses to external APIs. Place MaxMind's `GeoLite2-Country.mmdb` at `~/.config/gateview/GeoLite2-Country.mmdb` (or set `GATEVIEW_GEOIP_MMDB`) and restart Gateview.

## Session Expired While Editing in What-If Sandbox

Session cookies expire after 24 hours (or when a Docker container restarts with a fresh signing key). If your session expires while What-If Sandbox is active, Gateview preserves your in-memory edits and prompts you before reloading so work is not lost.

## Known Limits (`v0.9.0`)

- **Experimental live OPNsense push:** Verified thoroughly against mock HTTP fault harnesses (truncated bodies, concurrent pushes, aborted apply, rollback timers) and gated behind `GATEVIEW_ENABLE_LIVE_PUSH=1` until exercised on live OPNsense 26.x hardware.
- **Vendor write scope:** Lossless XML write-back supports OPNsense and pfSense XML snapshots; live push targets OPNsense MVC rules only. UniFi, MikroTik, EdgeRouter/VyOS, Proxmox, `nftables`/`ufw`, and Tailscale configs run in read-only analysis and in-memory What-If mode.
- **Git-Ops remote SSH push:** Local sanitized Git-Ops commits are fully verified (including UID `10001` Docker under read-only rootfs). Optional `auto_push` to a remote SSH repository defaults to `false` and has not been tested against live remote SSH servers.
- **Stateful runtime edge cases:** Offline analysis evaluates rule precedence and inbound NAT/RDR rewrites; live kernel state-table entries (`pfctl -ss`) are not simulated offline.
