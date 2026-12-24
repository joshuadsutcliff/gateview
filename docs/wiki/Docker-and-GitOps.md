# Docker Deployment and Git-Ops Drift Backups

Gateview `v0.9.0` ships an official multi-stage `Dockerfile`, `docker-compose.yml`, fail-closed non-loopback authentication, and sanitized Git-Ops drift commits for 24/7 Pi 5, Proxmox LXC, and Tailscale homelab hosting.

![Gateview Fleet, Push Audit, and Git-Ops Drift Backups](../screenshots/fleet-gitops.png)

## Fail-Closed Non-Loopback Auth

When `GATEVIEW_BIND` points to a loopback address (`127.0.0.1`, `::1`, `localhost`), Gateview opens with zero login prompt.

When `GATEVIEW_BIND` points to any non-loopback interface (such as `0.0.0.0:8787` inside Docker or a Tailscale IP), Gateview refuses to start unless you configure one of two authentication modes:

1. **Token + Cookie Auth (`GATEVIEW_AUTH_TOKEN`):**
   - Set a strong secret (16+ characters).
   - Browser sessions authenticate via `/login` (strict `script-src 'self'` CSP, HMAC-SHA256 signed `HttpOnly; SameSite=Strict` cookie with 24-hour TTL, OS CSPRNG via `getrandom`).
   - API clients authenticate via `Authorization: Bearer <token>`.
   - Expired cookies redirect cleanly to `/login?error=expired` while open What-If Sandbox tabs preserve unsaved edits and warn before reload.
2. **Trusted Reverse Proxy Header (`GATEVIEW_TRUST_PROXY_USER_HEADER`):**
   - For Tailscale Serve (`Tailscale-User-Login`) or Authelia/Authentik (`Remote-User`).
   - Requires a non-empty header on every request except `GET /api/health`.

## Hardened Container Quick Start

```bash
export GATEVIEW_AUTH_TOKEN="$(openssl rand -hex 32)"
docker compose up -d
curl -fsS http://127.0.0.1:8787/api/health
```

The container runs as non-root UID/GID `10001`, supports read-only root filesystems with `--cap-drop=ALL`, cross-compiles cleanly for `linux/amd64` and `linux/arm64`, and exposes `GET /api/health` for Docker `HEALTHCHECK`.

For complete volume permissions, Tailscale Serve examples, and reverse-proxy configs, see [docs/docker-deployment.md](https://github.com/joshuadsutcliff/gateview/blob/main/docs/docker-deployment.md).

## Sanitized Git-Ops Drift Backups

Configure a local Git-Ops repository under **Fleet & Snaps > Git-Ops Drift Backups** (confined strictly under `GATEVIEW_GITOPS_DIR` or `<data_dir>/gitops/`):

- **Automatic secret stripping (`sanitize_xml.rs`):** Redacts `<password>`, `<bcrypt-hash>`, `<md5-hash>`, `<prv>`, `<key>`, `<secret>`, `<apikeys>`, `<psk>`, `<privatekey>`, `<presharedkey>`, `<bindpw>`, `<auth_pass>`, `<community>`, OpenVPN static keys, PEM blocks, and sensitive attributes before writing `config-sanitized.xml`.
- **Per-host artifacts (`<client-slug>/<hostname>/`):** Writes `config-sanitized.xml` (for XML snapshots), `audit-brief.md` (with Policy Assertion and External Exposure summaries), and `snapshot-summary.json`. Non-XML vendors cleanly commit the two non-XML artifacts.
- **24/7 operational hygiene:** Enforces 30-second local git timeouts, 45-second push timeouts, symlink-safe recovery for stale (10m+) `.git/*.lock` files, and no-op skipping when tracked files did not change.
- **Opt-in remote push:** `auto_push` defaults to `false`. Remote SSH `auto_push` has not been tested against live remote SSH servers and should be verified in a staging repo before enabling.
