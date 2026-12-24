# Headless Docker Deployment Guide

Gateview ships an official multi-stage container image for 24/7 hosting on Raspberry Pi 5, Proxmox LXC/VM, or any Linux Docker host. The container runs as non-root user `gateview` (`UID 10001`, `GID 10001`) with a built-in `/api/health` probe and fail-closed authentication.

## Quick Start

1. Create a host directory for read-only OPNsense API keys (and optional `GeoLite2-Country.mmdb`):

```bash
mkdir -p ./config
chown -R 10001:10001 ./config
chmod 0700 ./config
```

2. Generate a random access token (16+ characters recommended; shorter tokens emit a startup warning, 48 hex chars recommended):

```bash
export GATEVIEW_AUTH_TOKEN="$(openssl rand -hex 24)"
```

3. Build and start the container:

```bash
docker compose up -d --build
```

4. Verify health and sign in:

```bash
curl -fsS http://127.0.0.1:8787/api/health
# {"status":"ok","version":"0.5.0"}
```

Open `http://127.0.0.1:8787/` in your browser. Gateview redirects unauthenticated browser requests to `/login` and mints a signed `HttpOnly; SameSite=Strict` session cookie (`gateview_session`) upon sign-in.

## Authentication Modes (Fail-Closed)

Gateview checks `GATEVIEW_BIND` at startup:

- **Loopback (`127.0.0.0/8`, `::1`, `localhost`):** Runs without a login gate unless an auth variable is explicitly set.
- **Non-loopback (default in Docker: `0.0.0.0:8787`):** Refuses to start (exit code `1`) unless you configure at least one guard below.

### Mode 1: Access Token (`GATEVIEW_AUTH_TOKEN`)

Best for direct LAN, Tailscale IP binding, or standalone homelab deployments.

- **Browser UI:** Sign in at `/login` with `GATEVIEW_AUTH_TOKEN`. Restarting the container rotates the server signing nonce and invalidates prior browser cookies.
- **API / scripts:** Send `Authorization: Bearer <token>` on `/api/*` requests. Mutating routes (`POST`, `PUT`, `DELETE`) also keep `X-Gateview-Token` CSRF protection; read the token from `<meta name="gateview-csrf">` on `GET /`.
- **HTTPS proxies:** Gateview automatically sets the `Secure` cookie attribute when `X-Forwarded-Proto: https` is present, or always when `GATEVIEW_COOKIE_SECURE=1`.

### Mode 2: Trusted Reverse Proxy Header (`GATEVIEW_TRUST_PROXY_USER_HEADER`)

Best for Tailscale Serve, Caddy, Traefik, or Authentik/Authelia setups that authenticate users before traffic reaches Gateview.

Example with Tailscale Serve:

```yaml
services:
  gateview:
    ports:
      - "127.0.0.1:8787:8787"
    environment:
      GATEVIEW_TRUST_PROXY_USER_HEADER: "Tailscale-User-Login"
      GATEVIEW_TRUSTED_PROXY_IPS: "172.16.0.0/12,127.0.0.1"
      GATEVIEW_COOKIE_SECURE: "1"
```

```bash
tailscale serve --bg http://127.0.0.1:8787
```

Security requirements for proxy header mode:

- Keep the host port bound to `127.0.0.1:8787:8787` so clients cannot bypass the reverse proxy.
- Gateview only trusts the configured identity header (and `X-Forwarded-Proto`) from peers listed in `GATEVIEW_TRUSTED_PROXY_IPS` (comma-separated IPs/CIDRs; defaults to loopback only when unset). Set your Docker bridge gateway/CIDR when running a host-side proxy in front of Compose.
- Configure your reverse proxy to strip any client-supplied copy of the header before forwarding.
- Gateview rejects duplicate copies of the trusted header, empty values, and standard HTTP headers (`Host`, `Cookie`, `Authorization`, `X-Forwarded-Proto`, etc.).

You can configure both `GATEVIEW_AUTH_TOKEN` and `GATEVIEW_TRUST_PROXY_USER_HEADER` together if you want browser SSO via Tailscale Serve and Bearer API access for automation.

## Volumes and UID 10001 Permissions

The container runs as `10001:10001` with a read-only root filesystem, `cap_drop: ALL`, and `no-new-privileges:true` in `docker-compose.yml`:

| Container Path | Purpose | Mode |
|---|---|---|
| `/data` | SQLite database (`gateview.db`) and pre-upgrade `.bak` backups | Read-write |
| `/gitops` | Confined Git-Ops drift backup repositories (`GATEVIEW_GITOPS_DIR`) | Read-write |
| `/home/gateview/.config/gateview` | OPNsense API key files (`key=...`, `secret=...`) and optional `GeoLite2-Country.mmdb` (or override path via `GATEVIEW_GEOIP_MMDB`) | Read-only (`:ro`) |
| `/tmp` | Ephemeral scratch space (`tmpfs`) for SQLite and `git` | Read-write (`noexec,nosuid`) |

If you switch `/data` or `/gitops` from named Docker volumes to host bind mounts, set ownership to `10001:10001` before starting:

```bash
mkdir -p /srv/gateview/data /srv/gateview/gitops /srv/gateview/config
chown -R 10001:10001 /srv/gateview/data /srv/gateview/gitops /srv/gateview/config
chmod 0750 /srv/gateview/data /srv/gateview/gitops
chmod 0700 /srv/gateview/config
chmod 0400 /srv/gateview/config/opnsense-apikey.txt
```

## Git-Ops Drift Backups and Optional Push

Gateview initializes a local Git repository inside `/gitops` (or a confined relative subdirectory configured in **Fleet & Snaps -> Git-Ops Drift Backups**) and writes:

- `<client>/<hostname>/config-sanitized.xml` (only when raw OPNsense/pfSense XML is stored; passwords, hashes, private keys, API keys, PSKs, SNMP communities, and XML comments are redacted before staging)
- `<client>/<hostname>/audit-brief.md` (security score, Policy Assertions, External Exposure summary, and findings)
- `<client>/<hostname>/snapshot-summary.json` (deterministic rule, zone, alias, assertion, and exposure summary)

Commits happen only when tracked files change. `auto_push` defaults to `false`.

To enable opt-in `auto_push` to a private remote repository:

1. Mount a host Git repository at `/gitops` owned by `10001:10001` with an `origin` remote already configured.
2. Mount a dedicated read-write deploy key (passphrase-less, restricted to the backup repo) and `known_hosts` read-only into `/home/gateview/.ssh`:

```yaml
volumes:
  - /srv/gateview/gitops:/gitops
  - /srv/gateview/ssh:/home/gateview/.ssh:ro
environment:
  GIT_SSH_COMMAND: "ssh -i /home/gateview/.ssh/id_ed25519 -o UserKnownHostsFile=/home/gateview/.ssh/known_hosts -o StrictHostKeyChecking=yes"
```

3. Enable **Auto-push to origin (opt-in)** in the **Git-Ops Drift Backups** card.

## Health Check and Read-Only MCP

- **Health endpoint:** `GET /api/health` returns `200 OK` with `{"status":"ok","version":"..."}` and zero snapshot, host, or credential data. It bypasses auth so Docker and orchestrators can probe liveness cleanly.
- **Read-only MCP mode:** `--mcp` runs over stdio without starting HTTP or requiring `GATEVIEW_AUTH_TOKEN`. You can query the SQLite database read-only via:

```bash
docker exec -i gateview gateview-server --mcp --db /data/gateview.db
```

## Multi-Arch Image Builds

```bash
docker buildx build --platform linux/amd64,linux/arm64 -t gateview:local .
```
