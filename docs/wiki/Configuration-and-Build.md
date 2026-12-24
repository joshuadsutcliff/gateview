# Configuration, API, and Build from Source

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `GATEVIEW_BIND` | `127.0.0.1:8787` | Listen address and port (non-loopback requires auth) |
| `GATEVIEW_AUTH_TOKEN` | unset | Shared secret (16+ chars recommended) enabling Bearer and `/login` cookie auth |
| `GATEVIEW_TRUST_PROXY_USER_HEADER` | unset | Trusted reverse-proxy user header (e.g. `Tailscale-User-Login` or `Remote-User`) |
| `GATEVIEW_ENABLE_LIVE_PUSH` | unset | Set to `1` to opt into Experimental live OPNsense rule and Geo-IP push |
| `GATEVIEW_NO_BROWSER` | unset | Set to `1` to run headless without opening a browser |
| `GATEVIEW_DATA_DIR` | `~/.local/share/gateview` | SQLite database directory (`%USERPROFILE%\.local\share\gateview` on Windows) |
| `GATEVIEW_GITOPS_DIR` | `<data_dir>/gitops` | Confined root directory for sanitized Git-Ops drift repositories |
| `GATEVIEW_GEOIP_MMDB` | unset | Optional path to local MaxMind `GeoLite2-Country.mmdb` |
| `GATEVIEW_OPNSENSE_URL` | unset | Optional default OPNsense URL seeded on startup |
| `GATEVIEW_API_KEY_FILE` | `~/.config/gateview/opnsense.key` | Default OPNsense key file inside `~/.config/gateview/` |

## CLI Flags (`--mcp`)

```text
gateview [--mcp [--snapshot-config <path> | --snapshot-xml <path>] [--db <path>]]
```

## HTTP API Endpoints

Mutating routes (`POST`, `PUT`, `DELETE`) require `X-Gateview-Token`.

- `GET /api/health`: Unauthenticated health probe (`{"status":"ok","version":"0.9.0"}`)
- `GET /login`, `POST /api/auth/login`, `POST /api/auth/logout`: Auth session lifecycle
- `GET /api/snapshot`, `POST /api/upload-config` (and `/api/upload-xml`), `POST /api/connect-opnsense`: Snapshot ingestion and workspace bundle
- `POST /api/simulate`, `POST /api/whatif`, `POST /api/xml/export`: Packet trace, What-If simulation, lossless XML export
- `GET|POST /api/assertions`, `PUT|DELETE /api/assertions/{id}`, `POST /api/assertions/run`, `POST /api/assertions/import`: Policy Assertions
- `GET /api/hosts`, `POST /api/hosts/import`, `DELETE /api/hosts/{ip}`: DNS/DHCP Host Directory
- `POST /api/whatif/push-plan`, `POST /api/whatif/push-apply`, `POST /api/whatif/push-confirm`, `POST /api/whatif/push-probe`, `GET /api/push-audit`: Staged OPNsense push and rollback audit
- `GET|PUT /api/gitops/config`, `POST /api/gitops/run`: Sanitized Git-Ops drift backups
- `GET /api/live/traffic`, `GET|PUT /api/geoip/blocklist`, `POST /api/geoip/push-opnsense`: Geo-IP live logs and staging
- `GET /api/snapshots`, `POST /api/snapshots/{id}/select`, `DELETE /api/snapshots/{id}`, `GET /api/diff`: Snapshot history and diffing
- `GET|POST /api/targets`, `POST /api/targets/sync-all`, `POST /api/targets/{id}/sync`, `DELETE /api/targets/{id}`: MSP fleet
- `GET|POST /api/acceptances`, `DELETE /api/acceptances/{id}`, `GET|PUT /api/alerts/config`, `POST /api/alerts/test`: Risk acceptances and webhooks
- `GET /api/export/markdown`, `GET /api/export/report`: Audit briefs and printable HTML reports

## Building and Testing from Source

Requires Rust Edition 2024 (`rustc >= 1.85`):

```bash
git clone https://github.com/joshuadsutcliff/gateview.git
cd gateview
cargo test --workspace --no-fail-fast   # 102 automated tests
cargo build --release -p gateview-server
```
