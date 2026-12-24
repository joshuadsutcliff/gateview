# Security Architecture

Firewall configurations reveal internal network topology, management subnets, VPN endpoints, and port forwards. Gateview is built as a local workstation and private homelab instrument so configs never traverse third-party servers.

## Trust Boundaries

1. **Loopback Default + Fail-Closed Non-Loopback Auth**
   - Binds to `127.0.0.1:8787` by default.
   - Refuses to start on any non-loopback address (`0.0.0.0:8787`, LAN, or Tailscale IP) unless `GATEVIEW_AUTH_TOKEN` or `GATEVIEW_TRUST_PROXY_USER_HEADER` is explicitly configured.
   - Uses OS CSPRNG (`getrandom`) on macOS, Linux, and Windows, constant-time token comparison, and HMAC-SHA256 signed `HttpOnly; SameSite=Strict` 24-hour session cookies.

2. **Strict Content-Security-Policy**
   - All frontend assets are compiled directly into the Rust binary via `include_str!`.
   - Both `/` and `/login` enforce `script-src 'self'` with zero `'unsafe-inline'` scripts.
   - Exported HTML reports serve `default-src 'none'` with a SHA-256 script hash.
   - Exported `.drawio` diagrams emit plain-text `html=0` labels.

3. **Per-Boot CSRF Protection**
   - Every mutating API route (`POST`, `PUT`, `DELETE`) requires an exact per-boot random `X-Gateview-Token` header match.

4. **Experimental Live-Push Gate & Pre-Flight Safety**
   - Live OPNsense mutations (`/api/whatif/push-apply`, `/api/whatif/push-confirm`, live `/api/geoip/push-opnsense`) are disabled by default (`HTTP 403`) unless `GATEVIEW_ENABLE_LIVE_PUSH=1` is set.
   - Dry-run planning stays always available, and live push blocks automatically on Policy Assertion regressions or anti-lockout warnings unless explicitly overridden.

5. **Read-Only MCP & Secret Redaction**
   - `gateview --mcp` exposes 9 read-only tools only (zero live push, Git-Ops, or auth mutations), opens SQLite read-only without creating files, and redacts API keys, local config paths, and host notes.

6. **Git-Ops Secret Sanitization & Path Confinement**
   - `sanitize_xml.rs` strips passwords, hashes, private keys, PSKs, API keys, cookies, PEM blocks, and comments before writing `config-sanitized.xml`, failing closed on malformed or DOCTYPE XML.
   - OPNsense API key files are confined to `~/.config/gateview/`; Git-Ops repos are confined to `GATEVIEW_GITOPS_DIR` (or `<data_dir>/gitops/`), rejecting path traversal, symlinks, and git flag injection.

7. **Transactional SQLite Migrations (`v0 -> v5`)**
   - `db.rs` runs incremental migrations in transactions with atomic `VACUUM INTO` backups (`gateview.db.v<N>.bak`) before schema upgrades and keeps `DELETE` journal mode so read-only `--mcp` mounts work cleanly.
