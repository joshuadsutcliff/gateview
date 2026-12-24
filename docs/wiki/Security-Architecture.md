# Security Architecture

Firewall configurations reveal internal network topology, management subnets, VPN endpoints, and port forwards. Gateview is built as a local workstation instrument so configs never traverse third-party servers.

## Trust Boundaries

1. **Loopback-Only HTTP Server**
   - `gateview-server` binds to `127.0.0.1:8787` by default (`GATEVIEW_BIND` can override if you intentionally run behind an authenticated tunnel).
   - No background telemetry, update checks, or analytics requests are ever made.

2. **Strict Content-Security-Policy**
   - All frontend assets (`web/index.html`, `web/app.css`, `web/app.js`, `web/theme.js`, `web/topology.js`, `web/geoip.js`, `web/world-110m.js`) are compiled directly into the Rust binary via `include_str!`.
   - The console serves:
     `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'`
   - Exported HTML reports serve a locked-down `default-src 'none'` policy with an explicit SHA-256 hash for the single print-button handler.
   - Exported `.drawio` diagrams emit plain-text `html=0` labels to prevent HTML/SVG script injection when opened in draw.io.

3. **Per-Boot CSRF Protection**
   - On startup, Gateview generates a cryptographically random token and injects it into `<meta name="gateview-csrf">`.
   - Every mutating API endpoint (`POST`, `PUT`, `DELETE`) requires an exact `X-Gateview-Token` header match, blocking cross-origin local-host CSRF attacks from other browser tabs.

4. **API Key Confinement**
   - OPNsense key files referenced by fleet targets or one-off syncs are canonicalized and confined inside `~/.config/gateview/` (`%USERPROFILE%\.config\gateview\` on Windows). Path traversal outside that directory is rejected.

5. **TLS and Transport Hygiene**
   - Uses pure-Rust `rustls` with Mozilla root certificates (`webpki-roots`).
   - Pooled `reqwest::Client` instances enforce a `5s` connect timeout.
   - Skipping certificate verification requires explicit per-target opt-in (`insecure_tls: true`).
   - Transport errors walk `std::error::Error::source()` to surface actionable self-signed TLS, DNS, timeout, or connection-refused diagnostics.

6. **Transactional SQLite Migrations**
   - `crates/gateview-server/src/db.rs` tracks schema versions in `schema_migrations`.
   - Before upgrading a legacy `v0` database on disk, Gateview runs an atomic `VACUUM INTO` backup to a sibling `.bak` file (replacing stale/empty temp files cleanly and preserving non-empty backups).
