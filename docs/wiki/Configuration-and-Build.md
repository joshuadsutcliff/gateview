# Configuration, API, and Build from Source

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `GATEVIEW_BIND` | `127.0.0.1:8787` | Socket address for the local HTTP server |
| `GATEVIEW_NO_BROWSER` | unset | Set to `1` to disable automatic browser launch |
| `GATEVIEW_DATA_DIR` | `~/.local/share/gateview` | Directory for `gateview.db` and migration backups |
| `GATEVIEW_GEOIP_MMDB` | unset | Explicit path to MaxMind `GeoLite2-Country.mmdb` |
| `GATEVIEW_OPNSENSE_URL` | unset | Optional OPNsense URL seeded into fleet targets on startup |
| `GATEVIEW_API_KEY_FILE` | `~/.config/gateview/opnsense.key` | Default API key file paired with `GATEVIEW_OPNSENSE_URL` |

## Local HTTP API Routes

All mutating routes (`POST`, `PUT`, `DELETE`) require the `X-Gateview-Token` header from `<meta name="gateview-csrf">`.

- `GET /api/snapshot?profile=<standard|cyber_insurance|cis|pci_dss>`: Active snapshot, audit report, zone matrix, and topology graph
- `POST /api/upload-xml`: Upload OPNsense or pfSense `config.xml` (up to 32 MB)
- `POST /api/connect-opnsense`: Sync live OPNsense REST API snapshot
- `POST /api/simulate`: Run FreeBSD `pf` packet trace
- `POST /api/whatif`: Compute in-memory rule edit score and matrix delta
- `POST /api/xml/export`: Export lossless patched `config.xml` with anti-lockout warnings
- `GET /api/live/traffic` (and `/api/geoip/traffic`): Live OPNsense filter logs or `?demo=1` RFC 5737 traffic
- `GET|PUT /api/geoip/blocklist`, `POST /api/geoip/push-opnsense`: Manage staged Geo-IP countries and push `Gateview_GeoIP_Block`
- `GET /api/snapshots`, `POST /api/snapshots/{id}/select`, `DELETE /api/snapshots/{id}`, `GET /api/diff`: Snapshot history and diff engine
- `GET|POST /api/targets`, `POST /api/targets/sync-all`, `POST /api/targets/{id}/sync`, `DELETE /api/targets/{id}`: MSP fleet targets
- `GET|POST /api/acceptances`, `DELETE /api/acceptances/{id}`: Risk acceptances
- `GET|PUT /api/alerts/config`, `POST /api/alerts/test`: Drift alert webhooks
- `GET /api/export/markdown`, `GET /api/export/report`: Markdown and printable HTML reports

## Building from Source

Requires Rust Edition 2024 (`rustc >= 1.85`).

```bash
git clone https://github.com/joshuadsutcliff/gateview.git
cd gateview

# Run the full test suite (33 tests across pf-core and gateview-server)
cargo test --workspace --no-fail-fast

# Build optimized release binary
cargo build --release -p gateview-server

# Run locally
./target/release/gateview-server
```

### Cross-Compiling Portable Binaries (macOS Host)

```bash
# macOS Universal (Apple Silicon + Intel)
cargo build --release --target aarch64-apple-darwin -p gateview-server
cargo build --release --target x86_64-apple-darwin -p gateview-server
lipo -create \
  target/aarch64-apple-darwin/release/gateview-server \
  target/x86_64-apple-darwin/release/gateview-server \
  -output dist/gateview-macos-universal

# Windows x64 (using Homebrew mingw-w64)
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
RUSTFLAGS="-C link-arg=-static-libgcc -C link-arg=-Wl,-Bstatic -C link-arg=-lwinpthread -C link-arg=-Wl,-Bdynamic" \
cargo build --release --target x86_64-pc-windows-gnu -p gateview-server
```
