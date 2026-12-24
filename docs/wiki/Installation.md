# Installation

Gateview ships as self-contained binaries for macOS, Windows, and Linux. Every build embeds the web console, bundled SQLite, and pure-Rust TLS (`rustls`), so no Node.js runtime, browser extension, or external database is required.

## Download Packages (`v0.5.0`)

Get release artifacts from [GitHub Releases](https://github.com/joshuadsutcliff/gateview/releases/latest):

| Platform | Architecture | Asset | Notes |
|---|---|---|---|
| **macOS** | Universal (`arm64` + `x86_64`) | `Gateview-Mac-Universal-0.5.0.dmg` | Signed with Apple Developer ID. Drag `Gateview.app` to Applications. |
| **macOS CLI** | Universal (`arm64` + `x86_64`) | `Gateview-Mac-Universal-CLI-0.5.0.tar.gz` | Single `gateview` executable for terminal or headless use. |
| **Windows** | `x86_64` | `Gateview-Windows-Portable-0.5.0.zip` | Extract and run `gateview.exe`. Statically linked runtime. |
| **Linux** | `x86_64` | `Gateview-Linux-Portable-0.5.0.tar.gz` | Extract and run `./gateview`. |
| **Checksums** | All | `SHA256SUMS.txt` | SHA-256 digests for every release asset. |

## Verify Checksums

### macOS and Linux

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

### Windows (PowerShell)

```powershell
Get-FileHash .\Gateview-Windows-Portable-0.5.0.zip -Algorithm SHA256
```

Compare the output against `SHA256SUMS.txt` from the same release.

## First Launch Behavior

- Gateview binds to `http://127.0.0.1:8787` and opens your default browser automatically.
- Launching Gateview a second time while an instance is already listening on `127.0.0.1:8787` opens a new browser tab to the active server instead of starting a duplicate process.
- Set `GATEVIEW_NO_BROWSER=1` for headless or SSH-forwarded workflows.

## Data Storage Locations

| Purpose | macOS / Linux | Windows |
|---|---|---|
| SQLite snapshot database | `~/.local/share/gateview/gateview.db` | `%USERPROFILE%\.local\share\gateview\gateview.db` |
| OPNsense API key files | `~/.config/gateview/` | `%USERPROFILE%\.config\gateview\` |
| Optional MaxMind MMDB | `~/.config/gateview/GeoLite2-Country.mmdb` | `%USERPROFILE%\.config\gateview\GeoLite2-Country.mmdb` |

Override the database location with `GATEVIEW_DATA_DIR` and the MMDB path with `GATEVIEW_GEOIP_MMDB`.
