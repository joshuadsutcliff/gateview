# Installation

Gateview ships as self-contained binaries for macOS, Windows, and Linux, plus an official hardened Docker image for 24/7 homelab hosting. Every binary embeds the web console, pure-Rust TLS (`rustls`), OS CSPRNG (`getrandom`), and bundled SQLite.

## Download Packages (`v0.9.0`)

Get release artifacts from [GitHub Releases](https://github.com/joshuadsutcliff/gateview/releases/latest):

| Platform | Architecture | Asset | Notes |
|---|---|---|---|
| **macOS** | Universal (`arm64` + `x86_64`) | `Gateview-Mac-Universal-0.9.0.dmg` | Signed with Apple Developer ID. Drag `Gateview.app` to Applications. |
| **macOS CLI** | Universal (`arm64` + `x86_64`) | `Gateview-Mac-Universal-CLI-0.9.0.tar.gz` | Standalone `gateview` executable (also supports `gateview --mcp`). |
| **Windows** | `x86_64` | `Gateview-Windows-Portable-0.9.0.zip` | Extract and run `gateview.exe`. Statically linked runtime. |
| **Linux** | `x86_64` | `Gateview-Linux-Portable-0.9.0.tar.gz` | Extract and run `./gateview`. |
| **Checksums** | All | `SHA256SUMS.txt` | SHA-256 digests for every release asset. |

## Verify Checksums

### macOS and Linux

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

### Windows (PowerShell)

```powershell
Get-FileHash .\Gateview-Windows-Portable-0.9.0.zip -Algorithm SHA256
```

Compare the output against `SHA256SUMS.txt` from the same release.

## Docker (24/7 Homelab Hosting)

```bash
git clone https://github.com/joshuadsutcliff/gateview.git
cd gateview
export GATEVIEW_AUTH_TOKEN="$(openssl rand -hex 32)"
docker compose up -d
```

See [Docker and Git-Ops](Docker-and-GitOps) and [docs/docker-deployment.md](https://github.com/joshuadsutcliff/gateview/blob/main/docs/docker-deployment.md) for non-root UID `10001` permissions, Tailscale Serve headers, and reverse-proxy setup.

## First Launch Behavior

- Gateview binds to `http://127.0.0.1:8787` and opens your default browser automatically.
- Launching Gateview a second time while already listening opens a new tab to the active server.
- Non-loopback binds (`0.0.0.0:8787` or a Tailscale IP) fail closed unless `GATEVIEW_AUTH_TOKEN` or `GATEVIEW_TRUST_PROXY_USER_HEADER` is configured.
- Set `GATEVIEW_NO_BROWSER=1` for headless or SSH-forwarded workflows.

## Upgrading From `v0.5.0`

Gateview upgrades existing SQLite databases (`v1 -> v5`) transactionally on startup and creates an atomic `VACUUM INTO` backup (`gateview.db.v1.bak`) before migrating. Existing snapshots, targets, and acceptances are preserved automatically.
