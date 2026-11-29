<p align="center">
  <img src="web/public/icon-512.png" alt="C2Ray Logo" width="112" height="112" />
</p>

<h1 align="center">C2Ray</h1>

<p align="center">
  A lightweight, self-hosted, single-binary web control plane for <strong>Xray-core</strong> and <strong>Aether</strong> (Cloudflare WARP / MASQUE), built with <strong>Go</strong> and an embedded <strong>React + TypeScript</strong> UI.
</p>

<p align="center">
  <a href="https://github.com/poryajp/C2Ray/releases"><img src="https://img.shields.io/github/v/release/poryajp/C2Ray?include_prereleases&style=flat-square" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26" />
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=black" alt="React 19" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT License" /></a>
</p>

---

## Overview

**C2Ray** compiles into a single, dependency-free static Go binary (`CGO_ENABLED=0`) with the entire frontend embedded (`//go:embed`) and persistence powered by pure-Go SQLite (`modernc.org/sqlite` in WAL mode). Drop the binary onto a Linux server, Raspberry Pi, Windows PC, or macOS machine, run it, and manage your proxy stack from any modern browser.

---

## Screenshots

### Servers & Multi-Protocol Management
![C2Ray Servers View](docs/screenshots/servers.png)

### Routing Rules, Presets & Interactive Route Tester
![C2Ray Routing View](docs/screenshots/routing.png)

### Dual-Core Engine Management & Live Telemetry
![C2Ray Core View](docs/screenshots/core.png)

---

## Key Features

- **Dual-Core Orchestration (Xray-core + Aether):**
  - Download, verify (SHA-256), switch versions, or manually upload **XTLS/Xray-core** and **Aether** (`CluvexStudio/Aether` WARP / MASQUE) directly from the web UI, with optional GitHub mirror prefix or proxy-assisted downloads.
  - Manage `geoip.dat` and `geosite.dat` updates automatically or on demand.
  - Built-in bidirectional **Chain Proxy** support (`Xray → Xray`, `Xray → Aether`, and `Aether → Xray`).
- **Broad Protocol & Subscription Support:**
  - Parse, edit, clone, group, and export share URIs for `vless://` (REALITY, Vision, XHTTP, WS, gRPC, HTTPUpgrade), `vmess://`, `trojan://`, `ss://` (SIP002 & Shadowsocks 2022), `hysteria2://`, `wireguard://`, `socks://`, `http(s)://`, `aether://`, and custom Xray JSON configs.
  - Import via clipboard, QR image scan, or QR SVG export; sync base64, plain-text, and SIP008 JSON subscriptions with quota tracking (`subscription-userinfo`), regex filters, deduplication, and preserved test results.
- **Concurrent Diagnostics & Failover:**
  - Live WebSocket progress for batch **TCPing**, **Real Delay**, **Speed Test**, **Exit IP** lookup, and one-click **Prune Timeouts**.
  - Automatic health monitor with configurable failure thresholds, cooldowns, and fastest-server failover, plus Xray Observatory **Load Balancers** (`leastPing`, `leastLoad`, `random`, `roundRobin`).
- **Routing, Fragment, Mux & DNS:**
  - `Rule`, `Global`, and `Direct` modes with drag-and-drop priority ordering, one-click bypass presets, saved rule-set snapshots, interactive Route Tester, TLS Fragment, Mux, Custom DNS, Extra Multi-Port Inbounds, and live Xray JSON config preview.
- **Native Cross-Platform TUN Mode (Linux, Windows & macOS):**
  - System-wide TUN capture without separate `tun2socks` on **Linux** (`/dev/net/tun` + policy routing), **Windows** (`wintun.dll` with 1-click installer, WFP DNS/IPv6 leak blocking, and 1-click localhost UAC `Restart as Admin`), and **macOS** (`utun` with automatic system DNS snapshot/restore), plus optional Dual-Stack IPv6 and Aether companion bypass routing.
- **Security & Multi-Language UI:**
  - Argon2id master password authentication, `c2r_...` Bearer API tokens, full JSON Backup & Restore, LAN-vs-Public adaptive anti-brute-force rate limiting, one-time `setup_token` protection on public first-boot setup, trusted reverse-proxy header validation (`C2RAY_TRUSTED_PROXIES`), and live WebSocket telemetry.
  - Instant UI language switching (**English**, **Persian**, **Russian**, **Simplified Chinese**) both before login and in Settings.

---

## Quick Start (Prebuilt Binaries)

1. Download the archive for your OS and CPU architecture from the [Releases](https://github.com/poryajp/C2Ray/releases) page:
   - **Linux:** `linux_amd64`, `linux_arm64`, `linux_armv7`
   - **Windows:** `windows_amd64`, `windows_arm64`
   - **macOS:** `darwin_amd64`, `darwin_arm64`
2. Extract the archive and run the binary:

   **Linux / macOS:**
   ```bash
   tar -xzf c2ray_*.tar.gz
   chmod +x c2ray
   ./c2ray
   ```

   **Windows (PowerShell):**
   ```powershell
   Expand-Archive .\c2ray_*.zip -DestinationPath .\c2ray
   .\c2ray\c2ray.exe
   ```

3. Open **`http://localhost:2017`** in your browser and set your master password on first visit.
   - If you access an unconfigured instance from a **public IP**, C2Ray prints a one-time `setup_token` in its startup logs so random internet scanners cannot claim your panel.

### Optional: Running as a `systemd` Service (Linux)

```ini
# /etc/systemd/system/c2ray.service
[Unit]
Description=C2Ray Web Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/c2ray
ExecStart=/opt/c2ray/c2ray -data-dir /opt/c2ray/data
Restart=on-failure
RestartSec=3
Environment=C2RAY_AUTO_INSTALL_XRAY=true

[Install]
WantedBy=multi-user.target
```

---

## Build from Source

### Prerequisites

- **Go** 1.26 or later
- **Node.js** 20+ and **npm** (to compile the embedded React frontend into `web/dist`)

### Linux / macOS

```bash
git clone https://github.com/poryajp/C2Ray.git
cd C2Ray

# Build the embedded web UI and compile C2Ray for the host OS/arch
make build
./bin/c2ray
```

Other handy `Makefile` targets:
- `make web` — install frontend dependencies and build `web/dist`
- `make test` — run the Go test suite
- `make build-arm64` — cross-compile static `linux/arm64` binary (`bin/c2ray-linux-arm64`)
- `make dev` — run backend in dev mode (`C2RAY_DEV=true`)

### Windows (PowerShell)

```powershell
git clone https://github.com/poryajp/C2Ray.git
cd C2Ray

# Builds web/dist, runs all Go tests, and compiles Windows amd64 + Linux arm64 binaries
.\scripts\build.ps1 -Task all

.\bin\c2ray.exe
```

### Cross-Compilation Example

Because C2Ray uses `CGO_ENABLED=0` and pure Go dependencies, you can cross-compile from any platform once `web/dist` is built:

```bash
cd web && npm install && npm run build && cd ..
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/c2ray-linux-amd64 ./cmd/c2ray
```

---

## Configuration

All runtime options can be passed via environment variables or CLI flags:

| Environment Variable | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `C2RAY_LISTEN` | `-listen` | `:2017` | HTTP / WebSocket listen address |
| `C2RAY_DATA_DIR` | `-data-dir` | `./data` | Persistent directory for SQLite DB, core binaries, geo assets, keys, and logs |
| `C2RAY_PASSWORD` | — | _(empty)_ | Optional initial master password seeded on first boot |
| `C2RAY_TRUSTED_PROXIES` | `-trusted-proxies` | _(empty)_ | Comma-separated reverse proxy CIDRs/IPs trusted for `X-Forwarded-For`, `CF-Connecting-IP`, and `X-Forwarded-Proto` |
| `C2RAY_AUTO_INSTALL_XRAY` | `-auto-install-xray` | `false` | Auto-download Xray-core & Geo files on first boot if missing |
| `C2RAY_AUTO_INSTALL_AETHER` | `-auto-install-aether` | `false` | Auto-download Aether binary on first boot if missing |
| `C2RAY_AUTO_START` | `-auto-start` | `true` | Auto-start active profile on boot |
| `C2RAY_MIRROR_URL` | — | _(empty)_ | Optional GitHub mirror prefix for restricted networks |
| `C2RAY_LOG_LEVEL` | `-log-level` | `info` | Log verbosity: `debug`, `info`, `warn`, `error` |
| `C2RAY_LOG_JSON` | `-log-json` | `false` | Emit structured JSON logs |
| `C2RAY_DEV` | `-dev` | `false` | Development mode (permissive WebSocket origin checks) |

---

## Default Ports & Data Layout

- **Web UI & REST/WS API:** `:2017`
- **SOCKS5 Inbound (TCP + UDP):** `:1088`
- **HTTP Proxy Inbound:** `:1089`
- **Xray Internal gRPC Stats API:** `127.0.0.1:10085`

```text
data/
├── c2ray.db        # SQLite database (WAL mode)
├── bin/            # Managed xray and aether executables
├── assets/         # geoip.dat and geosite.dat
├── aether/         # Persistent Aether WARP identity TOML files
├── logs/
└── tmp/            # Ephemeral configs & downloads (auto-cleaned)
```

---

## Security Highlights

- **Argon2id Password Hashing:** Credentials and API tokens are never stored in plaintext; Argon2id verification is concurrency-bounded to protect low-RAM devices.
- **Adaptive Rate Limiting:** Strict progressive backoff & escalating lockouts for public IPs (with Fail2ban-friendly `auth_failed` logs), while keeping LAN/loopback access frictionless.
- **Public First-Boot Protection:** Unconfigured instances accessed from public IPs require the one-time `setup_token` logged at startup.
- **Hardened Endpoints:** Unauthenticated `/api/v1/health` exposes only minimal liveness status, WebSocket upgrades enforce same-host `Origin` checks in production, and forwarded headers are ignored unless `C2RAY_TRUSTED_PROXIES` matches the peer.

---

## License

Released under the [MIT License](LICENSE).
