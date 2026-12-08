<p align="center">
  <img src="docs/banner.png" alt="C2Ray — Multi-Core Proxy Control Plane" width="100%" />
</p>

<h1 align="center">C2Ray</h1>

<p align="center">
  A lightweight, self-hosted, single-binary multi-core proxy control plane for <strong>Xray-core</strong>, <strong>Aether</strong> (Cloudflare WARP / MASQUE), <strong>Firefox VPN</strong>, <strong>Psiphon</strong>, <strong>Hysteria 2</strong>, and <strong>DNS Tunneling</strong> (Soar, CottenDNS, MasterDNS, StormDNS), built with <strong>Go</strong> and an embedded <strong>React + TypeScript</strong> UI.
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

- **Multi-Core Engine Orchestration (6 Engines, Strictly No Tor):**
  - **Xray-core (`XTLS/Xray-core`):** Front-end router, GeoIP/GeoSite rule engine (`geoip.dat`/`geosite.dat`), Load Balancers, gRPC stats, TUN capture, and core protocols (`vless://` REALITY/Vision/XHTTP/WS/gRPC/HTTPUpgrade, `vmess://`, `trojan://`, `ss://` SIP002 & SS2022, `wireguard://`, `socks://`, `http(s)://`, custom Xray JSON).
  - **Aether (`CluvexStudio/Aether`):** Cloudflare WARP / MASQUE (`h2` & `h3`), WG-over-MASQUE (`gool`), WARP-in-WARP (`mim`), TLS Fragment, ECH, UDP Noize, Zero Trust, live endpoint scanner, and persistent WARP identity manager.
  - **Firefox VPN (`arman-vpn-core`):** Manage Mozilla FxA accounts (multi-step direct sign-in with email code/link, TOTP, unblock code, and CAPTCHA support; `.zip` backup import/export; browser session token; 50 GB monthly quota monitoring & auto-rotation), live streaming **Country Delay Picker** (`fastest`, `recommended`, `country`, `server`), anti-censorship Worker/shared relays with ECH & TLS Hello Split, built-in WARP, custom DoH/DoT DNS + DNS filtering tester, live `config.json` preview, and `firefoxvpn://` share links.
  - **Psiphon (`psiphon-tunnel-core`):** Bundled automatically with Aether archives (`pt/psiphon-tunnel-core`, strictly skipping Tor/`lyrebird`) and usable in **Bridge mode** (via Xray-core), **Standalone mode**, or **Aether + Psiphon modes** (`only`, `chain`, `reverse`). Includes 30+ country presets, clickable live `AvailableEgressRegions`, `auto`/`cdn`/`direct` modes, custom CDN fronting IPs/SNIs & built-in CDN scan sets, `LimitTunnelProtocols`, `DisableTactics`, custom `-serverList`, JSON/JSONC overlay, and `psiphon://` share links.
  - **Native Hysteria 2 (`apernet/hysteria`):** Per-profile `HY2 · Hysteria` / `HY2 · Xray` core switcher, Bridge and Standalone modes, UDP port hopping, Salamander obfuscation, brutal bandwidth controls, inline PEM cert materialization, and live YAML preview.
  - **Unified DNS Tunneling (5 Modes Across 4 Engines):** Built-in pure-Go native **Soar** (`getlantern/soar` v0.2.6, zero external downloads) alongside on-demand **CottenDNS / CottenMax** (Full/Low traffic profiles, Reed-Solomon FEC, standby domains, QNAME jitter, UDP/TCP/Auto/DoT/DoH), **MasterDNS (`MasterDnsVPN`)**, and **StormDNS** — with `masterdns://`, `stormdns://`, `cottendns://`, and `soar://` share links, `client_config.toml` import/preview, **Shared Resolver Profiles** (`IPv4`, `[IPv6]:port`, `.txt`, CIDR expansion), one-click **KevinNet DNS** & **Soar** dataset sync, and a **Unified 2-Stage Live DNS Scanner & Auto-Tune**.
  - Download, SHA-256 verify, switch releases, or manually upload external cores directly from the **Core** tab with optional GitHub mirror or proxy-assisted downloads.
- **Universal Bidirectional Proxy Chaining (`dialerProxy`):**
  - Chain any protocol across engines (`Xray → Xray`, `Xray → Aether/Psiphon/Hysteria/DNS Tunnel/Firefox VPN`, and `Aether/Psiphon/Firefox VPN → Xray`) with remote DNS resolution preserved and automatic validation warnings for incompatible UDP/port combinations.
- **Broad Import, Export & Subscriptions:**
  - Import/export share URIs, scan or generate QR codes, and sync base64, plain-text, or SIP008 JSON subscriptions (with insecure `HTTPS → HTTP` redirect blocking), quota tracking (`subscription-userinfo`), regex filters, deduplication, and preserved test results.
  - Quick `+` group & subscription creation directly from the **Servers** tab (`GroupFormModal`).
- **Concurrent Diagnostics, Physical-Layer TUN Bypass & Failover:**
  - Live WebSocket progress for batch **TCPing**, **Real Delay**, **Speed Test**, **Exit IP** lookup, and one-click **Prune Timeouts**, isolated onto the physical network layer when TUN is enabled so active tunnels never skew measurements.
  - Automatic health monitor with configurable failure thresholds, cooldowns, DNS-tunnel-aware tolerances, and fastest-server failover, plus Xray Observatory **Load Balancers** (`leastPing`, `leastLoad`, `random`, `roundRobin`).
- **Routing, Fragment, Mux & DNS:**
  - `Rule`, `Global`, and `Direct` modes with drag-and-drop priority ordering, one-click bypass presets, saved rule-set snapshots, interactive Route Tester, TLS Fragment, Mux, Custom DNS, Extra Multi-Port Inbounds, and live Xray JSON config preview.
- **Native Cross-Platform TUN Mode (Linux, Windows & macOS):**
  - System-wide TUN capture without separate `tun2socks` on **Linux** (`/dev/net/tun` + policy routing), **Windows** (`wintun.dll` with 1-click installer, WFP DNS/IPv6 leak blocking, and 1-click localhost UAC `Restart as Admin`), and **macOS** (`utun` with automatic system DNS snapshot/restore), plus optional Dual-Stack IPv6 and companion bypass routing.
- **Security, Loopback Convenience & Multi-Language UI:**
  - Seamless passwordless access when opened directly on loopback (`127.0.0.1`, `localhost`, `::1`, rejecting proxy headers and non-loopback hosts), paired with Argon2id master password protection, `c2r_...` Bearer API tokens, full JSON Backup & Restore, LAN-vs-Public adaptive anti-brute-force rate limiting, and one-time `setup_token` protection on public first-boot setup.
  - Instant **Light & Dark themes** plus live language switching (**English**, **Persian**, **Russian**, **Simplified Chinese**) both before login and in Settings.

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

3. Open **`http://127.0.0.1:2017`** (or **`http://localhost:2017`**) in your browser:
   - Direct **loopback** connections (`127.0.0.1` / `localhost` / `::1`) open straight into the dashboard without requiring a login password; you can set a master password in **Settings** to protect LAN or remote access.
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
| `C2RAY_AUTO_INSTALL_AETHER` | `-auto-install-aether` | `false` | Auto-download Aether (and bundled Psiphon transport) on first boot if missing |
| `C2RAY_AUTO_INSTALL_PSIPHON` | `-auto-install-psiphon` | `false` | Auto-download standalone/bundled Psiphon binary on first boot if missing |
| `C2RAY_AUTO_INSTALL_FIREFOXVPN` | `-auto-install-firefoxvpn` | `false` | Auto-download Firefox VPN (`arman-vpn-core`) on first boot if missing |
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
- **Companion Loopback Bridges (configurable in Settings):** Aether `:1819`, Psiphon `:1821`, Hysteria 2 `:1829`, DNS Tunnel `:1839`, Firefox VPN SOCKS5 `:1849` / API `:1850`

```text
data/
├── c2ray.db        # SQLite database (WAL mode)
├── bin/            # Managed core executables (xray, aether, hysteria, dnstunnel, firefoxvpn, psiphon)
├── assets/         # geoip.dat and geosite.dat
├── aether/         # Persistent Aether WARP identity TOML files
├── hysteria/       # Hysteria 2 inline certificates and state
├── dnstunnel/      # DNS tunnel configs, resolver caches, and KevinNet datasets
├── psiphon/        # Psiphon server DB, state, and generated configs
├── firefoxvpn/     # Firefox VPN accounts, config.json, server cache, and logs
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

## License & Third-Party Notices

Released under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attributions and licenses of integrated and on-demand open-source cores and datasets.
