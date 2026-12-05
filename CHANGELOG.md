# Changelog

All notable changes to **C2Ray** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-06

### Added
- **Quick `+` Group / Subscription Creation on Servers Tab:**
  - Added a `+` button inside the server group tab bar on `ServersPage`, backed by a shared `GroupFormModal` (`web/src/components/GroupFormModal.tsx`) reused by both `ServersPage` and `SubscriptionsPage`.
  - Supports creating either a **manual group** (leaving Subscription URL empty) or a **remote subscription** with optional immediate server sync (`Create & Sync`), proxy fetch, and collapsible advanced options (include/exclude Regex, custom User-Agent, and auto-update interval).
  - Automatically switches to the newly created group tab and pre-selects it when importing links from the empty-group prompt.
  - Added translations across all 4 UI languages (`en`, `fa`, `ru`, `zh`) and isolated dynamic `error` tokens in Persian BiDi toast messages (`FREEFORM_VAR_KEYS`).
- **Physical-Layer TUN Bypass for Diagnostics & Aether Scanner:**
  - Added an internal loopback SOCKS5 bridge (`tun-bypass-in`, routed straight to `direct`) in main Xray configurations when TUN is enabled, filtered from Live Connections (`connections.go`) and traffic counters (`StatsService`).
  - Added `tun.BypassInfo` tracking and cross-platform socket bypass dialers (`internal/tun/dialer*.go`): Linux `SO_MARK`, Windows `IP_UNICAST_IF` (big-endian) / `IPV6_UNICAST_IF` (host-order), and macOS `IP_BOUND_IF` / `IPV6_BOUND_IF`, plus `DialBypassTCP` with direct TCP DNS resolution over `tun-bypass-in`.
  - Added `GenerateTestConfigWithBypass` in `internal/xray/config/generator.go` and `ScanWithOptions` (`SOMark` + `UpstreamURL`) in `internal/aether/scanner.go`.

### Fixed
- **Prevent Server Tests & Aether Scans from Routing Through Active TUN:**
  - Isolated **TCPing**, **Real Delay**, and **Speed Test** (for Xray, Aether, and chained profiles) onto the physical network layer via `SO_MARK` on Linux and `sockopt.interface` / `tun-bypass-in` + `test-dns` on Windows and macOS, preventing active-tunnel latency/throughput contamination, FakeDNS traps, and Windows WFP DNS leak-block failures.
  - Routed **Aether Endpoint Scanner** (`POST /api/v1/aether/scan`) and non-proxied **WARP Key Registration** (`POST /api/v1/aether/keys/register`) around active TUN interfaces.
  - Improved Windows (`GetIpForwardTable` excluding TUN adapters) and macOS (`utun*` exclusion + cached physical fallback) physical interface detection across profile switches while TUN is running, and expanded `AetherBypassCIDRs()`.

## [0.2.0] - 2026-11-30

### Added
- **Native Cross-Platform TUN Mode (Windows & macOS):**
  - Added **Windows** native TUN support via Xray-core v26.10+ (`Wintun`), featuring `autoSystemRoutingTable`, `autoOutboundsInterface: "auto"`, deterministic adapter GUID, and **WFP Leak Block** (`autoSystemWfpBlockLeak` for DNS and misconfigured TUN traffic).
  - Added a 1-click **`Install wintun.dll`** installer in Settings (`POST /api/v1/tun/wintun/install`) downloading the official `wintun-0.14.1.zip` with strict SHA-256 verification, optional GitHub mirror/proxy support, and architecture auto-selection (`amd64`, `arm64`, `386`, `arm`).
  - Added 1-click **Windows UAC Self-Elevation** (`Restart as Admin` in Settings via `POST /api/v1/tun/elevate`), strictly restricted to localhost requests (`127.0.0.1` / `::1`) with clean `-wait-pid` port handoff and graceful shutdown so the elevated process starts without port or SQLite lock conflicts.
  - Added **macOS (`darwin`)** native TUN support via `utun` with automatic free `utunN` selection, primary network service detection (`route -n get default` + `networksetup`), and automatic system DNS snapshot/override/restore.
  - Added **Optional Dual-Stack IPv6** (`enable_ipv6`) and **WFP Leak Block** (`wfp_block_leak`) settings to `TUNSettings`.
  - Added crash-recovery state persistence (`tun-state.json`) and explicit physical-gateway bypass routing (`AetherBypassCIDRs`) on Windows and macOS so companion Aether WARP/MASQUE traffic never loops into TUN.
- **OS-Aware TUN UI & Translations:** Updated `SettingsPage` capability badges, hints, and toggles for Windows, macOS, and Linux across all 4 supported languages (`en`, `fa`, `ru`, `zh`).

### Changed
- **Graceful Xray Process Shutdown:** Updated Xray process termination (`SIGTERM` on Unix, `CREATE_NEW_PROCESS_GROUP` + `CTRL_BREAK_EVENT` on Windows) and `cmd.Dir` binding to `data/bin/` so Xray cleanly removes TUN adapters, system routes, and WFP filters on stop or exit.
- **TUN Config Generation:** Scoped Linux `sockopt.mark` (`SO_MARK`) emission strictly to `linux` targets and emitted OS-native `tun-in` schemas for `windows` and `darwin`.

### Fixed
- **Mobile Scrolling Glitches on Servers Tab:**
  - Enabled dynamic row height measurement (`measureElement` + `data-index`) in `@tanstack/react-virtual` instead of a fixed `56px` estimate that mismatched stacked mobile cards (`~350–400px`).
  - Observed the scroll container width via `ResizeObserver` (`< 680px`) to switch row estimates (`356px` vs `56px`), `gap` (`10px` vs `0px`), `overscan`, and cache keys cleanly between mobile card and desktop table layouts.
  - Memoized `getItemKey`, `estimateSize`, and `measureRow` callbacks so 1-second WebSocket traffic updates do not invalidate virtualizer measurements during scrolling.
  - Accounted for trailing card gap in virtual bottom spacer (`paddingBottom`) and tagged spacer rows with `virtual-spacer`.
  - Added `overflow-anchor: none`, switched `max-block-size` to `min(620px, 70svh)`, scoped `overscroll-behavior: contain` to desktop (`>= 768px`), and replaced collapsing card margins with `tbody` padding + fixed `margin-bottom: 10px` on `tr.server-row`.

## [0.1.0] - 2026-11-27

### Added
- Initial public release of **C2Ray** (`v0.1.0`): single-binary Go + embedded React 19/TypeScript web control plane for Xray-core and Aether (Cloudflare WARP / MASQUE).
- Full protocol support (`vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `wireguard`, `socks`, `http`, `aether`, custom JSON), bidirectional Chain Proxy, Subscriptions, Routing Rules & Route Tester, Observatory Balancers, Auto-Failover, Extra Multi-Port Inbounds, Live Telemetry & Connections, Backup/Restore, Argon2id auth + API tokens, and 4-language i18n UI.

[0.3.0]: https://github.com/poryajp/C2Ray/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/poryajp/C2Ray/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/poryajp/C2Ray/releases/tag/v0.1.0
