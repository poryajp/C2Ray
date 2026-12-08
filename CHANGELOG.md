# Changelog

All notable changes to **C2Ray** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-08

### Added
- **Firefox VPN (`arman-vpn-core`) Core Integration:**
  - Added on-demand installation, SHA-256 verification, version selection, and manual archive upload for `arman-vpn-core` (`armanlife/arman-vpn-client`) on the **Core** page, plus `C2RAY_AUTO_INSTALL_FIREFOXVPN` first-boot support.
  - Added the **Firefox Accounts & Quota Manager** (`FirefoxAccountManager`) supporting direct multi-step Mozilla FxA sign-in (email verification code, email confirmation link, TOTP, unblock code, and CAPTCHA challenge), encrypted `.zip` backup import/export, browser session token sign-in, 50 GB monthly quota monitoring, and automatic account rotation at configurable usage thresholds.
  - Added the interactive **Country Delay Picker** with real-time WebSocket latency streaming (`firefoxvpn_ping`), sorting/search, recommended country badges, and `fastest` / `recommended` / `country` / `server` selection modes.
  - Added full configuration support for transports (`h2` / `h3`), anti-censorship relays (shared relay, custom Worker `api_relay` with ECH controls, TLS Hello Split, edge IP overrides), built-in WARP (`warp_enabled`, `warp_always`, `warp_only`) with live WARP tester, custom DoH/DoT DNS + DNS filtering tester, Mozilla allowed-port notices, live `config.json` preview, `firefoxvpn://` share URIs, and bidirectional Xray proxy chaining.
- **Psiphon (`psiphon-tunnel-core`) Support — Standalone, Bridge & Aether Modes:**
  - Added dedicated `psiphon` protocol & core manager (`internal/psiphon/`) supporting **Bridge mode** (routed through Xray-core on `127.0.0.1:1821` for routing rules, traffic stats, chaining, and TUN) and **Standalone mode** (direct SOCKS5/HTTP without requiring Xray-core).
  - Added full UI configuration (`PsiphonEditorTabs`): 30+ egress country presets, custom 2-letter ISO input, clickable live `AvailableEgressRegions` badges, connection modes (`auto`, `cdn`, `direct`), CDN fronting controls (custom Edge IPs, custom SNIs, built-in CDN scan sets including Cloudflare, Fastly, CloudFront, Akamai, Bunny, Vercel, GitHub, Google, and built-in scan toggle), protocol filtering (`LimitTunnelProtocols`), `DisableTactics`, ready timeout, custom `-serverList` upload/paste, JSON/JSONC overlay, and live generated config preview.
  - Added **Aether + Psiphon** orchestration modes (`only`, `chain` for WARP → Psiphon, and `reverse` for Psiphon → WARP over MASQUE H2) with automatic guards against unsupported UDP combinations.
  - Added **Unified Aether + Psiphon Packaging** extracting both `aether` and `pt/psiphon-tunnel-core` from `CluvexStudio/Aether` releases while strictly skipping Tor (`lyrebird`) and other unapproved `pt/` transports; added compact **Bundled Psiphon** telemetry card inside the Aether Core section and `C2RAY_AUTO_INSTALL_PSIPHON` env flag (default `false`).
  - Added **Universal Bidirectional Proxy Chaining (`dialerProxy`)**: chain Psiphon over any Xray/Aether/Hysteria/DNS Tunnel upstream (restricting Psiphon to TCP when chained) and chain any TCP protocol over Psiphon/Aether-Psiphon, with automatic UDP-over-Psiphon warnings and guards.
  - Added `psiphon://` share links and Psiphon query parameters in `aether://` URIs, end-to-end Delay / Speed / Exit IP tests (with cached `psiphon.boltdb` seeding), `psiphon_status` WebSocket telemetry, `StatusDock` indicators, and `psiphon` log filtering.
- **Unified DNS Tunneling Support (5 Modes Across 4 Engines):**
  - **Built-in Native Soar (`getlantern/soar` v0.2.6, Apache-2.0):** Embedded directly inside the static Go binary with a local RFC 1928 SOCKS5 bridge, persistent resolver cache, Linux `SO_MARK` TUN bypass, and live `PathStats` telemetry.
  - **On-Demand External Engines in Core Tab:** Download (with `SHA256SUMS.txt` verification, proxy, and GitHub mirror support) or offline-upload static binaries for **CottenDNS / CottenMax** (Full/Low traffic profiles with 10–90% reduction, Reed-Solomon Download FEC, standby domains, DNS padding, QNAME jitter, DoT/DoH/UDP/TCP/Auto, Master/Storm compatibility preset, IPv4→IPv6 failover, rate limiting), **MasterDNS (`MasterDnsVPN`)**, and **StormDNS**.
  - Added Xray-core bridge mode (`127.0.0.1:1839`, preserving remote DNS resolution), `masterdns://` / `stormdns://` / `cottendns://` / `soar://` share URIs, `client_config.toml` import + custom TOML overrides, and live Config Preview (`POST /api/v1/dnstunnel/preview-config`).
  - Added **Shared Resolver Profiles** (SQLite Migration `005`, included in Backup/Restore) with `IPv4`, `[IPv6]:port`, `.txt` import, bounded CIDR expansion, and one-click **KevinNet DNS** & **Soar** dataset updater.
  - Added **Unified 2-Stage Live DNS Scanner & Auto-Tune** (`Quick` RFC 1035 pre-scan + engine-specific `Verify` via `WD_SCAN`, Soar path auth + HTTPS probe, and Master/Storm delegated-zone check) streaming real-time WebSocket progress (`dnstunnel_scan`), one-click **Save as Pool** / **Apply to Target Profile**, DNS-tunnel-aware test/failover tolerances, and `THIRD_PARTY_NOTICES.md`.
- **Native Hysteria 2 Core (`apernet/hysteria`):**
  - Added on-demand Hysteria 2 core installation/upload in **Core**, Bridge (`127.0.0.1:1829`) and Standalone modes, per-profile `HY2 · Hysteria` / `HY2 · Xray` core switching, port hopping, Salamander obfuscation, brutal bandwidth controls, inline PEM certificate materialization, and live YAML config preview.
- **Loopback Passwordless Access & Light Theme Polish:**
  - Enabled automatic passwordless authentication for direct loopback requests (`127.0.0.1`, `localhost`, `::1`) while rejecting proxy forwarding headers (`X-Forwarded-For`, `CF-Connecting-IP`, `X-Real-IP`), non-loopback `Host` headers, LAN/public clients, and invalid Bearer tokens.
  - Added full **4-language i18n** (`en`, `fa`, `ru`, `zh`) for all new engines, modals, and diagnostics.

### Changed
- **Class-Based Tailwind v4 Dark Variant & Light-Mode Contrast Overhaul:** Synchronized `.dark` class switching across `index.html`, `theme.ts`, and `@custom-variant dark` in `web/src/index.css`, and upgraded all protocol badges, buttons, status chips, and warning banners across the UI for crisp Light Mode readability.
- **Hardened Subscription Fetcher:** Blocked insecure `HTTPS → HTTP` redirects during subscription refreshes.

### Fixed
- **Servers Tab Group Pill Clipping:** Switched active group tab border from outset `ring-1` to inset `border` with tablist padding so borders are never clipped on horizontal overflow.
- **Firefox VPN Daemon Stability:** Added `opMu` concurrency serialization, loopback port probing, stale control-token cleanup, and `UpdateSettingsDetail` + `SetLocation` hot-apply so switching exit countries never leaves orphaned `REC` processes holding ports `1849`/`1850`; fixed FxA sign-in polling resets and DNS tab visibility.
- **Psiphon Integration Fixes:** Fixed duplicate Chain Proxy/Preview panels in `ProfileEditorModal`, missing `psiphonCfg` save dependency, `ConnectedServer` notice parsing, premature SOCKS test failures, and standalone cleanup on profile deletion.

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

[0.4.0]: https://github.com/poryajp/C2Ray/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/poryajp/C2Ray/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/poryajp/C2Ray/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/poryajp/C2Ray/releases/tag/v0.1.0
