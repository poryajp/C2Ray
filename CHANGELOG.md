# Changelog

All notable changes to **C2Ray** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - 2026-12-14

### Added
- **PattNG v2.4.6-P82 Zero-Copy SNI-Spoofing (`Decoy222`) & `dialMode` for VLESS, VMess, and Trojan:**
  - Added `dial_mode` (`ProfileSettings.DialMode`) across Go models, TypeScript types, SQLite JSON persistence, share-link parsing/serialization (`dialMode` query param and VMess JSON field), and deduplication `Fingerprint`.
  - Added `internal/xray/config/dialmode.go` (`ValidateDialMode`, `IsDecoy222DialMode`, `DialModeWarnings`) matching `patterniha/Xray-core` syntax (`Decoy222.[strict.][clienthello|fullhello|hellostart|hostname|hex.]<auto|auto-ipopt|1..255|ipopt|md5>.<domain|hex>` and `oob`/`ttl` dial modes), automatically bypassing global Fragment `dialerProxy` when `Decoy222` is active and emitting contextual warnings.
  - Added `DialModeEditor.tsx` inside `ProfileEditorModal` with PattNG presets (`Decoy222.auto.chatgpt.com`, `oob.0`, `oob.0,0`, `ttl.10`), interactive `Decoy222` builder, live validation, and 4-language i18n (`en`, `fa`, `ru`, `zh`).
- **`patterniha/Xray-core` Core Source Support:**
  - Added selectable core source (`XTLS/Xray-core` vs `patterniha/Xray-core` for `Decoy222` SNI-Spoofing and `dialMode`) in `internal/xray/updater`, `process.Manager.Status()`, `/api/v1/core/releases`, `/api/v1/core/install`, and `CorePage.tsx`.
- **Integrated SNI Spoof Check Scanner (`mirarr-app/network-checker`):**
  - Ported SNI Spoof Check to `internal/snispoof/scanner.go` with default targets, TUN-bypass DNS resolution, port connectivity checks, TLS `/cdn-cgi/trace` IP verification, latency measurement, lowest-latency sorting, cancellation, and live WebSocket progress (`snispoof_scan`).
  - Added `POST /api/v1/snispoof/scan` and `POST /api/v1/snispoof/scan/cancel` endpoints plus `SNISpoofScannerPanel.tsx` inside `DialModeEditor` with one-click auto-population of both server Address (resolved IP) and Decoy SNI Domain.

## [0.6.0] - 2026-12-12

### Added
- **Foreign Exit IP via HTTP/3 Connection Migration (`--handshake-via`):**
  - Added `HandshakeVia` support in `AetherProfileConfig`, CLI builder (`internal/aether/args.go`), share links (`aether://`), and UI (`AetherEditorTabs.tsx`, `CorePage.tsx`, `ServersPage.tsx`) supporting both 2-letter Psiphon regions (e.g. `DE`) and `socks5://` / `http://` proxy URLs.
  - Added quick-select region chips with country flags, automatic `--psiphon-bin`/`--psiphon-dir` injection, and live inline compatibility warnings with one-click fixes (HTTP/2, IPv6, Psiphon Reverse, proxy/upstream conflict).
- **Gool Exit Country Selection via NAT64 (`--nat64`):**
  - Added `NAT64` support (`auto`, `NL`, `GB`, `FI`, `US`, custom IPv6 `/96` prefixes, or `off`) for `wg-over-masque`, along with live `through the NAT64 ...` log parsing in `internal/aether/manager.go`, status badges in `CorePage`, and row badges in `ServersPage`.
- **HTTP/3 UDP Flow Opener (`--opener`):**
  - Added `Opener` selection (`auto` with STUN + QUIC v2 enabled by default, `stun`, `quic-v2`, `off`) and scoped `--no-quic-v2` to `auto` mode.
- **Multi-SNI & `auto` Cloudflare SNI Pool (`--masque-sni`):**
  - Added multi-SNI comma-list normalization (`NormalizeMasqueSNI`) and clickable Cloudflare SNI pool chips in the Profile Editor Security tab.
- **Root Certificate Verification Skip (`--insecure`):**
  - Added `--insecure` toggle for Zero Trust login, WARP API, DoH, and WARP key registration (`CorePage`, `internal/aether/identity.go`), plus Zero Trust TLS verification notice in the editor.
- **Aether Internal Routing (`--route-block`, `--route-direct`):**
  - Added internal routing inputs and CLI emission across standard runs and `psiphon_mode="only"` (also enforced on Aether's Psiphon port in v2.5.0).
- **Share URI Round-Trip & 4-Language i18n:**
  - Updated `internal/share/parser.go`, `internal/share/serializer.go`, and `en`/`fa`/`ru`/`zh` dictionaries with full test coverage (`internal/aether/aether_test.go`, `internal/share/share_test.go`).

### Changed
- **Default `--masque-sni` Behaviour:** Stopped forcing `--masque-sni www.cloudflare.com` when blank or `auto` so Aether v2.5.0 uses its built-in multi-SNI rotation pool.
- **Cross-Protocol TLS Flags:** Applied `--tls-verify` and `--insecure` across all Aether protocols (not only MASQUE).
- **Deterministic Psiphon Binary Injection (`NeedsPsiphon`):** Extended Psiphon binary check and `--psiphon-bin` injection across `handlers_core.go`, `handlers_aether.go`, `manager.go`, `tester.go`, and `CustomArgs` to match Aether v2.5.0 no longer loading `psiphon-tunnel-core` from CWD.

### Fixed
- **Aether v2.5.0 SOCKS5 Readiness Probing (`ProbeSOCKS5Ready` / `waitForAetherSOCKS5Ready`):** Replaced plain TCP connect probing with a 3-byte SOCKS5 NO-AUTH greeting check so Aether v2.5.0's pre-bound `--bind` listener does not report `ready` or trigger premature latency/speed tests before scanning or handoff finishes.

## [0.5.1] - 2026-12-10

### Added
- **Dependency-Ordered Multi-Core Orchestration (`internal/api/core_orchestrator.go`, `internal/api/core_orchestrator_test.go`):**
  - Replaced the mutually-exclusive `if / else if / else` core startup logic in `startActiveConfiguration` with a unified 3-phase dependency planner (`planCoreStartup`: `PreXray` → `Xray` → `PostXray`) with cycle detection and LIFO rollback on startup errors.
  - Companion cores (`Aether`, `Psiphon`, `Hysteria 2`, `DNS Tunnel`, `Firefox VPN`) now run concurrently whenever referenced by the active profile, balancer, relay chain, or enabled **Extra Inbounds** (`Port-to-Node Mapping`).
- **TUN Bypass SOCKS5 Proxy & Firefox VPN Daemon Bypass (`internal/tun/socks_bypass.go`, `internal/tun/tun.go`, `internal/firefoxvpn/`):**
  - Added an internal loopback bypass SOCKS5 proxy (`StartBypassProxy` / `StopBypassProxy`, `EffectiveSOCKSPort`) and `SyncDaemonBypass` so `Firefox VPN` (including `daemon_only` mode), `Psiphon`, and isolated profile tests route cleanly around active TUN interfaces without DNS/routing loops.
- **Same-Core Conflict Detection (`internal/xray/config/generator.go`):**
  - Added `detectCompanionCoreConflicts` to warn when multiple distinct profiles targeting the same single-instance companion core are simultaneously active or pinned to Extra Inbounds.

### Changed
- **Automatic Bridge Fallback for Standalone Cores with Extra Inbounds (`internal/api/handlers_core.go`):**
  - When enabled Extra Inbounds exist and Xray-core is installed, `Hysteria 2` and `Psiphon` profiles configured as standalone automatically run in bridge mode behind Xray so pinned inbound ports continue working.
- **Active-Config Reloading & Preview Completeness (`handlers_extras.go`, `handlers_profiles.go`, `handlers_settings.go`, `handlers_tun.go`):**
  - Updated Extra Inbound create/update/delete handlers to check `s.isProxyRunning()` instead of only Xray's running state, and return reload warnings on delete.
  - Added `isProfileReferencedInActiveConfig` so editing or deleting a profile pinned to an Extra Inbound or relay chain automatically reloads the running configuration.
  - Propagated `DNSTunnelPort` and `FirefoxVPNPort` in `GenerateMainConfigWithWarnings` and `handleConfigPreview`, and included enabled Extra Inbound pinned profiles in `reapplyTUNAfterAutoRestart` and `resolveTUNBypassIPs`.
  - Included `aether` in `handleCoreStart`/`handleCoreRestart` responses and `firefoxvpn` in `handleProfileActivate` responses.
- **UI Warning Toast & 4-Language i18n (`SettingsPage.tsx`, `web/src/lib/i18n/{en,fa,ru,zh}.ts`):**
  - Surfaced `res.warning` when toggling Extra Inbounds via `settings.toastInboundUpdatedWarning` across `en`, `fa`, `ru`, and `zh`.

### Fixed
- **Extra Inbounds Targeting Companion Cores:** Fixed Extra Inbounds pinned to `Aether`, `Psiphon`, `Hysteria 2`, `DNS Tunnel`, or `Firefox VPN` failing when the main active profile used a different core.
- **TUN Dialer DNS Resolution (`internal/tun/dialer.go`):** Filtered unusable resolved IPs (`isUsableResolvedIP` / `firstUsableResolvedIP`) when resolving hosts directly or via SOCKS5 bypass.

## [0.5.0] - 2026-12-09

### Added
- **Core Visual Identity & Fleet Hub Redesign (`CoreIcons.tsx`, `coreTheme.ts`, `CorePage.tsx`):**
  - Designed bespoke SVG icons (`CoreIcon`) and distinct signature color tokens for every integrated core/engine (`Xray-core` Cyan, `Aether` Violet, `Psiphon` Pink, `Hysteria 2` Amber, `DNS Tunnel` Blue, `Firefox VPN` Orange, `Geo Assets` Emerald), propagated consistently across `Core`, `Servers`, `StatusDock`, `ProfileEditorModal`, `Logs`, `Connections`, and `Settings`.
  - Redesigned `CorePage` into a Master-Detail Fleet Hub with top summary cards, uniform card hover lift, strong active-card highlights (thicker accent bar, double ring, corner glow, high-contrast Selected badge), and color-matched detail workspace border.
- **Quick TUN Mode Toggle & Decluttered Navigation (`Sidebar.tsx`, `StatusDock.tsx`):**
  - Moved live running core indicators into the left sidebar footer (`Active Cores`) and simplified the bottom `StatusDock`.
  - Added a live-synced one-click **TUN Mode** toggle switch directly in `StatusDock`.
- **Core-Icon Protocol Picker & Unified HY2 Badge (`ProtocolSelect.tsx`, `ProfileEditorModal.tsx`, `ServersPage.tsx`):**
  - Replaced the native protocol `<select>` with an accessible grouped `ProtocolSelect` displaying core icons beside each protocol (showing both `Xray` and `Hysteria 2` icons for `hysteria2`), complete with keyboard navigation, viewport flip detection, and animated dropdown reveal.
  - Replaced duplicate `HYSTERIA2` + `HY2 · ...` badges in the `Servers` table with a single core-icon-equipped clickable `HY2 · Hysteria` / `HY2 · Direct` / `HY2 · Xray` toggle pill.
- **Concurrent Single-Config Testing (`internal/tester/tester.go`, `internal/api/handlers_tests.go`, `App.tsx`, `ServersPage.tsx`):**
  - Added `StartSingleTest` and `single` event routing so any number of individual server tests (`TCPing`, `Real Delay`, `Speed Test`) run concurrently without blocking each other or displaying the batch toolbar progress bar; covered by `TestConcurrentSingleTests`.
- **Global Unified UI Interaction System (`web/src/index.css`):**
  - Centralized `@layer base` `:where(button)` hover lift (`translate: 0 -2px`), press scale (`scale: 0.97`), focus-visible ring, and `prefers-reduced-motion` support alongside reusable `@layer components` primitives (`.c2ray-btn*`, `.c2ray-card-interactive`, `.c2ray-no-lift`), while keeping sidebar (`aside`), navigation (`nav`), table headers (`thead`), tabs, and menu/option items grounded.

### Changed
- **Decluttered Servers Tab (`ServersPage.tsx`):**
  - Consolidated secondary header tools (`Balancers`, `Deduplicate`, `Shortcuts`, `Prune Timeouts`) into a `Tools` menu, switched bulk actions to a contextual bar shown only when rows are selected, and streamlined row actions into borderless ghost icons plus a viewport-aware `⋯` overflow menu with `role="menu"` / `role="menuitem"`.
- **Fixed-Height Animated Profile Editor (`Modal.tsx`, `ProfileEditorModal.tsx`, `index.css`):**
  - Eliminated vertical modal height jumping across tabs via a fixed `min(84dvh, 720px)` dialog layout (`c2ray-dialog-fixed`), pinned header/tabs/footer with independently scrollable body (`scrollbar-gutter: stable`), core-colored top accent bar & header pill, Framer Motion `layoutId` sliding tab indicator, direction-aware GPU compositor tab transitions (preserving child state), and a footer Prev/Next tab stepper.
- **Routing Tab UI/UX & Micro-Interactions (`RoutingPage.tsx`):**
  - Added cohesive hover, press, and focus-visible feedback across all buttons, a segmented icon mode bar, animated Route Tester results & JSON Preview with `Copied` feedback, rule priority indices (`#1`, `#2`, ...), semantic left color bars & structured condition chips, plus a visual outbound action selector and quick geo-token chips in the Rule Modal.
- **4-Language i18n Updates:** Added all new translation keys across English (`en`), Persian (`fa`), Russian (`ru`), and Simplified Chinese (`zh`).

### Fixed
- **Tailwind v4 `.glass-surface` / `.glass-elevated` Cascade (`index.css`):** Moved glass surface utilities into `@layer components` so Tailwind borders and backgrounds cleanly apply to selected and hovered cards.
- **Concurrent Single Speed Test Isolation (`App.tsx`):** Preserved other in-flight single speed test readouts when clearing metrics for a newly started single test.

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

[0.6.0]: https://github.com/poryajp/C2Ray/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/poryajp/C2Ray/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/poryajp/C2Ray/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/poryajp/C2Ray/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/poryajp/C2Ray/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/poryajp/C2Ray/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/poryajp/C2Ray/releases/tag/v0.1.0
