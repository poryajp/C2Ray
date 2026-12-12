import {
  AlertTriangle,
  ArrowRight,
  Copy,
  Globe,
  Info,
  Link2,
  Radar,
  RefreshCw,
  Route,
  Shield,
  Terminal,
  XCircle,
} from "lucide-react";
import { useState } from "react";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type {
  AetherProfileConfig,
  AetherScanEvent,
  Profile,
} from "../lib/types";
import { CountryFlag } from "./FlagText";
import { AetherPsiphonSection } from "./PsiphonEditorTabs";
import { useToast } from "./Toast";

export type AetherEditorTab = "general" | "security" | "finalmask" | "preview";

interface AetherEditorTabsProps {
  idPrefix: string;
  activeTab: string;
  address: string;
  port: number;
  onChangeAddress: (v: string) => void;
  onChangePort: (v: number) => void;
  cfg: AetherProfileConfig;
  onChangeCfg: (updater: (prev: AetherProfileConfig) => AetherProfileConfig) => void;
  dialerProxyID: string;
  onChangeDialerProxyID: (v: string) => void;
  relayCandidates: Profile[];
  selectedRelay: Profile | null;
  aetherInstalled: boolean;
  aetherScanEvent: AetherScanEvent | null;
  psiphonInstalled?: boolean;
  psiphonAvailableRegions?: string[];
  buildPayload: () => Partial<Profile>;
  previewCommand: string;
  previewErr: string;
  loadingPreview: boolean;
  onRefreshPreview: () => void;
}

function splitEndpointHostPort(ep: string): { host: string; port: number } {
  const trimmed = ep.trim();
  if (!trimmed) return { host: "", port: 0 };
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx > 0) {
      const host = trimmed.slice(1, closeIdx);
      const rest = trimmed.slice(closeIdx + 1);
      const p = rest.startsWith(":") ? Number(rest.slice(1)) : 443;
      return { host, port: Number.isFinite(p) && p > 0 ? p : 443 };
    }
  }
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon > 0 && trimmed.indexOf(":") === lastColon) {
    const host = trimmed.slice(0, lastColon);
    const p = Number(trimmed.slice(lastColon + 1));
    return { host, port: Number.isFinite(p) && p > 0 ? p : 443 };
  }
  return { host: trimmed, port: 443 };
}

const DEFAULT_HANDSHAKE_REGIONS = [
  "DE",
  "NL",
  "GB",
  "FR",
  "US",
  "SE",
  "CH",
  "FI",
  "AT",
  "PL",
  "CA",
  "JP",
  "SG",
];

const NAT64_COUNTRIES = ["NL", "GB", "FI", "US"];

const CLOUDFLARE_SNI_POOL = [
  "www.cloudflare.com",
  "cdnjs.cloudflare.com",
  "imagedelivery.net",
  "static.cloudflareinsights.com",
  "developers.cloudflare.com",
  "blog.cloudflare.com",
  "speed.cloudflare.com",
  "dash.cloudflare.com",
  "consumer-masque.cloudflareclient.com",
];

function splitCommaTokens(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function AetherGeneralSection({
  idPrefix,
  address,
  port,
  onChangeAddress,
  onChangePort,
  cfg,
  onChangeCfg,
  aetherInstalled,
  aetherScanEvent,
  psiphonInstalled = false,
  psiphonAvailableRegions = [],
  dialerProxyID = "",
  buildPayload,
}: Pick<
  AetherEditorTabsProps,
  | "idPrefix"
  | "address"
  | "port"
  | "onChangeAddress"
  | "onChangePort"
  | "cfg"
  | "onChangeCfg"
  | "aetherInstalled"
  | "aetherScanEvent"
  | "psiphonInstalled"
  | "psiphonAvailableRegions"
  | "dialerProxyID"
  | "buildPayload"
>) {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const [scanning, setScanning] = useState(false);

  const proto = cfg.protocol || "masque";
  const transport = cfg.transport || "h3";
  const overMasque =
    proto === "masque" || proto === "mim" || proto === "wg-over-masque";
  const twoHops =
    proto === "gool" || proto === "mim" || proto === "wg-over-masque";
  const isH2 = overMasque && transport === "h2";
  const openerVal = cfg.opener || "auto";
  const ipVer = cfg.ip_version || "v4";
  const handshakeVal = (cfg.handshake_via || "").trim();
  const handshakeIsRegion = /^[A-Za-z]{2}$/.test(handshakeVal);
  const handshakeIsProxy = handshakeVal.includes("://");
  const handshakeRegions = Array.from(
    new Set([
      ...DEFAULT_HANDSHAKE_REGIONS,
      ...psiphonAvailableRegions
        .map((c) => c.trim().toUpperCase())
        .filter((c) => /^[A-Z]{2}$/.test(c)),
    ]),
  );

  const nat64Raw = (cfg.nat64 || "").trim();
  const nat64Tokens = splitCommaTokens(nat64Raw);
  const nat64IsAuto = nat64Raw === "" || nat64Raw.toLowerCase() === "auto";
  const nat64IsOff = nat64Raw.toLowerCase() === "off";

  function toggleNat64Country(cc: string) {
    if (nat64IsOff || nat64IsAuto) {
      onChangeCfg((prev) => ({ ...prev, nat64: cc }));
      return;
    }
    const existingUpper = new Set(nat64Tokens.map((x) => x.toUpperCase()));
    if (existingUpper.has(cc)) {
      const next = nat64Tokens.filter((x) => x.toUpperCase() !== cc);
      onChangeCfg((prev) => ({ ...prev, nat64: next.join(",") }));
    } else {
      onChangeCfg((prev) => ({
        ...prev,
        nat64: [...nat64Tokens, cc].join(","),
      }));
    }
  }

  async function handleRunScan() {
    if (!aetherInstalled) {
      pushToast(t("aether.toastInstallFirst"), "error");
      return;
    }
    setScanning(true);
    try {
      const res = await api.scanAetherEndpoint({ profile: buildPayload() });
      const found = res.result;
      if (twoHops) {
        onChangeCfg((prev) => ({
          ...prev,
          outer_endpoint: found.endpoint || prev.outer_endpoint,
          inner_endpoint: found.inner_endpoint || prev.inner_endpoint,
        }));
      } else {
        const parsed = splitEndpointHostPort(found.endpoint);
        onChangeAddress(parsed.host);
        onChangePort(parsed.port);
      }
      const endpointLabel = `${found.endpoint}${found.inner_endpoint ? ` → ${found.inner_endpoint}` : ""}`;
      pushToast(
        t("aether.toastAppliedScan", { endpoint: endpointLabel }),
        "success",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setScanning(false);
    }
  }

  async function handleCancelScan() {
    try {
      await api.cancelAetherScan();
    } catch {
      // ignore
    }
  }

  return (
    <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.protocol")}
              <select
                value={proto}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, protocol: e.target.value }))
                }
                className="c2ray-input mt-1"
              >
                <option value="masque">MASQUE (Cloudflare WARP)</option>
                <option value="wg">WireGuard (WARP UDP)</option>
                <option value="wg-over-masque">WG-over-MASQUE (2-Hop Gool)</option>
                <option value="gool">WARP-in-WARP (2-Hop Classic)</option>
                <option value="mim">MASQUE-in-MASQUE (2-Hop MiM)</option>
              </select>
            </label>

            {overMasque ? (
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("aether.transport")}
                <select
                  value={transport}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, transport: e.target.value }))
                  }
                  className="c2ray-input mt-1"
                >
                  <option value="h3">HTTP/3 (QUIC / UDP)</option>
                  <option value="h2">HTTP/2 (TCP / TLS)</option>
                </select>
              </label>
            ) : (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 px-3 py-2 text-[11px] text-[var(--text-muted)]">
                <div className="font-semibold text-[var(--text-secondary)]">
                  {t("editor.tabTransport")}
                </div>
                <div className="mt-0.5">UDP WireGuard Tunnel</div>
              </div>
            )}

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.scanMode")}
              <select
                value={cfg.scan_mode || "balanced"}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, scan_mode: e.target.value }))
                }
                className="c2ray-input mt-1"
              >
                <option value="turbo">Turbo (Fastest)</option>
                <option value="balanced">Balanced (Default)</option>
                <option value="thorough">Thorough</option>
                <option value="verified">Verified (Stealth)</option>
                <option value="ironclad">Ironclad (Strictest)</option>
              </select>
            </label>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.noize")}
              <select
                value={cfg.noize || "auto"}
                disabled={isH2}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, noize: e.target.value }))
                }
                className="c2ray-input mt-1 disabled:opacity-50"
              >
                <option value="auto">Auto</option>
                <option value="off">Off</option>
                <option value="light">Light</option>
                <option value="firewall">Firewall</option>
                <option value="balanced">Balanced</option>
                <option value="gfw">GFW</option>
                <option value="aggressive">Aggressive</option>
              </select>
              {isH2 && (
                <span className="mt-0.5 block text-[10px] text-[var(--text-muted)]">
                  {t("aether.noizeH2Skipped")}
                </span>
              )}
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.ipVersion")}
              <select
                value={cfg.ip_version || "v4"}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, ip_version: e.target.value }))
                }
                className="c2ray-input mt-1"
              >
                <option value="v4">IPv4 Only</option>
                <option value="v6">IPv6 Only</option>
                <option value="both">Dual-Stack (IPv4 + IPv6)</option>
              </select>
            </label>

            <div className="flex flex-col justify-end gap-2 pb-1 text-xs">
              <label className="inline-flex cursor-pointer items-center gap-2 text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={cfg.quick_reconnect !== false}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      quick_reconnect: e.target.checked,
                    }))
                  }
                />
                <span>{t("aether.quickReconnect")}</span>
              </label>
              {overMasque && !isH2 && openerVal === "auto" && (
                <label
                  className="inline-flex cursor-pointer items-center gap-2 text-[var(--text-secondary)]"
                  title={t("aether.disableQuicV2Hint")}
                >
                  <input
                    type="checkbox"
                    checked={Boolean(cfg.no_quic_v2)}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        no_quic_v2: e.target.checked,
                      }))
                    }
                  />
                  <span>{t("aether.disableQuicV2")}</span>
                </label>
              )}
            </div>
          </div>

          {overMasque && !isH2 && (
            <div className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/35 p-3 sm:grid-cols-2">
              <label
                htmlFor={`${idPrefix}-aether-opener`}
                className="block text-xs font-medium text-[var(--text-secondary)]"
              >
                {t("aether.opener")}
                <select
                  id={`${idPrefix}-aether-opener`}
                  value={openerVal}
                  aria-describedby={`${idPrefix}-aether-opener-hint`}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, opener: e.target.value }))
                  }
                  className="c2ray-input mt-1 text-xs"
                >
                  <option value="auto">{t("aether.openerAuto")}</option>
                  <option value="stun">{t("aether.openerStun")}</option>
                  <option value="quic-v2">{t("aether.openerQuicV2")}</option>
                  <option value="off">{t("aether.openerOff")}</option>
                </select>
              </label>
              <p
                id={`${idPrefix}-aether-opener-hint`}
                className="self-center text-[11px] leading-relaxed text-[var(--text-muted)]"
              >
                {t("aether.openerHint")}
              </p>
            </div>
          )}

          {overMasque && (
            <fieldset className="space-y-2.5 rounded-2xl border border-violet-500/25 bg-violet-500/6 p-3.5">
              <legend className="inline-flex items-center gap-1.5 px-1.5 text-xs font-semibold text-[var(--text-primary)]">
                <Globe className="h-3.5 w-3.5 text-violet-600 dark:text-violet-400" />
                {t("aether.handshakeViaLegend")}
              </legend>
              <p className="text-[11px] text-[var(--text-secondary)]">
                {t("aether.handshakeViaDesc")}
              </p>

              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({ ...prev, handshake_via: "" }))
                  }
                  className={`rounded-lg border px-2 py-1 text-[11px] font-medium transition-colors ${
                    handshakeVal === ""
                      ? "border-[var(--brand-primary)] bg-cyan-500/15 text-[var(--brand-primary)]"
                      : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {t("aether.handshakeViaOff")}
                </button>
                {handshakeRegions.map((cc) => {
                  const active = handshakeVal.toUpperCase() === cc;
                  return (
                    <button
                      key={cc}
                      type="button"
                      onClick={() =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          handshake_via: active ? "" : cc,
                        }))
                      }
                      className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium transition-colors ${
                        active
                          ? "border-violet-500/60 bg-violet-500/18 text-violet-700 dark:text-violet-300"
                          : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <CountryFlag code={cc} className="h-3 w-4" />
                      <span>{cc}</span>
                    </button>
                  );
                })}
              </div>

              <div>
                <label
                  htmlFor={`${idPrefix}-aether-handshake-via`}
                  className="block text-xs font-medium text-[var(--text-secondary)]"
                >
                  {t("aether.handshakeViaInput")}
                </label>
                <input
                  id={`${idPrefix}-aether-handshake-via`}
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.handshake_via || ""}
                  aria-describedby={`${idPrefix}-aether-handshake-via-hint`}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      handshake_via: e.target.value,
                    }))
                  }
                  placeholder="DE or socks5://127.0.0.1:1080"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
                <p
                  id={`${idPrefix}-aether-handshake-via-hint`}
                  className="mt-1 text-[11px] text-[var(--text-muted)]"
                >
                  {t("aether.handshakeViaHint")}
                </p>
              </div>

              {handshakeVal !== "" && isH2 && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 p-2 text-[11px] text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
                  <span className="inline-flex items-center gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    {t("aether.handshakeViaH2Warn")}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      onChangeCfg((prev) => ({ ...prev, transport: "h3" }))
                    }
                    className="rounded-lg bg-amber-500/25 px-2 py-0.5 font-semibold text-amber-900 hover:bg-amber-500/35 dark:bg-amber-500/20 dark:text-amber-200"
                  >
                    {t("aether.switchToH3")}
                  </button>
                </div>
              )}

              {handshakeVal !== "" && ipVer === "v6" && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 p-2 text-[11px] text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
                  <span className="inline-flex items-center gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    {t("aether.handshakeViaV6Warn")}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      onChangeCfg((prev) => ({ ...prev, ip_version: "v4" }))
                    }
                    className="rounded-lg bg-amber-500/25 px-2 py-0.5 font-semibold text-amber-900 hover:bg-amber-500/35 dark:bg-amber-500/20 dark:text-amber-200"
                  >
                    {t("aether.switchToIPv4")}
                  </button>
                </div>
              )}

              {handshakeVal !== "" && cfg.psiphon_mode === "reverse" && (
                <div className="flex items-center gap-1.5 rounded-xl border border-red-500/35 bg-red-500/10 p-2 text-[11px] text-[var(--status-danger)]">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>{t("aether.handshakeViaReverseWarn")}</span>
                </div>
              )}

              {handshakeIsRegion && !psiphonInstalled && (
                <div className="flex items-center gap-1.5 rounded-xl border border-amber-500/40 bg-amber-500/15 p-2 text-[11px] text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>{t("psi.notInstalledBadge")}</span>
                </div>
              )}

              {handshakeIsProxy && Boolean(dialerProxyID) && (
                <div className="flex items-center gap-1.5 rounded-xl border border-red-500/35 bg-red-500/10 p-2 text-[11px] text-[var(--status-danger)]">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>{t("aether.handshakeViaProxyUpstreamWarn")}</span>
                </div>
              )}
            </fieldset>
          )}

          {proto === "wg-over-masque" && (
            <fieldset className="space-y-2.5 rounded-2xl border border-emerald-500/25 bg-emerald-500/6 p-3.5">
              <legend className="inline-flex items-center gap-1.5 px-1.5 text-xs font-semibold text-[var(--text-primary)]">
                <Globe className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                {t("aether.nat64Legend")}
              </legend>
              <p className="text-[11px] text-[var(--text-secondary)]">
                {t("aether.nat64Desc")}
              </p>

              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({ ...prev, nat64: "" }))
                  }
                  className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                    nat64IsAuto
                      ? "border-[var(--brand-primary)] bg-cyan-500/15 text-[var(--brand-primary)]"
                      : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {t("aether.nat64Auto")}
                </button>
                {NAT64_COUNTRIES.map((cc) => {
                  const active =
                    !nat64IsAuto &&
                    !nat64IsOff &&
                    nat64Tokens.some((tok) => tok.toUpperCase() === cc);
                  return (
                    <button
                      key={cc}
                      type="button"
                      onClick={() => toggleNat64Country(cc)}
                      className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                        active
                          ? "border-emerald-500/60 bg-emerald-500/18 text-emerald-700 dark:text-emerald-300"
                          : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <CountryFlag code={cc} className="h-3 w-4" />
                      <span>{cc}</span>
                    </button>
                  );
                })}
                <button
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({ ...prev, nat64: "off" }))
                  }
                  className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                    nat64IsOff
                      ? "border-amber-500/60 bg-amber-500/18 text-amber-800 dark:text-amber-300"
                      : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {t("aether.nat64Off")}
                </button>
              </div>

              <div>
                <label
                  htmlFor={`${idPrefix}-aether-nat64`}
                  className="block text-xs font-medium text-[var(--text-secondary)]"
                >
                  {t("aether.nat64Input")}
                </label>
                <input
                  id={`${idPrefix}-aether-nat64`}
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.nat64 || ""}
                  aria-describedby={`${idPrefix}-aether-nat64-hint`}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, nat64: e.target.value }))
                  }
                  placeholder="GB or NL,GB or 2a00:1098:2b::1:0:0/96"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
                <p
                  id={`${idPrefix}-aether-nat64-hint`}
                  className="mt-1 text-[11px] text-[var(--text-muted)]"
                >
                  {t("aether.nat64Hint")}
                </p>
              </div>

              {handshakeVal !== "" && nat64IsAuto && (
                <div className="flex items-start gap-1.5 rounded-xl border border-cyan-500/35 bg-cyan-500/10 p-2 text-[11px] text-[var(--text-secondary)]">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--brand-primary)]" />
                  <span>{t("aether.nat64WithHandshakeNote")}</span>
                </div>
              )}
            </fieldset>
          )}

          {/* Endpoint pinning or auto-scan */}
          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="px-1.5 text-xs font-semibold text-[var(--text-primary)]">
              {t("aether.endpointPinning")}
            </legend>

            {twoHops ? (
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("aether.outerEndpoint")}
                  <input
                    type="text"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={cfg.outer_endpoint || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        outer_endpoint: e.target.value,
                      }))
                    }
                    placeholder="Auto-scan (e.g. 162.159.193.1:443)"
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("aether.innerEndpoint")}
                  <input
                    type="text"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={cfg.inner_endpoint || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        inner_endpoint: e.target.value,
                      }))
                    }
                    placeholder="Auto-scan (e.g. 162.159.195.1:2408)"
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-3">
                <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                  {t("aether.pinnedEndpoint")}
                  <input
                    type="text"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={address}
                    onChange={(e) => onChangeAddress(e.target.value)}
                    placeholder="Leave empty for automatic Cloudflare endpoint scan"
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("aether.portOptional")}
                  <input
                    type="number"
                    min={0}
                    max={65535}
                    value={port || ""}
                    onChange={(e) => onChangePort(Number(e.target.value) || 0)}
                    placeholder="443 / 2408"
                    className="c2ray-input mt-1 tabular-nums"
                  />
                </label>
              </div>
            )}

            {overMasque && (
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("aether.h2Peer")}
                <input
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.h2_peer || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, h2_peer: e.target.value }))
                  }
                  placeholder="e.g. 162.159.192.1:443"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={scanning || !aetherInstalled}
                  onClick={() => void handleRunScan()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-violet-500/18 px-3 py-1.5 text-xs font-semibold text-violet-700 ring-1 ring-violet-500/35 hover:bg-violet-500/25 disabled:opacity-45 dark:text-violet-300"
                >
                  <Radar className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`} />
                  {scanning ? t("aether.scanningEdge") : t("aether.scanBestEndpoint")}
                </button>
                {scanning && (
                  <button
                    type="button"
                    onClick={() => void handleCancelScan()}
                    className="inline-flex items-center gap-1 rounded-xl bg-red-500/12 px-2.5 py-1.5 text-xs font-semibold text-[var(--status-danger)]"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    {t("common.cancel")}
                  </button>
                )}
              </div>
              {!aetherInstalled && (
                <span className="text-[11px] text-[var(--status-warning)]">
                  {t("aether.installAetherPrompt")}
                </span>
              )}
            </div>

            {(scanning || aetherScanEvent?.line || aetherScanEvent?.result) && (
              <div
                role="status"
                aria-live="polite"
                className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 font-mono text-[11px] text-[var(--text-secondary)]"
              >
                {aetherScanEvent?.result ? (
                  <div className="flex flex-wrap items-center gap-2 text-[var(--status-success)]">
                    <span>
                      {t("aether.foundEndpoint")} {aetherScanEvent.result.endpoint}
                      {aetherScanEvent.result.inner_endpoint
                        ? ` → ${aetherScanEvent.result.inner_endpoint}`
                        : ""}
                    </span>
                    {aetherScanEvent.result.exit_country && (
                      <span className="inline-flex items-center gap-1">
                        <CountryFlag code={aetherScanEvent.result.exit_country} />
                        {aetherScanEvent.result.exit_country}
                      </span>
                    )}
                    <span>({aetherScanEvent.result.duration_ms} ms)</span>
                  </div>
                ) : (
                  <div className="truncate">
                    {aetherScanEvent?.line || t("aether.probingCandidates")}
                  </div>
                )}
              </div>
            )}
          </fieldset>
        </div>
  );
}

export function AetherExtraTabPanels({
  idPrefix,
  activeTab,
  cfg,
  onChangeCfg,
  dialerProxyID,
  onChangeDialerProxyID,
  relayCandidates,
  selectedRelay,
  psiphonInstalled = false,
  psiphonAvailableRegions = [],
  previewCommand,
  previewErr,
  loadingPreview,
  onRefreshPreview,
}: Pick<
  AetherEditorTabsProps,
  | "idPrefix"
  | "activeTab"
  | "cfg"
  | "onChangeCfg"
  | "dialerProxyID"
  | "onChangeDialerProxyID"
  | "relayCandidates"
  | "selectedRelay"
  | "psiphonInstalled"
  | "psiphonAvailableRegions"
  | "previewCommand"
  | "previewErr"
  | "loadingPreview"
  | "onRefreshPreview"
>) {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const proto = cfg.protocol || "masque";
  const isWG = proto === "wg" || proto === "gool" || proto === "wg-over-masque";
  const nonAetherRelays = relayCandidates.filter(
    (p) => p.protocol.toLowerCase() !== "aether",
  );

  return (
    <>
      {/* TAB 2: TLS, ECH & FRAGMENT */}
      <div
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-security`}
        hidden={activeTab !== "security"}
      >
        <div className="space-y-4 pt-1">
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label
                htmlFor={`${idPrefix}-aether-masque-sni`}
                className="block text-xs font-medium text-[var(--text-secondary)]"
              >
                {t("aether.masqueSniLabel")}
              </label>
              <input
                id={`${idPrefix}-aether-masque-sni`}
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={cfg.masque_sni || ""}
                aria-describedby={`${idPrefix}-aether-masque-sni-hint`}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, masque_sni: e.target.value }))
                }
                placeholder="auto (www.cloudflare.com, cdnjs.cloudflare.com, ...)"
                className="c2ray-input mt-1 font-mono text-xs"
              />
              <p
                id={`${idPrefix}-aether-masque-sni-hint`}
                className="mt-1 text-[11px] text-[var(--text-muted)]"
              >
                {t("aether.masqueSniHint")}
              </p>
            </div>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("core.tlsFingerprint")}
              <select
                value={cfg.fingerprint || "chrome"}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, fingerprint: e.target.value }))
                }
                className="c2ray-input mt-1"
              >
                <option value="chrome">Chrome</option>
                <option value="chrome-120">Chrome 120</option>
                <option value="firefox">Firefox (ML-KEM768)</option>
                <option value="semi-python">Semi-Python</option>
                <option value="go">Go</option>
              </select>
            </label>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(() => {
              const sniRaw = (cfg.masque_sni || "").trim();
              const sniAuto = sniRaw === "" || sniRaw.toLowerCase() === "auto";
              const sniTokens = splitCommaTokens(sniRaw);
              const sniSet = new Set(sniTokens.map((x) => x.toLowerCase()));
              function toggleSni(host: string) {
                if (sniAuto) {
                  onChangeCfg((prev) => ({ ...prev, masque_sni: host }));
                  return;
                }
                const low = host.toLowerCase();
                if (sniSet.has(low)) {
                  const next = sniTokens.filter((x) => x.toLowerCase() !== low);
                  onChangeCfg((prev) => ({ ...prev, masque_sni: next.join(",") }));
                } else {
                  onChangeCfg((prev) => ({
                    ...prev,
                    masque_sni: [...sniTokens, host].join(","),
                  }));
                }
              }
              return (
                <>
                  <button
                    type="button"
                    onClick={() =>
                      onChangeCfg((prev) => ({ ...prev, masque_sni: "" }))
                    }
                    className={`rounded-lg border px-2 py-0.5 text-[11px] font-medium transition-colors ${
                      sniAuto
                        ? "border-[var(--brand-primary)] bg-cyan-500/15 text-[var(--brand-primary)]"
                        : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {t("aether.masqueSniAuto")}
                  </button>
                  {CLOUDFLARE_SNI_POOL.map((host) => {
                    const active = !sniAuto && sniSet.has(host.toLowerCase());
                    return (
                      <button
                        key={host}
                        type="button"
                        onClick={() => toggleSni(host)}
                        className={`rounded-lg border px-2 py-0.5 font-mono text-[11px] transition-colors ${
                          active
                            ? "border-[var(--brand-primary)] bg-cyan-500/15 text-[var(--brand-primary)]"
                            : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                        }`}
                      >
                        {host}
                      </button>
                    );
                  })}
                </>
              );
            })()}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 px-3.5 py-2.5 text-xs text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={Boolean(cfg.tls_verify)}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, tls_verify: e.target.checked }))
                }
              />
              <span>{t("aether.strictTlsVerify")}</span>
            </label>

            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 px-3.5 py-2.5 text-xs text-[var(--text-secondary)]">
              <label className="flex cursor-pointer items-center gap-2.5">
                <input
                  type="checkbox"
                  checked={Boolean(cfg.insecure)}
                  aria-describedby={`${idPrefix}-aether-insecure-hint`}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, insecure: e.target.checked }))
                  }
                />
                <span>{t("aether.skipRootCertVerify")}</span>
              </label>
              <p
                id={`${idPrefix}-aether-insecure-hint`}
                className="mt-1 pl-6 text-[10px] text-[var(--text-muted)]"
              >
                {t("aether.skipRootCertVerifyHint")}
              </p>
            </div>
          </div>

          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="px-1.5 text-xs font-semibold text-[var(--text-primary)]">
              {t("aether.tlsFragLegend")}
            </legend>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={Boolean(cfg.fragment)}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, fragment: e.target.checked }))
                }
              />
              <span>{t("aether.enableTlsFrag")}</span>
            </label>
            {cfg.fragment && (
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("aether.fragSize")}
                  <input
                    type="text"
                    autoCorrect="off"
                    spellCheck={false}
                    value={cfg.fragment_size || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        fragment_size: e.target.value,
                      }))
                    }
                    placeholder="e.g. 20-40"
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("aether.fragDelay")}
                  <input
                    type="text"
                    autoCorrect="off"
                    spellCheck={false}
                    value={cfg.fragment_delay || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        fragment_delay: e.target.value,
                      }))
                    }
                    placeholder="e.g. 5-15"
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
              </div>
            )}
          </fieldset>

          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="px-1.5 text-xs font-semibold text-[var(--text-primary)]">
              {t("aether.echLegend")}
            </legend>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={Boolean(cfg.ech)}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, ech: e.target.checked }))
                }
              />
              <span>{t("aether.enableEch")}</span>
            </label>
            {cfg.ech && (
              <div className="space-y-3">
                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("aether.echDns")}
                    <input
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={cfg.ech_dns || ""}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({ ...prev, ech_dns: e.target.value }))
                      }
                      placeholder="udp://1.1.1.1"
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("aether.echDomain")}
                    <input
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={cfg.ech_domain || ""}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          ech_domain: e.target.value,
                        }))
                      }
                      placeholder="cloudflare-ech.com"
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                </div>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("aether.manualEch")}
                  <input
                    type="text"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={cfg.ech_config || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({ ...prev, ech_config: e.target.value }))
                    }
                    placeholder="Leave blank for automatic DNS HTTPS/SVCB ECH lookup"
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
              </div>
            )}
          </fieldset>
        </div>
      </div>

      {/* TAB 3: EXIT, ZERO TRUST & CHAIN */}
      <div
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-finalmask`}
        hidden={activeTab !== "finalmask"}
      >
        <div className="space-y-4 pt-1">
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.exitLoc")}
              <input
                type="text"
                autoCorrect="off"
                autoCapitalize="characters"
                spellCheck={false}
                value={cfg.exit_loc || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, exit_loc: e.target.value }))
                }
                placeholder="e.g. !IR,AZ,RU or DE,NL"
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.exitRecheck")}
              <input
                type="number"
                min={0}
                value={cfg.exit_loc_secs || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    exit_loc_secs: Number(e.target.value) || 0,
                  }))
                }
                placeholder={t("common.default")}
                className="c2ray-input mt-1 tabular-nums text-xs"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.tunnelDns")}
              <input
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={cfg.dns || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, dns: e.target.value }))
                }
                placeholder="e.g. 1.1.1.1"
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
          </div>

          <div className="grid gap-3 sm:grid-cols-4">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.perfProfile")}
              <select
                value={cfg.perf || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, perf: e.target.value }))
                }
                className="c2ray-input mt-1 text-xs"
              >
                <option value="">{t("common.auto")}</option>
                <option value="low">Low Memory</option>
                <option value="medium">Medium</option>
                <option value="high">High Throughput</option>
              </select>
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.validateSecs")}
              <input
                type="number"
                min={0}
                value={cfg.validate_secs || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    validate_secs: Number(e.target.value) || 0,
                  }))
                }
                placeholder={t("common.default")}
                className="c2ray-input mt-1 tabular-nums text-xs"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.startupSecs")}
              <input
                type="number"
                min={0}
                value={cfg.startup_secs || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    startup_secs: Number(e.target.value) || 0,
                  }))
                }
                placeholder={t("common.default")}
                className="c2ray-input mt-1 tabular-nums text-xs"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.reconnectSecs")}
              <input
                type="number"
                min={0}
                value={cfg.reconnect_secs || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    reconnect_secs: Number(e.target.value) || 0,
                  }))
                }
                placeholder={t("common.default")}
                className="c2ray-input mt-1 tabular-nums text-xs"
              />
            </label>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs text-[var(--text-secondary)]">
            {isWG && (
              <>
                <label className="inline-flex items-center gap-2">
                  <span>{t("aether.wgKeepalive")}</span>
                  <input
                    type="number"
                    min={0}
                    max={300}
                    value={cfg.keepalive || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        keepalive: Number(e.target.value) || 0,
                      }))
                    }
                    placeholder="25"
                    className="c2ray-input w-20 py-1 tabular-nums text-xs"
                  />
                </label>
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={Boolean(cfg.no_profile_retry)}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        no_profile_retry: e.target.checked,
                      }))
                    }
                  />
                  <span>{t("aether.noProfileRetry")}</span>
                </label>
              </>
            )}
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input
                type="checkbox"
                checked={Boolean(cfg.no_data_check)}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    no_data_check: e.target.checked,
                  }))
                }
              />
              <span>{t("aether.disableDataCheck")}</span>
            </label>
          </div>

          {/* Upstream Xray Relay Chain */}
          <div className="rounded-2xl border border-violet-500/25 bg-violet-500/8 p-3.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                <Link2 className="h-3.5 w-3.5 text-violet-600 dark:text-violet-400" />
                <span>{t("aether.chainOverXray")}</span>
              </div>
              {selectedRelay && (
                <span className="inline-flex items-center gap-1 rounded-full bg-violet-500/18 px-2 py-0.5 text-[10px] font-bold text-violet-700 dark:text-violet-300">
                  <span>Xray {selectedRelay.remark}</span>
                  <ArrowRight className="h-3 w-3" />
                  <span>Aether WARP</span>
                </span>
              )}
            </div>
            <p className="mt-1 text-[11px] text-[var(--text-secondary)]">
              {t("aether.chainOverXrayDesc")}
            </p>
            <select
              value={dialerProxyID}
              onChange={(e) => onChangeDialerProxyID(e.target.value)}
              className="c2ray-input mt-2 text-xs"
            >
              <option value="">{t("aether.directNoXrayRelay")}</option>
              {nonAetherRelays.map((r) => (
                <option key={r.id} value={String(r.id)}>
                  [{r.protocol.toUpperCase()}] {r.remark}
                  {r.address ? ` (${r.address}:${r.port})` : ""}
                </option>
              ))}
            </select>
            {selectedRelay &&
              selectedRelay.protocol.toLowerCase() === "psiphon" &&
              (proto === "wg" ||
                proto === "gool" ||
                ((proto === "masque" || proto === "mim" || proto === "wg-over-masque") &&
                  (cfg.transport || "h3") !== "h2")) && (
                <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 p-2 text-[11px] text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
                  <span>{t("psi.udpChainWarning")}</span>
                  {(proto === "masque" || proto === "mim" || proto === "wg-over-masque") && (
                    <button
                      type="button"
                      onClick={() =>
                        onChangeCfg((prev) => ({ ...prev, transport: "h2" }))
                      }
                      className="rounded-lg bg-amber-500/25 px-2 py-0.5 font-semibold text-amber-900 hover:bg-amber-500/35 dark:bg-amber-500/20 dark:text-amber-200 dark:hover:bg-amber-500/30"
                    >
                      {t("psi.switchToH2")}
                    </button>
                  )}
                </div>
              )}
          </div>

          {/* Integrated Psiphon (off / chain / reverse / only) */}
          <AetherPsiphonSection
            idPrefix={idPrefix}
            psiphonMode={cfg.psiphon_mode || "off"}
            onChangePsiphonMode={(next) =>
              onChangeCfg((prev) => ({ ...prev, psiphon_mode: next }))
            }
            cfg={cfg.psiphon || {}}
            onChangeCfg={(updater) =>
              onChangeCfg((prev) => ({
                ...prev,
                psiphon: updater(prev.psiphon || {}),
              }))
            }
            aetherProtocol={proto}
            aetherTransport={cfg.transport || "h3"}
            onSwitchToH2={() =>
              onChangeCfg((prev) => ({ ...prev, transport: "h2" }))
            }
            psiphonInstalled={psiphonInstalled}
            availableRegions={psiphonAvailableRegions}
          />

          {/* Cloudflare Zero Trust */}
          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="inline-flex items-center gap-1.5 px-1.5 text-xs font-semibold text-[var(--text-primary)]">
              <Shield className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
              {t("aether.ztLegend")}
            </legend>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("aether.teamName")}
                <input
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.team || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, team: e.target.value }))
                  }
                  placeholder="my-org"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("aether.accessClientId")}
                <input
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.access_client_id || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      access_client_id: e.target.value,
                    }))
                  }
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("aether.accessClientSecret")}
                <input
                  type="password"
                  autoComplete="off"
                  value={cfg.access_client_secret || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      access_client_secret: e.target.value,
                    }))
                  }
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("aether.accessToken")}
                <input
                  type="password"
                  autoComplete="off"
                  value={cfg.access_token || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      access_token: e.target.value,
                    }))
                  }
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={Boolean(cfg.gateway)}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, gateway: e.target.checked }))
                }
              />
              <span>{t("aether.enableGateway")}</span>
            </label>
            <p className="text-[11px] text-[var(--text-muted)]">
              {t("aether.ztCertVerifyNote")}
            </p>
          </fieldset>

          {/* Aether Internal Routing */}
          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="inline-flex items-center gap-1.5 px-1.5 text-xs font-semibold text-[var(--text-primary)]">
              <Route className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
              {t("aether.internalRoutingLegend")}
            </legend>
            <p className="text-[11px] text-[var(--text-secondary)]">
              {t("aether.internalRoutingDesc")}
            </p>
            <div className="grid gap-3 sm:grid-cols-2">
              <label
                htmlFor={`${idPrefix}-aether-route-block`}
                className="block text-xs font-medium text-[var(--text-secondary)]"
              >
                {t("aether.routeBlock")}
                <input
                  id={`${idPrefix}-aether-route-block`}
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.route_block || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      route_block: e.target.value,
                    }))
                  }
                  placeholder="keyword:doubleclick,port:25"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label
                htmlFor={`${idPrefix}-aether-route-direct`}
                className="block text-xs font-medium text-[var(--text-secondary)]"
              >
                {t("aether.routeDirect")}
                <input
                  id={`${idPrefix}-aether-route-direct`}
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.route_direct || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      route_direct: e.target.value,
                    }))
                  }
                  placeholder="private,10.0.0.0/8,bank.ir"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            </div>
          </fieldset>

          {/* WARP API Overrides + Custom CLI */}
          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="px-1.5 text-xs font-semibold text-[var(--text-primary)]">
              {t("aether.warpOverridesLegend")}
            </legend>
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("core.apiAddress")}
                <input
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.api_address || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, api_address: e.target.value }))
                  }
                  placeholder="162.159.192.1:443"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("core.apiSni")}
                <input
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.api_sni || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, api_sni: e.target.value }))
                  }
                  placeholder="api.cloudflareclient.com"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("core.apiHost")}
                <input
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={cfg.api_host || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, api_host: e.target.value }))
                  }
                  placeholder="api.cloudflareclient.com"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            </div>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("aether.customCliArgs")}
              <input
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={cfg.custom_args || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, custom_args: e.target.value }))
                }
                placeholder="e.g. --scan-timeout 5 --mtu 1280"
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
          </fieldset>
        </div>
      </div>

      {/* TAB 4: LIVE AETHER CLI PREVIEW */}
      <div
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-preview`}
        hidden={activeTab !== "preview"}
      >
        <div className="space-y-3 pt-1">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--text-primary)]">
              <Terminal className="h-4 w-4 text-violet-600 dark:text-violet-400" />
              {t("aether.generatedCli")}
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={loadingPreview}
                onClick={onRefreshPreview}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <RefreshCw
                  className={`h-3 w-3 ${loadingPreview ? "animate-spin" : ""}`}
                />
                {t("common.refresh")}
              </button>
              <button
                type="button"
                disabled={!previewCommand}
                onClick={async () => {
                  await navigator.clipboard.writeText(previewCommand);
                  pushToast(t("aether.toastCopiedCli"), "success");
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
              >
                <Copy className="h-3 w-3" />
                {t("common.copy")}
              </button>
            </div>
          </div>

          {previewErr && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-[var(--status-danger)]">
              {previewErr}
            </div>
          )}

          <pre className="custom-scroll max-h-[300px] overflow-auto whitespace-pre-wrap break-all rounded-2xl border border-[var(--border-subtle)] bg-slate-950/90 p-4 font-mono text-[11px] leading-relaxed text-violet-100">
            {loadingPreview
              ? t("aether.buildingCli")
              : previewCommand || t("aether.noCliPreview")}
          </pre>

          <p className="text-[11px] text-[var(--text-muted)]">
            {t("aether.cliFooterNote")}
          </p>
        </div>
      </div>
    </>
  );
}
