import {
  ArrowRight,
  Copy,
  Link2,
  Radar,
  RefreshCw,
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

export function AetherGeneralSection({
  address,
  port,
  onChangeAddress,
  onChangePort,
  cfg,
  onChangeCfg,
  aetherInstalled,
  aetherScanEvent,
  buildPayload,
}: Pick<
  AetherEditorTabsProps,
  | "address"
  | "port"
  | "onChangeAddress"
  | "onChangePort"
  | "cfg"
  | "onChangeCfg"
  | "aetherInstalled"
  | "aetherScanEvent"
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
              {overMasque && !isH2 && (
                <label className="inline-flex cursor-pointer items-center gap-2 text-[var(--text-secondary)]">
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
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              MASQUE SNI (<code className="font-mono">--masque-sni</code>)
              <input
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={cfg.masque_sni || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, masque_sni: e.target.value }))
                }
                placeholder="www.cloudflare.com"
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>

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
