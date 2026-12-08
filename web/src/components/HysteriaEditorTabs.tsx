import {
  AlertTriangle,
  Copy,
  FileKey2,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  Upload,
} from "lucide-react";
import { type ChangeEvent } from "react";
import { CORE_THEME } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type {
  HysteriaForwardEntry,
  HysteriaProfileConfig,
  HysteriaRealmConfig,
  HysteriaTUNConfig,
} from "../lib/types";
import { CoreIcon } from "./CoreIcons";
import { useToast } from "./Toast";

const TECH_INPUT_PROPS = {
  autoCorrect: "off" as const,
  autoCapitalize: "none" as const,
  spellCheck: false,
};

function sanitizeIntInput(raw: string): number {
  const digits = raw.replace(/\D+/g, "");
  return digits ? Number(digits) : 0;
}

export function HysteriaEngineSelector({
  hyCore,
  onChangeHyCore,
  hysteriaInstalled,
}: {
  hyCore: string;
  onChangeHyCore: (next: "xray" | "hysteria") => void;
  hysteriaInstalled: boolean;
}) {
  const { t } = useI18n();
  const isNative = hyCore === "hysteria";

  return (
    <div className="space-y-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-semibold text-[var(--text-primary)]">
          {t("hy.engineLabel")}
        </span>
        {!hysteriaInstalled && isNative && (
          <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/18 px-2 py-0.5 text-[10px] font-semibold text-amber-800 dark:bg-amber-500/15 dark:text-amber-300">
            <AlertTriangle className="h-3 w-3" />
            {t("hy.binaryNotInstalled")}
          </span>
        )}
      </div>
      <div className="grid gap-2 sm:grid-cols-2">
        <button
          type="button"
          onClick={() => onChangeHyCore("xray")}
          className={`rounded-xl border px-3 py-2 text-left text-xs transition-colors ${
            !isNative
              ? "border-cyan-500/60 bg-cyan-500/10 text-[var(--text-primary)]"
              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          }`}
        >
          <div className="flex items-center gap-1.5 font-semibold">
            <CoreIcon name="xray" className={`h-3.5 w-3.5 ${CORE_THEME.xray.iconColor}`} />
            <span>{t("hy.engineXray")}</span>
          </div>
          <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">
            {t("hy.engineXrayDesc")}
          </div>
        </button>
        <button
          type="button"
          onClick={() => onChangeHyCore("hysteria")}
          className={`rounded-xl border px-3 py-2 text-left text-xs transition-colors ${
            isNative
              ? "border-amber-500/60 bg-amber-500/10 text-[var(--text-primary)]"
              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          }`}
        >
          <div className="flex items-center gap-1.5 font-semibold">
            <CoreIcon name="hysteria" className={`h-3.5 w-3.5 ${CORE_THEME.hysteria.iconColor}`} />
            <span>{t("hy.engineHysteria")}</span>
          </div>
          <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">
            {t("hy.engineHysteriaDesc")}
          </div>
        </button>
      </div>
    </div>
  );
}

interface HysteriaGeneralProps {
  address: string;
  port: number;
  password: string;
  obfs: string;
  obfsPassword: string;
  hyCongestion: string;
  upMbps: string;
  downMbps: string;
  onChangeAddress: (v: string) => void;
  onChangePort: (v: number) => void;
  onChangePassword: (v: string) => void;
  onChangeObfs: (v: string) => void;
  onChangeObfsPassword: (v: string) => void;
  onChangeHyCongestion: (v: string) => void;
  onChangeUpMbps: (v: string) => void;
  onChangeDownMbps: (v: string) => void;
  cfg: HysteriaProfileConfig;
  onChangeCfg: (updater: (prev: HysteriaProfileConfig) => HysteriaProfileConfig) => void;
}

export function HysteriaGeneralSection({
  address,
  port,
  password,
  obfs,
  obfsPassword,
  hyCongestion,
  upMbps,
  downMbps,
  onChangeAddress,
  onChangePort,
  onChangePassword,
  onChangeObfs,
  onChangeObfsPassword,
  onChangeHyCongestion,
  onChangeUpMbps,
  onChangeDownMbps,
  cfg,
  onChangeCfg,
}: HysteriaGeneralProps) {
  const { t } = useI18n();
  const runMode = cfg.run_mode === "standalone" ? "standalone" : "bridge";
  const cong = hyCongestion === "bbr" || hyCongestion === "reno" ? hyCongestion : "";

  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {t("hy.runMode")}
          <select
            value={runMode}
            onChange={(e) =>
              onChangeCfg((prev) => ({
                ...prev,
                run_mode: e.target.value as "bridge" | "standalone",
              }))
            }
            className="c2ray-input mt-1"
          >
            <option value="bridge">{t("hy.runModeBridge")}</option>
            <option value="standalone">{t("hy.runModeStandalone")}</option>
          </select>
        </label>
        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {t("hy.serverOverride")}
          <input
            type="text"
            value={cfg.server_override || ""}
            onChange={(e) =>
              onChangeCfg((prev) => ({ ...prev, server_override: e.target.value }))
            }
            placeholder="realm://token@host/realm or host:p1,p2-p3"
            {...TECH_INPUT_PROPS}
            className="c2ray-input mt-1 font-mono text-xs"
          />
        </label>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
          {t("editor.address")}
          <input
            type="text"
            name="address"
            value={address}
            onChange={(e) => onChangeAddress(e.target.value)}
            placeholder="edge.example.com"
            {...TECH_INPUT_PROPS}
            className="c2ray-input mt-1 font-mono text-xs"
          />
        </label>
        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {t("editor.port")}
          <input
            type="number"
            name="port"
            min={1}
            max={65535}
            value={port}
            onChange={(e) => onChangePort(Number(e.target.value))}
            className="c2ray-input mt-1 tabular-nums"
          />
        </label>
      </div>

      <label className="block text-xs font-medium text-[var(--text-secondary)]">
        {t("hy.authUserPass")}
        <input
          type="text"
          name="password"
          value={password}
          onChange={(e) => onChangePassword(e.target.value)}
          placeholder="password or username:password"
          {...TECH_INPUT_PROPS}
          className="c2ray-input mt-1 font-mono text-xs"
        />
      </label>

      <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-2">
        <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
          {t("hy.obfsLegend")}
        </legend>
        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {t("editor.obfsType")}
          <select
            value={obfs}
            onChange={(e) => onChangeObfs(e.target.value)}
            className="c2ray-input mt-1"
          >
            <option value="">{t("common.none")}</option>
            <option value="salamander">salamander</option>
            <option value="gecko">gecko (experimental)</option>
          </select>
        </label>
        {(obfs === "salamander" || obfs === "gecko") && (
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("editor.salamanderPassword")}
            <input
              type="text"
              value={obfsPassword}
              onChange={(e) => onChangeObfsPassword(e.target.value)}
              {...TECH_INPUT_PROPS}
              className="c2ray-input mt-1 font-mono text-xs"
            />
          </label>
        )}
        {obfs === "gecko" && (
          <>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("hy.geckoMinSize")}
              <input
                type="number"
                min={0}
                value={cfg.gecko_min_packet_size || 0}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    gecko_min_packet_size: sanitizeIntInput(e.target.value),
                  }))
                }
                className="c2ray-input mt-1 tabular-nums"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("hy.geckoMaxSize")}
              <input
                type="number"
                min={0}
                value={cfg.gecko_max_packet_size || 0}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    gecko_max_packet_size: sanitizeIntInput(e.target.value),
                  }))
                }
                className="c2ray-input mt-1 tabular-nums"
              />
            </label>
          </>
        )}
      </fieldset>

      <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
        <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
          {t("hy.congestionBwLegend")}
        </legend>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("editor.congestionControl")}
            <select
              value={cong}
              onChange={(e) => onChangeHyCongestion(e.target.value)}
              className="c2ray-input mt-1"
            >
              <option value="">{t("hy.congAutoBrutal")}</option>
              <option value="bbr">bbr</option>
              <option value="reno">reno</option>
            </select>
          </label>
          {(cong === "" || cong === "bbr") && (
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("hy.bbrProfile")}
              <select
                value={cfg.bbr_profile || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, bbr_profile: e.target.value }))
                }
                className="c2ray-input mt-1"
              >
                <option value="">standard (default)</option>
                <option value="conservative">conservative</option>
                <option value="aggressive">aggressive</option>
              </select>
            </label>
          )}
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("hy.bwUp")}
            <input
              type="text"
              value={cfg.bandwidth_up || (upMbps && upMbps !== "0" ? `${upMbps} mbps` : "")}
              onChange={(e) => {
                const v = e.target.value;
                onChangeUpMbps("");
                onChangeCfg((prev) => ({ ...prev, bandwidth_up: v }));
              }}
              placeholder="e.g. 50 mbps"
              {...TECH_INPUT_PROPS}
              className="c2ray-input mt-1 font-mono text-xs"
            />
          </label>
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("hy.bwDown")}
            <input
              type="text"
              value={cfg.bandwidth_down || (downMbps && downMbps !== "0" ? `${downMbps} mbps` : "")}
              onChange={(e) => {
                const v = e.target.value;
                onChangeDownMbps("");
                onChangeCfg((prev) => ({ ...prev, bandwidth_down: v }));
              }}
              placeholder="e.g. 200 mbps or 1 gbps"
              {...TECH_INPUT_PROPS}
              className="c2ray-input mt-1 font-mono text-xs"
            />
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-4 pt-1">
          <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={Boolean(cfg.disable_loss_compensation)}
              onChange={(e) =>
                onChangeCfg((prev) => ({
                  ...prev,
                  disable_loss_compensation: e.target.checked,
                }))
              }
            />
            <span>{t("hy.disableLossComp")}</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={Boolean(cfg.fast_open)}
              onChange={(e) =>
                onChangeCfg((prev) => ({ ...prev, fast_open: e.target.checked }))
              }
            />
            <span>{t("hy.fastOpen")}</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={Boolean(cfg.lazy)}
              onChange={(e) =>
                onChangeCfg((prev) => ({ ...prev, lazy: e.target.checked }))
              }
            />
            <span>{t("hy.lazyMode")}</span>
          </label>
        </div>
      </fieldset>
    </div>
  );
}

interface HysteriaExtraTabPanelsProps {
  idPrefix: string;
  activeTab: string;
  cfg: HysteriaProfileConfig;
  onChangeCfg: (updater: (prev: HysteriaProfileConfig) => HysteriaProfileConfig) => void;
  hyUDPHopPorts: string;
  hyUDPHopInterval: string;
  hyDisablePMTU: boolean;
  onChangeHyUDPHopPorts: (v: string) => void;
  onChangeHyUDPHopInterval: (v: string) => void;
  onChangeHyDisablePMTU: (v: boolean) => void;
  sni: string;
  allowInsecure: boolean;
  pinnedPeerCertSha256: string;
  echConfigList: string;
  onChangeSni: (v: string) => void;
  onChangeAllowInsecure: (v: boolean) => void;
  onChangePinnedPeerCertSha256: (v: string) => void;
  onChangeEchConfigList: (v: string) => void;
  previewYAML: string;
  previewWarnings: string[];
  previewErr: string;
  loadingPreview: boolean;
  onRefreshPreview: () => void;
}

export function HysteriaExtraTabPanels({
  idPrefix,
  activeTab,
  cfg,
  onChangeCfg,
  hyUDPHopPorts,
  hyUDPHopInterval,
  hyDisablePMTU,
  onChangeHyUDPHopPorts,
  onChangeHyUDPHopInterval,
  onChangeHyDisablePMTU,
  sni,
  allowInsecure,
  pinnedPeerCertSha256,
  echConfigList,
  onChangeSni,
  onChangeAllowInsecure,
  onChangePinnedPeerCertSha256,
  onChangeEchConfigList,
  previewYAML,
  previewWarnings,
  previewErr,
  loadingPreview,
  onRefreshPreview,
}: HysteriaExtraTabPanelsProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();

  const hopMode =
    cfg.min_hop_interval || cfg.max_hop_interval ? "random" : "fixed";
  const realm: HysteriaRealmConfig = cfg.realm || {};
  const mimic = cfg.mimic || {};
  const tun: HysteriaTUNConfig = cfg.tun || {};
  const tcpFwd = cfg.tcp_forwarding || [];
  const udpFwd = cfg.udp_forwarding || [];
  const isStandalone = cfg.run_mode === "standalone";

  function handlePemUpload(
    field: "ca_pem" | "client_cert_pem" | "client_key_pem",
    e: ChangeEvent<HTMLInputElement>,
  ) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    void file.text().then((text) => {
      onChangeCfg((prev) => ({ ...prev, [field]: text }));
    });
  }

  return (
    <>
      {/* TAB: QUIC & PORT HOPPING */}
      <div
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-transport`}
        hidden={activeTab !== "transport"}
      >
        <div className="space-y-4 pt-1">
          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
              {t("editor.udpHopLegend")}
            </legend>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("editor.hopPorts")}
                <input
                  type="text"
                  value={hyUDPHopPorts}
                  onChange={(e) => onChangeHyUDPHopPorts(e.target.value)}
                  placeholder="20000-50000 or 123,5000-6000"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("hy.hopIntervalMode")}
                <select
                  value={hopMode}
                  onChange={(e) => {
                    if (e.target.value === "random") {
                      onChangeHyUDPHopInterval("");
                      onChangeCfg((prev) => ({
                        ...prev,
                        min_hop_interval: prev.min_hop_interval || "15s",
                        max_hop_interval: prev.max_hop_interval || "45s",
                      }));
                    } else {
                      onChangeCfg((prev) => ({
                        ...prev,
                        min_hop_interval: "",
                        max_hop_interval: "",
                      }));
                    }
                  }}
                  className="c2ray-input mt-1"
                >
                  <option value="fixed">{t("hy.hopFixed")}</option>
                  <option value="random">{t("hy.hopRandom")}</option>
                </select>
              </label>
            </div>
            {hopMode === "fixed" ? (
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("editor.hopInterval")}
                <input
                  type="text"
                  value={hyUDPHopInterval}
                  onChange={(e) => onChangeHyUDPHopInterval(e.target.value)}
                  placeholder="30s"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("hy.minHopInterval")}
                  <input
                    type="text"
                    value={cfg.min_hop_interval || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        min_hop_interval: e.target.value,
                      }))
                    }
                    placeholder="15s"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("hy.maxHopInterval")}
                  <input
                    type="text"
                    value={cfg.max_hop_interval || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        max_hop_interval: e.target.value,
                      }))
                    }
                    placeholder="45s"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
              </div>
            )}
          </fieldset>

          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                {t("hy.quicWindowsLegend")}
              </legend>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      init_stream_receive_window: 8388608,
                      max_stream_receive_window: 8388608,
                      init_conn_receive_window: 20971520,
                      max_conn_receive_window: 20971520,
                    }))
                  }
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]"
                >
                  8M / 20M
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      init_stream_receive_window: 26843545,
                      max_stream_receive_window: 26843545,
                      init_conn_receive_window: 67108864,
                      max_conn_receive_window: 67108864,
                    }))
                  }
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]"
                >
                  25M / 64M (High-BDP)
                </button>
              </div>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                initStreamReceiveWindow
                <input
                  type="number"
                  min={0}
                  value={cfg.init_stream_receive_window || 0}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      init_stream_receive_window: sanitizeIntInput(e.target.value),
                    }))
                  }
                  className="c2ray-input mt-1 tabular-nums"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                maxStreamReceiveWindow
                <input
                  type="number"
                  min={0}
                  value={cfg.max_stream_receive_window || 0}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      max_stream_receive_window: sanitizeIntInput(e.target.value),
                    }))
                  }
                  className="c2ray-input mt-1 tabular-nums"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                initConnReceiveWindow
                <input
                  type="number"
                  min={0}
                  value={cfg.init_conn_receive_window || 0}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      init_conn_receive_window: sanitizeIntInput(e.target.value),
                    }))
                  }
                  className="c2ray-input mt-1 tabular-nums"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                maxConnReceiveWindow
                <input
                  type="number"
                  min={0}
                  value={cfg.max_conn_receive_window || 0}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      max_conn_receive_window: sanitizeIntInput(e.target.value),
                    }))
                  }
                  className="c2ray-input mt-1 tabular-nums"
                />
              </label>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                maxIdleTimeout
                <input
                  type="text"
                  value={cfg.max_idle_timeout_str || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      max_idle_timeout_str: e.target.value,
                    }))
                  }
                  placeholder="30s"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                keepAlivePeriod
                <input
                  type="text"
                  value={cfg.keep_alive_period_str || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      keep_alive_period_str: e.target.value,
                    }))
                  }
                  placeholder="10s"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-4 pt-1">
              <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={hyDisablePMTU}
                  onChange={(e) => onChangeHyDisablePMTU(e.target.checked)}
                />
                <span>{t("editor.disablePmtu")}</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={Boolean(cfg.disable_chrome_parrot)}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      disable_chrome_parrot: e.target.checked,
                    }))
                  }
                />
                <span>{t("hy.disableChromeParrot")}</span>
              </label>
            </div>
          </fieldset>

          <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-3">
            <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
              {t("hy.sockoptsLegend")}
            </legend>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              bindInterface
              <input
                type="text"
                value={cfg.bind_interface || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, bind_interface: e.target.value }))
                }
                placeholder="eth0"
                {...TECH_INPUT_PROPS}
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              fwmark
              <input
                type="number"
                min={0}
                value={cfg.firewall_mark || 0}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    firewall_mark: sanitizeIntInput(e.target.value),
                  }))
                }
                className="c2ray-input mt-1 tabular-nums"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              fdControlUnixSocket
              <input
                type="text"
                value={cfg.fd_control_unix_socket || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    fd_control_unix_socket: e.target.value,
                  }))
                }
                placeholder="/tmp/hy.sock"
                {...TECH_INPUT_PROPS}
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
          </fieldset>
        </div>
      </div>

      {/* TAB: TLS & mTLS */}
      <div
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-security`}
        hidden={activeTab !== "security"}
      >
        <div className="space-y-4 pt-1">
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              SNI (Server Name)
              <input
                type="text"
                value={sni}
                onChange={(e) => onChangeSni(e.target.value)}
                placeholder="example.com"
                {...TECH_INPUT_PROPS}
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              pinSHA256
              <input
                type="text"
                value={pinnedPeerCertSha256}
                onChange={(e) => onChangePinnedPeerCertSha256(e.target.value)}
                placeholder="SHA-256 certificate fingerprint"
                {...TECH_INPUT_PROPS}
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
          </div>

          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            ECH (Base64 ConfigList or File Path)
            <input
              type="text"
              value={echConfigList}
              onChange={(e) => onChangeEchConfigList(e.target.value)}
              placeholder="AEv+DQ..."
              {...TECH_INPUT_PROPS}
              className="c2ray-input mt-1 font-mono text-xs"
            />
          </label>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={allowInsecure}
              onChange={(e) => onChangeAllowInsecure(e.target.checked)}
            />
            <span>{t("editor.allowInsecure")}</span>
          </label>

          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="flex items-center gap-1.5 px-1 text-[11px] font-semibold text-[var(--text-primary)]">
              <FileKey2 className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
              {t("hy.certsLegend")}
            </legend>
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-[var(--text-secondary)]">
                  {t("hy.customCa")}
                </span>
                <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]">
                  <Upload className="h-3 w-3" />
                  {t("hy.loadPemFile")}
                  <input
                    type="file"
                    accept=".pem,.crt,.cer,.txt"
                    onChange={(e) => handlePemUpload("ca_pem", e)}
                    className="hidden"
                  />
                </label>
              </div>
              <input
                type="text"
                value={cfg.ca_path || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, ca_path: e.target.value }))
                }
                placeholder="/path/to/ca.crt (or paste PEM below)"
                {...TECH_INPUT_PROPS}
                className="c2ray-input font-mono text-xs"
              />
              <textarea
                rows={2}
                value={cfg.ca_pem || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({ ...prev, ca_pem: e.target.value }))
                }
                placeholder="-----BEGIN CERTIFICATE-----"
                {...TECH_INPUT_PROPS}
                className="c2ray-input font-mono text-[11px]"
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[var(--text-secondary)]">
                    {t("hy.clientCert")}
                  </span>
                  <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]">
                    <Upload className="h-3 w-3" />
                    PEM
                    <input
                      type="file"
                      accept=".pem,.crt,.cer,.txt"
                      onChange={(e) => handlePemUpload("client_cert_pem", e)}
                      className="hidden"
                    />
                  </label>
                </div>
                <input
                  type="text"
                  value={cfg.client_cert_path || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      client_cert_path: e.target.value,
                    }))
                  }
                  placeholder="/path/to/client.crt"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input font-mono text-xs"
                />
                <textarea
                  rows={2}
                  value={cfg.client_cert_pem || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      client_cert_pem: e.target.value,
                    }))
                  }
                  placeholder="-----BEGIN CERTIFICATE-----"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input font-mono text-[11px]"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[var(--text-secondary)]">
                    {t("hy.clientKey")}
                  </span>
                  <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]">
                    <Upload className="h-3 w-3" />
                    PEM
                    <input
                      type="file"
                      accept=".pem,.key,.txt"
                      onChange={(e) => handlePemUpload("client_key_pem", e)}
                      className="hidden"
                    />
                  </label>
                </div>
                <input
                  type="text"
                  value={cfg.client_key_path || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      client_key_path: e.target.value,
                    }))
                  }
                  placeholder="/path/to/client.key"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input font-mono text-xs"
                />
                <textarea
                  rows={2}
                  value={cfg.client_key_pem || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      client_key_pem: e.target.value,
                    }))
                  }
                  placeholder="-----BEGIN PRIVATE KEY-----"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input font-mono text-[11px]"
                />
              </div>
            </div>
          </fieldset>
        </div>
      </div>

      {/* TAB: ADVANCED (REALM, MIMIC, STANDALONE) */}
      <div
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-finalmask`}
        hidden={activeTab !== "finalmask"}
      >
        <div className="space-y-4 pt-1">
          {/* Realm P2P */}
          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
              {t("hy.realmLegend")}
            </legend>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                stunServers
                <input
                  type="text"
                  value={(realm.stun_servers || []).join(", ")}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      realm: {
                        ...(prev.realm || {}),
                        stun_servers: e.target.value
                          .split(",")
                          .map((s) => s.trim())
                          .filter(Boolean),
                      },
                    }))
                  }
                  placeholder="stun.nextcloud.com:3478, stun.sip.us:3478"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                stunTimeout
                <input
                  type="text"
                  value={realm.stun_timeout || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      realm: { ...(prev.realm || {}), stun_timeout: e.target.value },
                    }))
                  }
                  placeholder="5s"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                punchTimeout
                <input
                  type="text"
                  value={realm.punch_timeout || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      realm: { ...(prev.realm || {}), punch_timeout: e.target.value },
                    }))
                  }
                  placeholder="10s"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                ipMode
                <select
                  value={realm.ip_mode || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      realm: { ...(prev.realm || {}), ip_mode: e.target.value },
                    }))
                  }
                  className="c2ray-input mt-1"
                >
                  <option value="">dual (default)</option>
                  <option value="v4">v4</option>
                  <option value="v6">v6</option>
                </select>
              </label>
              <div className="flex flex-wrap items-center gap-4 pt-4">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={Boolean(realm.insecure)}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        realm: { ...(prev.realm || {}), insecure: e.target.checked },
                      }))
                    }
                  />
                  <span>realm.insecure</span>
                </label>
                <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={Boolean(realm.port_mapping_enabled)}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        realm: {
                          ...(prev.realm || {}),
                          port_mapping_enabled: e.target.checked,
                        },
                      }))
                    }
                  />
                  <span>UPnP / NAT-PMP</span>
                </label>
              </div>
            </div>
            {realm.port_mapping_enabled && (
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  portMapping.timeout
                  <input
                    type="text"
                    value={realm.port_mapping_timeout || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        realm: {
                          ...(prev.realm || {}),
                          port_mapping_timeout: e.target.value,
                        },
                      }))
                    }
                    placeholder="3s"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  portMapping.lifetime
                  <input
                    type="text"
                    value={realm.port_mapping_lifetime || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        realm: {
                          ...(prev.realm || {}),
                          port_mapping_lifetime: e.target.value,
                        },
                      }))
                    }
                    placeholder="2h"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
              </div>
            )}
          </fieldset>

          {/* Mimic (Linux eBPF/XDP) */}
          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
              {t("hy.mimicLegend")}
            </legend>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={Boolean(mimic.enabled)}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    mimic: { ...(prev.mimic || {}), enabled: e.target.checked },
                  }))
                }
              />
              <span>{t("hy.mimicEnable")}</span>
            </label>
            {mimic.enabled && (
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  interface
                  <input
                    type="text"
                    value={mimic.interface || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        mimic: { ...(prev.mimic || {}), interface: e.target.value },
                      }))
                    }
                    placeholder="eth0"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  xdpMode
                  <input
                    type="text"
                    value={mimic.xdp_mode || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        mimic: { ...(prev.mimic || {}), xdp_mode: e.target.value },
                      }))
                    }
                    placeholder="skb / native"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  path
                  <input
                    type="text"
                    value={mimic.path || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        mimic: { ...(prev.mimic || {}), path: e.target.value },
                      }))
                    }
                    placeholder="/usr/bin/mimic"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  extraArgs
                  <input
                    type="text"
                    value={(mimic.extra_args || []).join(" ")}
                    onChange={(e) =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        mimic: {
                          ...(prev.mimic || {}),
                          extra_args: e.target.value
                            .split(/\s+/)
                            .map((s) => s.trim())
                            .filter(Boolean),
                        },
                      }))
                    }
                    placeholder="--padding random"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
              </div>
            )}
          </fieldset>

          {/* Standalone Modes */}
          <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
            <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
              {t("hy.standaloneModesLegend")}
            </legend>
            {!isStandalone && (
              <div className="rounded-xl border border-amber-500/35 bg-amber-500/15 px-3 py-2 text-[11px] text-amber-800 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-300">
                {t("hy.standaloneOnlyHint")}
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={Boolean(cfg.socks5_disable_udp)}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      socks5_disable_udp: e.target.checked,
                    }))
                  }
                />
                <span>socks5.disableUDP</span>
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                http.realm
                <input
                  type="text"
                  value={cfg.http_realm || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({ ...prev, http_realm: e.target.value }))
                  }
                  placeholder="Hysteria"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            </div>

            {/* TCP Forwarding */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[var(--text-secondary)]">
                  tcpForwarding
                </span>
                <button
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      tcp_forwarding: [
                        ...(prev.tcp_forwarding || []),
                        { listen: "127.0.0.1:8088", remote: "127.0.0.1:80" },
                      ],
                    }))
                  }
                  className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]"
                >
                  <Plus className="h-3 w-3" />
                  {t("hy.addForwardRule")}
                </button>
              </div>
              {tcpFwd.map((item: HysteriaForwardEntry, idx: number) => (
                <div key={idx} className="grid grid-cols-12 items-center gap-2">
                  <input
                    type="text"
                    value={item.listen}
                    onChange={(e) =>
                      onChangeCfg((prev) => {
                        const list = [...(prev.tcp_forwarding || [])];
                        list[idx] = { ...list[idx], listen: e.target.value };
                        return { ...prev, tcp_forwarding: list };
                      })
                    }
                    placeholder="listen (127.0.0.1:8088)"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input col-span-5 font-mono text-xs"
                  />
                  <input
                    type="text"
                    value={item.remote}
                    onChange={(e) =>
                      onChangeCfg((prev) => {
                        const list = [...(prev.tcp_forwarding || [])];
                        list[idx] = { ...list[idx], remote: e.target.value };
                        return { ...prev, tcp_forwarding: list };
                      })
                    }
                    placeholder="remote (host:port)"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input col-span-6 font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        tcp_forwarding: (prev.tcp_forwarding || []).filter(
                          (_, i) => i !== idx,
                        ),
                      }))
                    }
                    className="col-span-1 flex justify-center text-[var(--status-danger)]"
                    aria-label="Remove"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>

            {/* UDP Forwarding */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[var(--text-secondary)]">
                  udpForwarding
                </span>
                <button
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      udp_forwarding: [
                        ...(prev.udp_forwarding || []),
                        {
                          listen: "127.0.0.1:5353",
                          remote: "1.1.1.1:53",
                          timeout: "60s",
                        },
                      ],
                    }))
                  }
                  className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]"
                >
                  <Plus className="h-3 w-3" />
                  {t("hy.addForwardRule")}
                </button>
              </div>
              {udpFwd.map((item: HysteriaForwardEntry, idx: number) => (
                <div key={idx} className="grid grid-cols-12 items-center gap-2">
                  <input
                    type="text"
                    value={item.listen}
                    onChange={(e) =>
                      onChangeCfg((prev) => {
                        const list = [...(prev.udp_forwarding || [])];
                        list[idx] = { ...list[idx], listen: e.target.value };
                        return { ...prev, udp_forwarding: list };
                      })
                    }
                    placeholder="listen"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input col-span-4 font-mono text-xs"
                  />
                  <input
                    type="text"
                    value={item.remote}
                    onChange={(e) =>
                      onChangeCfg((prev) => {
                        const list = [...(prev.udp_forwarding || [])];
                        list[idx] = { ...list[idx], remote: e.target.value };
                        return { ...prev, udp_forwarding: list };
                      })
                    }
                    placeholder="remote"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input col-span-5 font-mono text-xs"
                  />
                  <input
                    type="text"
                    value={item.timeout || ""}
                    onChange={(e) =>
                      onChangeCfg((prev) => {
                        const list = [...(prev.udp_forwarding || [])];
                        list[idx] = { ...list[idx], timeout: e.target.value };
                        return { ...prev, udp_forwarding: list };
                      })
                    }
                    placeholder="60s"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input col-span-2 font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      onChangeCfg((prev) => ({
                        ...prev,
                        udp_forwarding: (prev.udp_forwarding || []).filter(
                          (_, i) => i !== idx,
                        ),
                      }))
                    }
                    className="col-span-1 flex justify-center text-[var(--status-danger)]"
                    aria-label="Remove"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>

            {/* TProxy & Redirect */}
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                tcpTProxy.listen
                <input
                  type="text"
                  value={cfg.tcp_tproxy_listen || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      tcp_tproxy_listen: e.target.value,
                    }))
                  }
                  placeholder="127.0.0.1:2500"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                tcpRedirect.listen
                <input
                  type="text"
                  value={cfg.tcp_redirect_listen || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      tcp_redirect_listen: e.target.value,
                    }))
                  }
                  placeholder="127.0.0.1:3500"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                udpTProxy.listen
                <input
                  type="text"
                  value={cfg.udp_tproxy_listen || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      udp_tproxy_listen: e.target.value,
                    }))
                  }
                  placeholder="127.0.0.1:2501"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                udpTProxy.timeout
                <input
                  type="text"
                  value={cfg.udp_tproxy_timeout || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      udp_tproxy_timeout: e.target.value,
                    }))
                  }
                  placeholder="20s"
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            </div>

            {/* Hysteria Built-in TUN */}
            <div className="space-y-2 border-t border-[var(--border-subtle)] pt-3">
              <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-[var(--text-primary)]">
                <input
                  type="checkbox"
                  checked={Boolean(tun.enabled)}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      tun: { ...(prev.tun || {}), enabled: e.target.checked },
                    }))
                  }
                />
                <Shield className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
                <span>{t("hy.nativeTunEnable")}</span>
              </label>
              {tun.enabled && (
                <div className="grid gap-3 sm:grid-cols-3">
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    tun.name
                    <input
                      type="text"
                      value={tun.name || ""}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: { ...(prev.tun || {}), name: e.target.value },
                        }))
                      }
                      placeholder="hytun"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    tun.mtu
                    <input
                      type="number"
                      min={0}
                      value={tun.mtu || 1500}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: {
                            ...(prev.tun || {}),
                            mtu: sanitizeIntInput(e.target.value),
                          },
                        }))
                      }
                      className="c2ray-input mt-1 tabular-nums"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    tun.timeout
                    <input
                      type="text"
                      value={tun.timeout || ""}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: { ...(prev.tun || {}), timeout: e.target.value },
                        }))
                      }
                      placeholder="5m"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    tun.address.ipv4
                    <input
                      type="text"
                      value={tun.ipv4 || ""}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: { ...(prev.tun || {}), ipv4: e.target.value },
                        }))
                      }
                      placeholder="100.100.100.101/30"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                    tun.address.ipv6
                    <input
                      type="text"
                      value={tun.ipv6 || ""}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: { ...(prev.tun || {}), ipv6: e.target.value },
                        }))
                      }
                      placeholder="2001::ffff:ffff:ffff:fff1/126"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    route.ipv4
                    <input
                      type="text"
                      value={(tun.route_ipv4 || []).join(", ")}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: {
                            ...(prev.tun || {}),
                            route_ipv4: e.target.value
                              .split(",")
                              .map((s) => s.trim())
                              .filter(Boolean),
                          },
                        }))
                      }
                      placeholder="0.0.0.0/0"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    route.ipv4Exclude
                    <input
                      type="text"
                      value={(tun.route_ipv4_exclude || []).join(", ")}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: {
                            ...(prev.tun || {}),
                            route_ipv4_exclude: e.target.value
                              .split(",")
                              .map((s) => s.trim())
                              .filter(Boolean),
                          },
                        }))
                      }
                      placeholder="192.168.0.0/16"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    route.ipv6
                    <input
                      type="text"
                      value={(tun.route_ipv6 || []).join(", ")}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: {
                            ...(prev.tun || {}),
                            route_ipv6: e.target.value
                              .split(",")
                              .map((s) => s.trim())
                              .filter(Boolean),
                          },
                        }))
                      }
                      placeholder="2000::/3"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-3">
                    route.ipv6Exclude
                    <input
                      type="text"
                      value={(tun.route_ipv6_exclude || []).join(", ")}
                      onChange={(e) =>
                        onChangeCfg((prev) => ({
                          ...prev,
                          tun: {
                            ...(prev.tun || {}),
                            route_ipv6_exclude: e.target.value
                              .split(",")
                              .map((s) => s.trim())
                              .filter(Boolean),
                          },
                        }))
                      }
                      placeholder="2001:db8::1/128"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                </div>
              )}
            </div>
          </fieldset>
        </div>
      </div>

      {/* TAB: YAML PREVIEW & RAW OVERRIDE */}
      <div
        role="tabpanel"
        aria-labelledby={`${idPrefix}-tab-preview`}
        hidden={activeTab !== "preview"}
      >
        <div className="space-y-3 pt-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-[var(--text-primary)]">
              <input
                type="checkbox"
                checked={Boolean(cfg.use_custom_yaml)}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    use_custom_yaml: e.target.checked,
                  }))
                }
              />
              <span>{t("hy.useCustomYaml")}</span>
            </label>
            <div className="flex items-center gap-2">
              {previewYAML && !cfg.use_custom_yaml && (
                <button
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      use_custom_yaml: true,
                      custom_yaml: previewYAML,
                    }))
                  }
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                >
                  {t("hy.copyToOverride")}
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  const txt = cfg.use_custom_yaml ? cfg.custom_yaml || "" : previewYAML;
                  void navigator.clipboard.writeText(txt);
                  pushToast(t("hy.toastYamlCopied"), "success");
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <Copy className="h-3.5 w-3.5" />
                {t("common.copy")}
              </button>
              <button
                type="button"
                onClick={onRefreshPreview}
                disabled={loadingPreview}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-xs font-medium text-[var(--brand-primary)]"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loadingPreview ? "animate-spin" : ""}`}
                />
                {t("common.refresh")}
              </button>
            </div>
          </div>

          {previewWarnings.length > 0 && (
            <div className="space-y-1 rounded-xl border border-amber-500/40 bg-amber-500/15 p-2.5 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
              {previewWarnings.map((w, i) => (
                <div key={i}>{w}</div>
              ))}
            </div>
          )}

          {previewErr && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-[var(--status-danger)]">
              {previewErr}
            </div>
          )}

          {cfg.use_custom_yaml ? (
            <textarea
              rows={14}
              value={cfg.custom_yaml || ""}
              onChange={(e) =>
                onChangeCfg((prev) => ({ ...prev, custom_yaml: e.target.value }))
              }
              placeholder="server: example.com:443&#10;auth: secret"
              {...TECH_INPUT_PROPS}
              className="c2ray-input c2ray-textarea-auto font-mono text-xs"
            />
          ) : (
            <pre className="max-h-96 overflow-auto rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 font-mono text-xs text-[var(--text-primary)]">
              {loadingPreview ? "..." : previewYAML}
            </pre>
          )}
        </div>
      </div>
    </>
  );
}
