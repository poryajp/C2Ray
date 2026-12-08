import {
  AlertTriangle,
  ArrowRight,
  Copy,
  Link2,
  RefreshCw,
  Terminal,
  Upload,
} from "lucide-react";
import { type ChangeEvent, useState } from "react";
import { CORE_THEME } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type { Profile, PsiphonProfileConfig } from "../lib/types";
import { CoreIcon } from "./CoreIcons";
import { CountryFlag, FlagText } from "./FlagText";
import { useToast } from "./Toast";

const TECH_INPUT_PROPS = {
  autoCorrect: "off" as const,
  autoCapitalize: "none" as const,
  spellCheck: false,
};

export const PSIPHON_COUNTRIES: Array<{ code: string; name: string }> = [
  { code: "AT", name: "Austria" },
  { code: "AU", name: "Australia" },
  { code: "BE", name: "Belgium" },
  { code: "BG", name: "Bulgaria" },
  { code: "BR", name: "Brazil" },
  { code: "CA", name: "Canada" },
  { code: "CH", name: "Switzerland" },
  { code: "CZ", name: "Czechia" },
  { code: "DE", name: "Germany" },
  { code: "DK", name: "Denmark" },
  { code: "EE", name: "Estonia" },
  { code: "ES", name: "Spain" },
  { code: "FI", name: "Finland" },
  { code: "FR", name: "France" },
  { code: "GB", name: "United Kingdom" },
  { code: "HU", name: "Hungary" },
  { code: "IE", name: "Ireland" },
  { code: "IN", name: "India" },
  { code: "IT", name: "Italy" },
  { code: "JP", name: "Japan" },
  { code: "LV", name: "Latvia" },
  { code: "NL", name: "Netherlands" },
  { code: "NO", name: "Norway" },
  { code: "PL", name: "Poland" },
  { code: "PT", name: "Portugal" },
  { code: "RO", name: "Romania" },
  { code: "RS", name: "Serbia" },
  { code: "SE", name: "Sweden" },
  { code: "SG", name: "Singapore" },
  { code: "SK", name: "Slovakia" },
  { code: "UA", name: "Ukraine" },
  { code: "US", name: "United States" },
];

export const PSIPHON_CDN_SETS: Array<{ id: string; label: string }> = [
  { id: "built-in-curated-fronting", label: "Curated Fronting" },
  { id: "built-in-cloudflare", label: "Cloudflare" },
  { id: "built-in-fastly", label: "Fastly" },
  { id: "built-in-cloudfront", label: "CloudFront" },
  { id: "built-in-psiphon-akamai", label: "Akamai" },
  { id: "built-in-psiphon-bunny", label: "Bunny CDN" },
  { id: "built-in-vercel", label: "Vercel" },
  { id: "built-in-github", label: "GitHub" },
  { id: "built-in-google", label: "Google" },
  { id: "built-in-legacy-android-overrides", label: "Legacy Overrides" },
];

export const PSIPHON_PROTOCOLS: string[] = [
  "SSH",
  "OSSH",
  "TLS-OSSH",
  "UNFRONTED-MEEK-OSSH",
  "UNFRONTED-MEEK-HTTPS-OSSH",
  "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
  "QUIC-OSSH",
  "SHADOWSOCKS-OSSH",
  "FRONTED-MEEK-OSSH",
  "FRONTED-MEEK-CDN-OSSH",
  "FRONTED-MEEK-HTTP-OSSH",
  "FRONTED-MEEK-CDN-HTTP-OSSH",
  "FRONTED-MEEK-QUIC-OSSH",
  "FRONTED-MEEK-CDN-QUIC-OSSH",
];

function checkJSONStatus(raw: string): { valid: boolean; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true };
  try {
    const cleaned = trimmed
      .replace(/\/\*[\s\S]*?\*\//g, " ")
      .replace(/^\s*\/\/.*$/gm, "");
    const parsed = JSON.parse(cleaned);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { valid: false, error: "Expected JSON object" };
    }
    return { valid: true };
  } catch (e) {
    return { valid: false, error: (e as Error).message };
  }
}

export function PsiphonRegionAndModeFields({
  idPrefix,
  cfg,
  onChangeCfg,
  availableRegions = [],
  showRunMode = false,
  showDisableTactics = true,
  showReadyTimeout = true,
}: {
  idPrefix: string;
  cfg: PsiphonProfileConfig;
  onChangeCfg: (updater: (prev: PsiphonProfileConfig) => PsiphonProfileConfig) => void;
  availableRegions?: string[];
  showRunMode?: boolean;
  showDisableTactics?: boolean;
  showReadyTimeout?: boolean;
}) {
  const { t } = useI18n();
  const availSet = new Set(availableRegions.map((r) => r.toUpperCase()));
  const curRegion = (cfg.region || "").toUpperCase();
  const isCustomRegion =
    curRegion.length === 2 && !PSIPHON_COUNTRIES.some((c) => c.code === curRegion);

  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        {showRunMode && (
          <div>
            <label
              htmlFor={`${idPrefix}-psi-run-mode`}
              className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
            >
              {t("psi.runModeLabel")}
            </label>
            <select
              id={`${idPrefix}-psi-run-mode`}
              value={cfg.run_mode || "bridge"}
              onChange={(e) =>
                onChangeCfg((prev) => ({ ...prev, run_mode: e.target.value }))
              }
              className="c2ray-input text-xs"
            >
              <option value="bridge">{t("psi.runModeBridge")}</option>
              <option value="standalone">{t("psi.runModeStandalone")}</option>
            </select>
          </div>
        )}

        <div>
          <label
            htmlFor={`${idPrefix}-psi-mode`}
            className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
          >
            {t("psi.shapeLabel")}
          </label>
          <select
            id={`${idPrefix}-psi-mode`}
            value={cfg.mode || "auto"}
            onChange={(e) =>
              onChangeCfg((prev) => ({ ...prev, mode: e.target.value }))
            }
            className="c2ray-input text-xs"
          >
            <option value="auto">{t("psi.shapeAuto")}</option>
            <option value="cdn">{t("psi.shapeCdn")}</option>
            <option value="direct">{t("psi.shapeDirect")}</option>
          </select>
        </div>

        <div>
          <label
            htmlFor={`${idPrefix}-psi-region`}
            className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
          >
            {t("psi.regionLabel")}
          </label>
          <div className="flex items-center gap-2">
            {curRegion.length === 2 && (
              <CountryFlag code={curRegion} className="h-4 w-5 shrink-0" />
            )}
            <select
              id={`${idPrefix}-psi-region`}
              value={isCustomRegion ? "__custom__" : curRegion}
              onChange={(e) => {
                const v = e.target.value;
                if (v === "__custom__") return;
                onChangeCfg((prev) => ({ ...prev, region: v }));
              }}
              className="c2ray-input text-xs"
            >
              <option value="">{t("psi.regionAuto")}</option>
              {PSIPHON_COUNTRIES.map((c) => (
                <option key={c.code} value={c.code}>
                  {c.code} — {c.name}
                  {availSet.has(c.code) ? " ●" : ""}
                </option>
              ))}
              {isCustomRegion && (
                <option value="__custom__">{curRegion} (Custom)</option>
              )}
            </select>
            <input
              type="text"
              maxLength={2}
              value={curRegion}
              onChange={(e) =>
                onChangeCfg((prev) => ({
                  ...prev,
                  region: e.target.value.toUpperCase().replace(/[^A-Z]/g, ""),
                }))
              }
              placeholder="ISO"
              aria-label={t("psi.regionCustomCode")}
              className="c2ray-input w-16 shrink-0 text-center font-mono text-xs uppercase"
              {...TECH_INPUT_PROPS}
            />
          </div>
        </div>

        {showReadyTimeout && (
          <div>
            <label
              htmlFor={`${idPrefix}-psi-timeout`}
              className="mb-1 block text-xs font-medium text-[var(--text-secondary)]"
            >
              {t("psi.readyTimeout")}
            </label>
            <input
              id={`${idPrefix}-psi-timeout`}
              type="number"
              min={15}
              max={3600}
              value={cfg.ready_timeout_secs || ""}
              onChange={(e) => {
                const n = Number(e.target.value);
                onChangeCfg((prev) => ({
                  ...prev,
                  ready_timeout_secs: Number.isFinite(n) && n > 0 ? n : undefined,
                }));
              }}
              placeholder="180"
              className="c2ray-input font-mono text-xs"
            />
          </div>
        )}
      </div>

      {availableRegions.length > 0 && (
        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/40 p-2.5">
          <div className="mb-1.5 text-[11px] font-medium text-[var(--text-secondary)]">
            {t("psi.liveRegions")}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {availableRegions.map((cc) => {
              const active = curRegion === cc.toUpperCase();
              return (
                <button
                  key={cc}
                  type="button"
                  onClick={() =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      region: active ? "" : cc.toUpperCase(),
                    }))
                  }
                  className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 text-[11px] font-medium transition-colors ${
                    active
                      ? "border-[var(--brand-primary)] bg-cyan-500/15 text-[var(--brand-primary)]"
                      : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <CountryFlag code={cc} className="h-3 w-4" />
                  <span>{cc.toUpperCase()}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {showDisableTactics && (
        <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
          <input
            type="checkbox"
            checked={Boolean(cfg.disable_tactics)}
            onChange={(e) =>
              onChangeCfg((prev) => ({
                ...prev,
                disable_tactics: e.target.checked ? true : undefined,
              }))
            }
            className="h-4 w-4 rounded border-[var(--border-subtle)] accent-[var(--brand-primary)]"
          />
          <span>{t("psi.disableTactics")}</span>
        </label>
      )}
    </div>
  );
}

export function PsiphonCDNAndAdvancedFields({
  idPrefix,
  cfg,
  onChangeCfg,
  showProtocolsAndOverlay = true,
}: {
  idPrefix: string;
  cfg: PsiphonProfileConfig;
  onChangeCfg: (updater: (prev: PsiphonProfileConfig) => PsiphonProfileConfig) => void;
  showProtocolsAndOverlay?: boolean;
}) {
  const { t } = useI18n();
  const { pushToast } = useToast();
  const [showExtra, setShowExtra] = useState(false);

  const selectedSets = new Set(cfg.cdn_sets || []);
  const selectedProtos = new Set(cfg.limit_protocols || []);
  const jsonStatus = checkJSONStatus(cfg.custom_config_json || "");

  function toggleSet(id: string) {
    onChangeCfg((prev) => {
      const cur = new Set(prev.cdn_sets || []);
      if (cur.has(id)) cur.delete(id);
      else cur.add(id);
      const arr = Array.from(cur);
      return { ...prev, cdn_sets: arr.length > 0 ? arr : undefined };
    });
  }

  function toggleProto(proto: string) {
    onChangeCfg((prev) => {
      const cur = new Set(prev.limit_protocols || []);
      if (cur.has(proto)) cur.delete(proto);
      else cur.add(proto);
      const arr = Array.from(cur);
      return { ...prev, limit_protocols: arr.length > 0 ? arr : undefined };
    });
  }

  async function handleEntriesFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      onChangeCfg((prev) => ({ ...prev, server_entries: text }));
      pushToast(t("psi.entriesLoaded"), "success");
    } catch {
      // ignore
    } finally {
      e.target.value = "";
    }
  }

  return (
    <div className="space-y-4">
      <div className="space-y-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/35 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-[var(--text-primary)]">
            {t("psi.cdnFrontingTitle")}
          </span>
          <label className="flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={cfg.use_builtin_cdn_spec !== false}
              onChange={(e) =>
                onChangeCfg((prev) => ({
                  ...prev,
                  use_builtin_cdn_spec: e.target.checked ? undefined : false,
                }))
              }
              className="h-3.5 w-3.5 rounded accent-[var(--brand-primary)]"
            />
            <span>{t("psi.useBuiltInCdnSpec")}</span>
          </label>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor={`${idPrefix}-psi-cdn-ips`}
              className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]"
            >
              {t("psi.cdnIpsLabel")}
            </label>
            <textarea
              id={`${idPrefix}-psi-cdn-ips`}
              rows={2}
              value={cfg.cdn_ips || ""}
              onChange={(e) =>
                onChangeCfg((prev) => ({ ...prev, cdn_ips: e.target.value }))
              }
              placeholder="104.16.0.1, 172.64.0.0/24"
              className="c2ray-input font-mono text-xs"
              {...TECH_INPUT_PROPS}
            />
          </div>
          <div>
            <label
              htmlFor={`${idPrefix}-psi-cdn-sni`}
              className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]"
            >
              {t("psi.cdnSniLabel")}
            </label>
            <textarea
              id={`${idPrefix}-psi-cdn-sni`}
              rows={2}
              value={cfg.cdn_sni || ""}
              onChange={(e) =>
                onChangeCfg((prev) => ({ ...prev, cdn_sni: e.target.value }))
              }
              placeholder="cdn.example.com"
              className="c2ray-input font-mono text-xs"
              {...TECH_INPUT_PROPS}
            />
          </div>
        </div>

        <div>
          <div className="mb-1.5 text-[11px] font-medium text-[var(--text-secondary)]">
            {t("psi.cdnSetsLabel")}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {PSIPHON_CDN_SETS.map((s) => {
              const active = selectedSets.has(s.id);
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => toggleSet(s.id)}
                  className={`rounded-lg border px-2 py-1 text-[11px] font-medium transition-colors ${
                    active
                      ? "border-[var(--brand-primary)] bg-cyan-500/15 text-[var(--brand-primary)]"
                      : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {s.label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {showProtocolsAndOverlay && (
        <div className="space-y-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/35 p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[var(--text-primary)]">
              {t("psi.limitProtocolsLabel")}
            </span>
            {selectedProtos.size > 0 && (
              <button
                type="button"
                onClick={() =>
                  onChangeCfg((prev) => ({ ...prev, limit_protocols: undefined }))
                }
                className="text-[11px] text-[var(--brand-primary)] hover:underline"
              >
                {t("common.clear")}
              </button>
            )}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {PSIPHON_PROTOCOLS.map((proto) => {
              const active = selectedProtos.has(proto);
              return (
                <button
                  key={proto}
                  type="button"
                  onClick={() => toggleProto(proto)}
                  className={`rounded-lg border px-2 py-0.5 font-mono text-[10px] transition-colors ${
                    active
                      ? "border-emerald-500/60 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {proto}
                </button>
              );
            })}
          </div>
        </div>
      )}

      <div className="space-y-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/35 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor={`${idPrefix}-psi-entries`}
            className="text-xs font-semibold text-[var(--text-primary)]"
          >
            {t("psi.serverEntriesLabel")}
          </label>
          <label className="c2ray-btn-secondary inline-flex cursor-pointer items-center gap-1.5 px-2.5 py-1 text-[11px]">
            <Upload className="h-3 w-3" />
            <span>{t("psi.loadEntriesFile")}</span>
            <input
              type="file"
              accept=".txt,.json,.list"
              onChange={handleEntriesFile}
              className="hidden"
            />
          </label>
        </div>
        <textarea
          id={`${idPrefix}-psi-entries`}
          rows={3}
          value={cfg.server_entries || ""}
          onChange={(e) =>
            onChangeCfg((prev) => ({ ...prev, server_entries: e.target.value }))
          }
          placeholder={t("psi.serverEntriesPlaceholder")}
          className="c2ray-input font-mono text-[11px]"
          {...TECH_INPUT_PROPS}
        />
      </div>

      <div>
        <button
          type="button"
          onClick={() => setShowExtra((v) => !v)}
          className="text-xs font-medium text-[var(--brand-primary)] hover:underline"
        >
          {showExtra ? t("psi.hideAdvancedOverrides") : t("psi.showAdvancedOverrides")}
        </button>

        {showExtra && (
          <div className="mt-2.5 space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/35 p-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor={`${idPrefix}-psi-prop-id`}
                  className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]"
                >
                  {t("psi.propagationId")}
                </label>
                <input
                  id={`${idPrefix}-psi-prop-id`}
                  type="text"
                  value={cfg.propagation_channel_id || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      propagation_channel_id: e.target.value,
                    }))
                  }
                  placeholder="FFFFFFFFFFFFFFFF"
                  className="c2ray-input font-mono text-xs"
                  {...TECH_INPUT_PROPS}
                />
              </div>
              <div>
                <label
                  htmlFor={`${idPrefix}-psi-sponsor-id`}
                  className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]"
                >
                  {t("psi.sponsorId")}
                </label>
                <input
                  id={`${idPrefix}-psi-sponsor-id`}
                  type="text"
                  value={cfg.sponsor_id || ""}
                  onChange={(e) =>
                    onChangeCfg((prev) => ({
                      ...prev,
                      sponsor_id: e.target.value,
                    }))
                  }
                  placeholder="FFFFFFFFFFFFFFFF"
                  className="c2ray-input font-mono text-xs"
                  {...TECH_INPUT_PROPS}
                />
              </div>
            </div>

            <div>
              <label
                htmlFor={`${idPrefix}-psi-list-url`}
                className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]"
              >
                {t("psi.serverListUrl")}
              </label>
              <input
                id={`${idPrefix}-psi-list-url`}
                type="text"
                value={cfg.server_list_url || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    server_list_url: e.target.value,
                  }))
                }
                placeholder="https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"
                className="c2ray-input font-mono text-xs"
                {...TECH_INPUT_PROPS}
              />
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between gap-2">
                <label
                  htmlFor={`${idPrefix}-psi-custom-json`}
                  className="text-[11px] font-medium text-[var(--text-secondary)]"
                >
                  {t("psi.customJsonOverlay")}
                </label>
                {!jsonStatus.valid && (
                  <span className="text-[11px] text-[var(--status-danger)]">
                    {jsonStatus.error}
                  </span>
                )}
              </div>
              <textarea
                id={`${idPrefix}-psi-custom-json`}
                rows={4}
                value={cfg.custom_config_json || ""}
                onChange={(e) =>
                  onChangeCfg((prev) => ({
                    ...prev,
                    custom_config_json: e.target.value,
                  }))
                }
                placeholder='{"ConnectionWorkerPoolSize": 4}'
                className="c2ray-input font-mono text-[11px]"
                {...TECH_INPUT_PROPS}
              />
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export function PsiphonChainAndPreview({
  idPrefix,
  activeTab,
  cfg,
  dialerProxyID,
  onChangeDialerProxyID,
  relayCandidates,
  selectedRelay,
  previewJSON,
  previewWarnings,
  previewMode,
  previewErr,
  loadingPreview,
  onRefreshPreview,
}: {
  idPrefix: string;
  activeTab: string;
  cfg: PsiphonProfileConfig;
  dialerProxyID: string;
  onChangeDialerProxyID: (v: string) => void;
  relayCandidates: Profile[];
  selectedRelay: Profile | null;
  previewJSON: string;
  previewWarnings: string[];
  previewMode: string;
  previewErr: string;
  loadingPreview: boolean;
  onRefreshPreview: () => void;
}) {
  const { t } = useI18n();
  const { pushToast } = useToast();

  if (activeTab === "finalmask") {
    return (
      <div className="space-y-4">
        <div className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Link2 className="h-4 w-4 text-[var(--brand-primary)]" />
              <div>
                <h4 className="text-xs font-semibold text-[var(--text-primary)]">
                  {t("editor.chainProxyTitle")}
                </h4>
                <p className="text-[11px] text-[var(--text-muted)]">
                  {t("psi.chainDesc")}
                </p>
              </div>
            </div>
            {dialerProxyID && (
              <button
                type="button"
                onClick={() => onChangeDialerProxyID("")}
                className="text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                {t("editor.unchain")}
              </button>
            )}
          </div>

          <select
            id={`${idPrefix}-psi-dialer`}
            aria-label="Upstream relay server"
            value={dialerProxyID}
            onChange={(e) => onChangeDialerProxyID(e.target.value)}
            className="c2ray-input text-xs"
          >
            <option value="">{t("editor.directNoRelay")}</option>
            {relayCandidates
              .filter((c) => c.protocol.toLowerCase() !== "psiphon")
              .map((cand) => (
                <option key={cand.id} value={String(cand.id)}>
                  {cand.remark} ({cand.protocol.toUpperCase()}
                  {cand.address ? ` · ${cand.address}:${cand.port}` : ""})
                </option>
              ))}
          </select>

          {selectedRelay && (
            <div className="flex flex-wrap items-center gap-1.5 rounded-xl bg-[var(--bg-surface)] px-3 py-2 text-[11px] text-[var(--text-secondary)]">
              <span className="font-semibold text-[var(--text-primary)]">You</span>
              <ArrowRight className="h-3 w-3 text-[var(--brand-primary)]" />
              <span className="rounded bg-cyan-500/10 px-1.5 py-0.5 font-medium text-[var(--brand-primary)]">
                <FlagText text={selectedRelay.remark} />
              </span>
              <ArrowRight className="h-3 w-3 text-[var(--brand-primary)]" />
              <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-medium ${CORE_THEME.psiphon.badge}`}>
                <CoreIcon name="psiphon" className="h-3 w-3" />
                Psiphon{cfg.region ? ` (${cfg.region})` : ""}
              </span>
              <ArrowRight className="h-3 w-3 text-[var(--brand-primary)]" />
              <span className="font-semibold text-[var(--text-primary)]">Internet</span>
            </div>
          )}
        </div>
      </div>
    );
  }

  if (activeTab === "preview") {
    return (
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-medium text-[var(--text-secondary)]">
            <Terminal className={`h-4 w-4 ${CORE_THEME.psiphon.iconColor}`} />
            <span>
              {t("psi.previewTitle")}
              {previewMode ? ` (${previewMode})` : ""}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onRefreshPreview}
              disabled={loadingPreview}
              className="c2ray-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1 text-xs"
            >
              <RefreshCw className={`h-3 w-3 ${loadingPreview ? "animate-spin" : ""}`} />
              <span>{t("common.refresh")}</span>
            </button>
            {previewJSON && (
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(previewJSON);
                    pushToast(t("common.copied"), "success");
                  } catch {
                    // ignore
                  }
                }}
                className="c2ray-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1 text-xs"
              >
                <Copy className="h-3 w-3" />
                <span>{t("common.copy")}</span>
              </button>
            )}
          </div>
        </div>

        {previewWarnings.length > 0 && (
          <div className="space-y-1 rounded-xl border border-amber-500/40 bg-amber-500/15 p-3 text-xs text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
            {previewWarnings.map((w, idx) => (
              <div key={idx} className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{w}</span>
              </div>
            ))}
          </div>
        )}

        {previewErr ? (
          <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs text-[var(--status-danger)]">
            {previewErr}
          </div>
        ) : (
          <pre className="custom-scroll max-h-80 overflow-auto rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-primary)]">
            {previewJSON || t("common.loading")}
          </pre>
        )}
      </div>
    );
  }

  return null;
}

export function AetherPsiphonSection({
  idPrefix,
  psiphonMode,
  onChangePsiphonMode,
  cfg,
  onChangeCfg,
  aetherProtocol,
  aetherTransport,
  onSwitchToH2,
  psiphonInstalled,
  availableRegions = [],
}: {
  idPrefix: string;
  psiphonMode: string;
  onChangePsiphonMode: (next: string) => void;
  cfg: PsiphonProfileConfig;
  onChangeCfg: (updater: (prev: PsiphonProfileConfig) => PsiphonProfileConfig) => void;
  aetherProtocol: string;
  aetherTransport: string;
  onSwitchToH2: () => void;
  psiphonInstalled: boolean;
  availableRegions?: string[];
}) {
  const { t } = useI18n();
  const mode = psiphonMode || "off";
  const isReverseUDP =
    mode === "reverse" &&
    (aetherProtocol === "wg" || aetherProtocol === "gool");
  const isReverseH3 =
    mode === "reverse" &&
    (aetherProtocol === "masque" ||
      aetherProtocol === "mim" ||
      aetherProtocol === "wg-over-masque") &&
    aetherTransport !== "h2";

  const modes: Array<{ id: string; title: string; path: string }> = [
    { id: "off", title: t("psi.aetherModeOff"), path: t("psi.aetherPathOff") },
    { id: "chain", title: t("psi.aetherModeChain"), path: t("psi.aetherPathChain") },
    { id: "reverse", title: t("psi.aetherModeReverse"), path: t("psi.aetherPathReverse") },
    { id: "only", title: t("psi.aetherModeOnly"), path: t("psi.aetherPathOnly") },
  ];

  return (
    <div className="space-y-3 rounded-2xl border border-pink-500/25 bg-pink-500/5 p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <CoreIcon name="psiphon" className={`h-4 w-4 ${CORE_THEME.psiphon.iconColor}`} />
          <div>
            <h4 className="text-xs font-semibold text-[var(--text-primary)]">
              {t("psi.aetherSectionTitle")}
            </h4>
            <p className="text-[11px] text-[var(--text-muted)]">
              {t("psi.aetherSectionDesc")}
            </p>
          </div>
        </div>
        {mode !== "off" && !psiphonInstalled && (
          <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/18 px-2 py-0.5 text-[10px] font-semibold text-amber-800 dark:bg-amber-500/15 dark:text-amber-300">
            <AlertTriangle className="h-3 w-3" />
            {t("psi.notInstalledBadge")}
          </span>
        )}
      </div>

      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {modes.map((m) => {
          const active = mode === m.id;
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => onChangePsiphonMode(m.id === "off" ? "" : m.id)}
              className={`rounded-xl border px-3 py-2 text-left text-xs transition-colors ${
                active
                  ? "border-pink-500/60 bg-pink-500/15 text-[var(--text-primary)]"
                  : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              <div className="font-semibold">{m.title}</div>
              <div className="mt-0.5 text-[10px] text-[var(--text-muted)]">
                {m.path}
              </div>
            </button>
          );
        })}
      </div>

      {isReverseUDP && (
        <div className="flex items-start gap-2 rounded-xl border border-red-500/35 bg-red-500/10 p-2.5 text-xs text-[var(--status-danger)]">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{t("psi.reverseUdpError")}</span>
        </div>
      )}

      {isReverseH3 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 p-2.5 text-xs text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{t("psi.reverseH2Notice")}</span>
          </div>
          <button
            type="button"
            onClick={onSwitchToH2}
            className="rounded-lg bg-amber-500/25 px-2.5 py-1 text-[11px] font-semibold text-amber-900 hover:bg-amber-500/35 dark:bg-amber-500/20 dark:text-amber-200 dark:hover:bg-amber-500/30"
          >
            {t("psi.switchToH2")}
          </button>
        </div>
      )}

      {mode !== "off" && (
        <div className="space-y-3 pt-1">
          <PsiphonRegionAndModeFields
            idPrefix={`${idPrefix}-aether`}
            cfg={cfg}
            onChangeCfg={onChangeCfg}
            availableRegions={availableRegions}
            showRunMode={false}
            showDisableTactics={false}
            showReadyTimeout={false}
          />
          <PsiphonCDNAndAdvancedFields
            idPrefix={`${idPrefix}-aether`}
            cfg={cfg}
            onChangeCfg={onChangeCfg}
            showProtocolsAndOverlay={false}
          />
        </div>
      )}
    </div>
  );
}
