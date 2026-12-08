import { AlertTriangle, FileUp, Radar, RefreshCw } from "lucide-react";
import { useEffect, useState, type ChangeEvent } from "react";
import * as api from "../lib/api";
import { CORE_THEME } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type {
  CottenDNSConfig,
  CottenMaxConfig,
  DNSResolverProfile,
  DNSTunnelEngineId,
  DNSTunnelProfileConfig,
  DNSTunnelStatus,
  MasterStormConfig,
  SoarConfig,
} from "../lib/types";

interface DNSTunnelGeneralSectionProps {
  cfg: DNSTunnelProfileConfig;
  onChangeCfg: (next: DNSTunnelProfileConfig) => void;
  dnstunnelStatus?: DNSTunnelStatus | null;
}

export function DNSTunnelGeneralSection({
  cfg,
  onChangeCfg,
  dnstunnelStatus,
}: DNSTunnelGeneralSectionProps) {
  const { t } = useI18n();
  const engine = (cfg.engine || "cottendns") as DNSTunnelEngineId;
  const cotten = cfg.cotten || {};
  const isCottenMax = engine === "cottendns" && cotten.tunnel_mode === "cottenmax";
  const engInfo = dnstunnelStatus?.engines?.[engine];

  function updateCotten(patch: Partial<CottenDNSConfig>) {
    onChangeCfg({
      ...cfg,
      cotten: { ...cotten, ...patch },
    });
  }

  function applySoarPreset(preset: "default" | "conservative" | "fast") {
    const base: SoarConfig = { ...(cfg.soar || {}), preset };
    if (preset === "conservative") {
      base.max_inflight = 32;
      base.max_path_window = 8;
      base.max_answer = 512;
      base.max_qname = 101;
      base.max_streams = 16;
    } else if (preset === "fast") {
      base.max_inflight = 256;
      base.max_path_window = 64;
      base.max_answer = 1232;
      base.max_qname = 253;
    } else {
      base.max_inflight = 128;
      base.max_path_window = 32;
      base.max_answer = 1232;
      base.max_qname = 253;
    }
    onChangeCfg({ ...cfg, soar: base });
  }

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {t("dnstunnel.engine")}
          <select
            value={engine}
            onChange={(e) =>
              onChangeCfg({ ...cfg, engine: e.target.value as DNSTunnelEngineId })
            }
            className="c2ray-input mt-1"
          >
            <option value="cottendns">CottenDNS / CottenMax</option>
            <option value="soar">Soar ({t("core.dnsNativeBadge")})</option>
            <option value="masterdns">MasterDNS</option>
            <option value="stormdns">StormDNS</option>
          </select>
        </label>

        {engine === "cottendns" && (
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("dnstunnel.cottenMode")}
            <select
              value={cotten.tunnel_mode || "legacy"}
              onChange={(e) => updateCotten({ tunnel_mode: e.target.value })}
              className="c2ray-input mt-1"
            >
              <option value="legacy">Normal (CottenDNS)</option>
              <option value="cottenmax">CottenMax (beta)</option>
            </select>
          </label>
        )}

        {engine === "soar" && (
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("dnstunnel.preset")}
            <select
              value={cfg.soar?.preset || "default"}
              onChange={(e) =>
                applySoarPreset(e.target.value as "default" | "conservative" | "fast")
              }
              className="c2ray-input mt-1"
            >
              <option value="default">Default (Adaptive)</option>
              <option value="conservative">Conservative (101B QNAME / 512B)</option>
              <option value="fast">Fast</option>
            </select>
          </label>
        )}
      </div>

      {engine !== "soar" && engInfo && !engInfo.installed && (
        <div className="flex items-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-xs text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{t("dnstunnel.binaryMissing", { engine })}</span>
        </div>
      )}

      <label className="block text-xs font-medium text-[var(--text-secondary)]">
        {t("dnstunnel.domains")}
        <input
          type="text"
          value={(cfg.domains || []).join(", ")}
          onChange={(e) =>
            onChangeCfg({
              ...cfg,
              domains: e.target.value
                .split(/[\n,]+/)
                .map((s) => s.trim())
                .filter(Boolean),
            })
          }
          placeholder="t.example.com, t2.example.com"
          className="c2ray-input mt-1 font-mono text-xs"
        />
        <span className="mt-1 block text-[11px] text-[var(--text-muted)]">
          {t("dnstunnel.domainsHint")}
        </span>
      </label>

      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {engine === "soar" ? t("dnstunnel.publicKey") : t("dnstunnel.encryptionKey")}
          <input
            type="text"
            value={cfg.encryption_key || ""}
            onChange={(e) => onChangeCfg({ ...cfg, encryption_key: e.target.value })}
            placeholder={engine === "soar" ? "Base64 Ed25519 public key" : "Shared tunnel key"}
            className="c2ray-input mt-1 font-mono text-xs"
          />
        </label>

        {engine !== "soar" && (
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("dnstunnel.encryptionMethod")}
            <select
              value={cfg.encryption_method ?? 1}
              onChange={(e) =>
                onChangeCfg({ ...cfg, encryption_method: Number(e.target.value) })
              }
              className="c2ray-input mt-1"
            >
              <option value={0}>0 — None</option>
              <option value={1}>1 — XOR</option>
              <option value={2}>2 — ChaCha20</option>
              <option value={3}>3 — AES-128-GCM</option>
              <option value={4}>4 — AES-192-GCM</option>
              <option value={5}>5 — AES-256-GCM</option>
            </select>
          </label>
        )}
      </div>

      {engine === "cottendns" && !isCottenMax && (
        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {t("dnstunnel.preset")}
          <select
            value={cotten.config_preset || "default"}
            onChange={(e) => updateCotten({ config_preset: e.target.value })}
            className="c2ray-input mt-1"
          >
            <option value="default">Default</option>
            <option value="speed">Speed</option>
            <option value="survival">Survival (Lossy UDP)</option>
            <option value="tcp-survival">TCP Survival (DNS-over-TCP/53)</option>
            <option value="master-storm">Master / Storm Compatibility</option>
          </select>
        </label>
      )}

      <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
        <input
          type="checkbox"
          checked={Boolean(cfg.traffic_warmup)}
          onChange={(e) => onChangeCfg({ ...cfg, traffic_warmup: e.target.checked })}
          className="h-4 w-4 rounded border-[var(--border-subtle)] accent-[var(--brand-primary)]"
        />
        <span>{t("dnstunnel.trafficWarmup")}</span>
      </label>
    </div>
  );
}

interface DNSTunnelExtraTabPanelsProps {
  activeTab: string;
  cfg: DNSTunnelProfileConfig;
  onChangeCfg: (next: DNSTunnelProfileConfig) => void;
  editingProfileId?: number;
  dnsPoolsVersion?: number;
  onOpenDNSScanner?: (opts?: { tab?: "pools" | "scanner"; targetProfileId?: number }) => void;
  previewText: string;
  previewWarnings: string[];
  previewErr: string;
  loadingPreview: boolean;
  onRefreshPreview: () => void;
}

export function DNSTunnelExtraTabPanels({
  activeTab,
  cfg,
  onChangeCfg,
  editingProfileId,
  dnsPoolsVersion = 0,
  onOpenDNSScanner,
  previewText,
  previewWarnings,
  previewErr,
  loadingPreview,
  onRefreshPreview,
}: DNSTunnelExtraTabPanelsProps) {
  const { t } = useI18n();
  const engine = (cfg.engine || "cottendns") as DNSTunnelEngineId;
  const cotten = cfg.cotten || {};
  const cottenMax = cfg.cotten_max || {};
  const soar = cfg.soar || {};
  const ms = cfg.master_storm || {};
  const isCottenMax = engine === "cottendns" && cotten.tunnel_mode === "cottenmax";

  const [pools, setPools] = useState<DNSResolverProfile[]>([]);
  useEffect(() => {
    if (activeTab === "finalmask") {
      void api
        .listDNSResolverProfiles()
        .then((r) => setPools(r.profiles || []))
        .catch(() => {});
    }
  }, [activeTab, dnsPoolsVersion]);

  function updateCotten(patch: Partial<CottenDNSConfig>) {
    onChangeCfg({ ...cfg, cotten: { ...cotten, ...patch } });
  }
  function updateCottenMax(patch: Partial<CottenMaxConfig>) {
    onChangeCfg({ ...cfg, cotten_max: { ...cottenMax, ...patch } });
  }
  function updateSoar(patch: Partial<SoarConfig>) {
    onChangeCfg({ ...cfg, soar: { ...soar, ...patch } });
  }
  function updateMasterStorm(patch: Partial<MasterStormConfig>) {
    onChangeCfg({ ...cfg, master_storm: { ...ms, ...patch } });
  }

  function handleImportTOMLFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const txt = typeof reader.result === "string" ? reader.result : "";
      if (txt) {
        onChangeCfg({ ...cfg, raw_toml_overrides: txt });
      }
    };
    reader.readAsText(file);
  }

  if (activeTab === "transport") {
    return (
      <div className="space-y-4">
        {engine === "cottendns" && (
          <>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("dnstunnel.transportMode")}
                <select
                  value={cotten.transport_mode || "preset"}
                  onChange={(e) => updateCotten({ transport_mode: e.target.value })}
                  className="c2ray-input mt-1"
                >
                  <option value="preset">Preset</option>
                  <option value="auto">Auto (UDP + TCP)</option>
                  <option value="udp">UDP</option>
                  <option value="tcp">TCP</option>
                  <option value="dot">DoT (DNS over TLS)</option>
                  <option value="doh">DoH (DNS over HTTPS)</option>
                </select>
              </label>

              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("dnstunnel.ipMode")}
                <select
                  value={cotten.ip_mode || "preset"}
                  onChange={(e) => updateCotten({ ip_mode: e.target.value })}
                  className="c2ray-input mt-1"
                >
                  <option value="preset">Preset</option>
                  <option value="auto">Auto (IPv4 → IPv6 failover)</option>
                  <option value="dual">Dual-stack</option>
                  <option value="ipv4">IPv4 only</option>
                  <option value="ipv6">IPv6 only</option>
                </select>
              </label>

              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("dnstunnel.queryRateLimit")}
                <input
                  type="text"
                  value={cotten.query_rate_limit || "off"}
                  onChange={(e) => updateCotten({ query_rate_limit: e.target.value })}
                  placeholder="off or QPS (e.g. 40)"
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>

              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("dnstunnel.queryRateScope")}
                <select
                  value={cotten.query_rate_scope || "total"}
                  onChange={(e) => updateCotten({ query_rate_scope: e.target.value })}
                  className="c2ray-input mt-1"
                >
                  <option value="total">Total</option>
                  <option value="resolver">Per Resolver</option>
                  <option value="domain">Per Domain</option>
                </select>
              </label>
            </div>

            {isCottenMax && (
              <div className="space-y-3 rounded-xl border border-blue-500/25 bg-blue-500/5 p-3.5">
                <h4 className={`text-xs font-semibold ${CORE_THEME.dnstunnel.iconColor}`}>
                  {t("dnstunnel.cottenMaxSection")}
                </h4>
                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("dnstunnel.trafficProfile")}
                    <select
                      value={cottenMax.traffic_profile || "full"}
                      onChange={(e) => updateCottenMax({ traffic_profile: e.target.value })}
                      className="c2ray-input mt-1"
                    >
                      <option value="full">Full (Default)</option>
                      <option value="low">Low (Bandwidth Reduction)</option>
                    </select>
                  </label>

                  {cottenMax.traffic_profile === "low" && (
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("dnstunnel.lowReductionPct")} ({cottenMax.low_reduction_pct ?? 35}%)
                      <input
                        type="range"
                        min={10}
                        max={90}
                        value={cottenMax.low_reduction_pct ?? 35}
                        onChange={(e) =>
                          updateCottenMax({ low_reduction_pct: Number(e.target.value) })
                        }
                        className="mt-2 w-full accent-blue-500"
                      />
                    </label>
                  )}

                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("dnstunnel.standbyDomains")}
                    <input
                      type="text"
                      value={(cfg.standby_domains || []).join(", ")}
                      onChange={(e) =>
                        onChangeCfg({
                          ...cfg,
                          standby_domains: e.target.value
                            .split(/[\n,]+/)
                            .map((s) => s.trim())
                            .filter(Boolean),
                        })
                      }
                      placeholder="backup.example.com"
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>

                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("dnstunnel.maxInflight")}
                    <input
                      type="number"
                      min={16}
                      max={4096}
                      value={cottenMax.max_inflight ?? 256}
                      onChange={(e) =>
                        updateCottenMax({ max_inflight: Number(e.target.value) })
                      }
                      className="c2ray-input mt-1"
                    />
                  </label>

                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("dnstunnel.dnsPadding")}
                    <input
                      type="number"
                      min={0}
                      max={512}
                      value={cottenMax.dns_padding_block_size ?? 0}
                      onChange={(e) =>
                        updateCottenMax({ dns_padding_block_size: Number(e.target.value) })
                      }
                      className="c2ray-input mt-1"
                    />
                  </label>

                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("dnstunnel.discoveryCountry")}
                    <input
                      type="text"
                      value={cottenMax.discovery_country ?? ""}
                      onChange={(e) =>
                        updateCottenMax({ discovery_country: e.target.value.toUpperCase() })
                      }
                      placeholder="IR"
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                </div>

                <div className="flex flex-wrap gap-4 pt-1">
                  <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                    <input
                      type="checkbox"
                      checked={Boolean(cottenMax.fec_download_enabled)}
                      onChange={(e) =>
                        updateCottenMax({ fec_download_enabled: e.target.checked })
                      }
                      className="h-4 w-4 rounded accent-blue-500"
                    />
                    <span>{t("dnstunnel.fecDownload")}</span>
                  </label>
                  <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                    <input
                      type="checkbox"
                      checked={Boolean(cottenMax.qname_label_jitter)}
                      onChange={(e) =>
                        updateCottenMax({ qname_label_jitter: e.target.checked })
                      }
                      className="h-4 w-4 rounded accent-blue-500"
                    />
                    <span>{t("dnstunnel.labelJitter")}</span>
                  </label>
                </div>

                {cottenMax.fec_download_enabled && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("dnstunnel.fecDataShards")} (2–16)
                      <input
                        type="number"
                        min={2}
                        max={16}
                        value={cottenMax.fec_data_shards ?? 4}
                        onChange={(e) =>
                          updateCottenMax({ fec_data_shards: Number(e.target.value) })
                        }
                        className="c2ray-input mt-1"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("dnstunnel.fecParityShards")} (1–4)
                      <input
                        type="number"
                        min={1}
                        max={4}
                        value={cottenMax.fec_parity_shards ?? 1}
                        onChange={(e) =>
                          updateCottenMax({ fec_parity_shards: Number(e.target.value) })
                        }
                        className="c2ray-input mt-1"
                      />
                    </label>
                  </div>
                )}
              </div>
            )}
          </>
        )}

        {engine === "soar" && (
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("dnstunnel.transportMode")}
              <select
                value={soar.transport || "auto"}
                onChange={(e) => updateSoar({ transport: e.target.value })}
                className="c2ray-input mt-1"
              >
                <option value="auto">Auto (UDP + TCP fallback)</option>
                <option value="on">On (UDP + TCP)</option>
                <option value="only">TCP only</option>
                <option value="off">UDP only</option>
              </select>
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("dnstunnel.discoveryCountry")}
              <select
                value={soar.country ?? "IR"}
                onChange={(e) => updateSoar({ country: e.target.value })}
                className="c2ray-input mt-1"
              >
                <option value="IR">IR (Iran-first discovery)</option>
                <option value="">GLOBAL</option>
              </select>
            </label>

            <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)] sm:col-span-2">
              <input
                type="checkbox"
                checked={soar.discovery ?? true}
                onChange={(e) => updateSoar({ discovery: e.target.checked })}
                className="h-4 w-4 rounded accent-[var(--brand-primary)]"
              />
              <span>{t("dnstunnel.soarDiscovery")}</span>
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              SafeQName (101–253)
              <input
                type="number"
                min={101}
                max={253}
                value={soar.safe_qname ?? 101}
                onChange={(e) => updateSoar({ safe_qname: Number(e.target.value) })}
                className="c2ray-input mt-1"
              />
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              MaxQName (101–253)
              <input
                type="number"
                min={101}
                max={253}
                value={soar.max_qname ?? 253}
                onChange={(e) => updateSoar({ max_qname: Number(e.target.value) })}
                className="c2ray-input mt-1"
              />
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              MaxAnswer (512–1232 bytes)
              <input
                type="number"
                min={512}
                max={1232}
                value={soar.max_answer ?? 1232}
                onChange={(e) => updateSoar({ max_answer: Number(e.target.value) })}
                className="c2ray-input mt-1"
              />
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              MaxInflight (8–1024)
              <input
                type="number"
                min={8}
                max={1024}
                value={soar.max_inflight ?? 128}
                onChange={(e) => updateSoar({ max_inflight: Number(e.target.value) })}
                className="c2ray-input mt-1"
              />
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              MaxPathWindow (2–128)
              <input
                type="number"
                min={2}
                max={128}
                value={soar.max_path_window ?? 32}
                onChange={(e) => updateSoar({ max_path_window: Number(e.target.value) })}
                className="c2ray-input mt-1"
              />
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              MaxStreams (8–256)
              <input
                type="number"
                min={8}
                max={256}
                value={soar.max_streams ?? 128}
                onChange={(e) => updateSoar({ max_streams: Number(e.target.value) })}
                className="c2ray-input mt-1"
              />
            </label>
          </div>
        )}

        {(engine === "masterdns" || engine === "stormdns") && (
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("dnstunnel.balancingStrategy")}
              <select
                value={ms.balancing_strategy ?? 9}
                onChange={(e) =>
                  updateMasterStorm({ balancing_strategy: Number(e.target.value) })
                }
                className="c2ray-input mt-1"
              >
                <option value={9}>9 — Common Score Ranking (Default)</option>
                <option value={5}>5 — Hybrid Score</option>
                <option value={4}>4 — Lowest Latency</option>
                <option value={3}>3 — Least Loss</option>
                <option value={0}>0 — Round Robin</option>
                <option value={1}>1 — Random</option>
              </select>
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("dnstunnel.startupMode")}
              <select
                value={cfg.startup_mode || "resolvers"}
                onChange={(e) => onChangeCfg({ ...cfg, startup_mode: e.target.value })}
                className="c2ray-input mt-1"
              >
                <option value="resolvers">Resolvers File (Full Scan)</option>
                <option value="logs">Log Cache (Fast Startup)</option>
              </select>
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("dnstunnel.uploadDupCount")}
              <input
                type="number"
                min={0}
                max={10}
                value={ms.upload_dup_count ?? 0}
                onChange={(e) =>
                  updateMasterStorm({ upload_dup_count: Number(e.target.value) })
                }
                className="c2ray-input mt-1"
              />
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("dnstunnel.downloadDupCount")}
              <input
                type="number"
                min={0}
                max={10}
                value={ms.download_dup_count ?? 0}
                onChange={(e) =>
                  updateMasterStorm({ download_dup_count: Number(e.target.value) })
                }
                className="c2ray-input mt-1"
              />
            </label>
          </div>
        )}
      </div>
    );
  }

  if (activeTab === "finalmask") {
    return (
      <div className="space-y-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-[var(--text-secondary)]">
              {t("dnsPools.sharedPoolSelect")}
            </span>
            {onOpenDNSScanner && (
              <button
                type="button"
                onClick={() =>
                  onOpenDNSScanner({
                    tab: "scanner",
                    targetProfileId: editingProfileId,
                  })
                }
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition-colors ${CORE_THEME.dnstunnel.outlineButton}`}
              >
                <Radar className="h-3.5 w-3.5" />
                <span>{t("dnsScanner.toolbarBtn")}</span>
              </button>
            )}
          </div>
          <select
            aria-label={t("dnsPools.sharedPoolSelect")}
            value={cfg.resolver_profile_id ? String(cfg.resolver_profile_id) : ""}
            onChange={(e) =>
              onChangeCfg({
                ...cfg,
                resolver_profile_id: e.target.value ? Number(e.target.value) : null,
              })
            }
            className="c2ray-input"
          >
            <option value="">{t("dnsPools.noneInlineOnly")}</option>
            {pools.map((pool) => (
              <option key={pool.id} value={String(pool.id)}>
                {pool.name} ({pool.resolver_count})
              </option>
            ))}
          </select>
        </div>

        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {t("dnstunnel.resolversLabel")}
          <textarea
            rows={6}
            value={(cfg.resolvers || []).join("\n")}
            onChange={(e) =>
              onChangeCfg({
                ...cfg,
                resolvers: e.target.value
                  .split(/[\n,]+/)
                  .map((s) => s.trim())
                  .filter(Boolean),
              })
            }
            placeholder={"1.1.1.1:53\n8.8.8.8:53\n[2606:4700:4700::1111]:53"}
            className="c2ray-input mt-1 font-mono text-xs"
          />
          <span className="mt-1 block text-[11px] text-[var(--text-muted)]">
            {t("dnstunnel.resolversHint")}
          </span>
        </label>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-[var(--text-secondary)]">
              {t("dnstunnel.rawTomlOverrides")}
            </span>
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
              <FileUp className="h-3.5 w-3.5" />
              <span>{t("dnstunnel.importTomlFile")}</span>
              <input
                type="file"
                accept=".toml,.txt"
                onChange={handleImportTOMLFile}
                className="sr-only"
              />
            </label>
          </div>
          <textarea
            rows={4}
            value={cfg.raw_toml_overrides || ""}
            onChange={(e) =>
              onChangeCfg({ ...cfg, raw_toml_overrides: e.target.value })
            }
            placeholder={"# Optional custom TOML keys\n# ARQ_WINDOW_SIZE = 1000"}
            className="c2ray-input font-mono text-xs"
          />
        </div>
      </div>
    );
  }

  if (activeTab === "preview") {
    return (
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-medium text-[var(--text-secondary)]">
            {t("dnstunnel.previewConfigTitle")}
          </span>
          <button
            type="button"
            disabled={loadingPreview}
            onClick={onRefreshPreview}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingPreview ? "animate-spin" : ""}`} />
            {t("common.refresh")}
          </button>
        </div>

        {previewWarnings.length > 0 && (
          <div className="space-y-1 rounded-xl border border-amber-500/40 bg-amber-500/15 p-3 text-xs text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
            {previewWarnings.map((w, idx) => (
              <p key={idx}>{w}</p>
            ))}
          </div>
        )}

        {previewErr && (
          <div className="rounded-xl border border-red-500/35 bg-red-500/10 p-3 text-xs text-[var(--status-danger)]">
            {previewErr}
          </div>
        )}

        <pre className="custom-scroll max-h-80 overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3 font-mono text-[11px] text-[var(--text-primary)]">
          {previewText || "—"}
        </pre>
      </div>
    );
  }

  return null;
}
