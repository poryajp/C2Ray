import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpDown,
  CheckCircle2,
  Code2,
  Link2,
  RefreshCw,
  Search,
  Server,
  Shield,
  Sparkles,
  Square,
  Star,
  Trash2,
  Users,
  XCircle,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type {
  FirefoxVPNAccount,
  FirefoxVPNDNSTestHost,
  FirefoxVPNEdgeResult,
  FirefoxVPNLocation,
  FirefoxVPNPingStreamEvent,
  FirefoxVPNProfileConfig,
  FirefoxVPNRelayStreamEvent,
  FirefoxVPNRelayTestStep,
  FirefoxVPNStatus,
  FirefoxVPNWarpDetails,
  FirefoxVPNWarpTestResult,
  Profile,
} from "../lib/types";
import { FirefoxVPNIcon } from "./CoreIcons";
import { FirefoxAccountManager } from "./FirefoxAccountManager";
import { CountryFlag, FlagText } from "./FlagText";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

export const DEFAULT_FIREFOXVPN_CFG: FirefoxVPNProfileConfig = {
  selection_mode: "fastest",
  transport: "h2",
  ip_version: "auto",
  upstream_connections: 2,
  max_connections: 256,
  idle_sleep: "15m",
  hello_split: "auto",
  shared_relay_enabled: true,
  dns_fallback_to_system: true,
  dns_servers: [
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
    "https://9.9.9.9/dns-query",
  ],
};

function latencyBadgeClass(loc: FirefoxVPNLocation): string {
  if (loc.ping_error) {
    return "bg-red-500/15 text-[var(--status-danger)]";
  }
  if (!loc.ping_ms || loc.ping_ms <= 0) {
    return "bg-[var(--bg-elevated)] text-[var(--text-muted)]";
  }
  if (loc.ping_ms < 120) {
    return "bg-emerald-500/15 text-[var(--status-success)]";
  }
  if (loc.ping_ms < 250) {
    return "bg-amber-500/18 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300";
  }
  return "bg-red-500/15 text-[var(--status-danger)]";
}

interface FirefoxVPNGeneralSectionProps {
  cfg: FirefoxVPNProfileConfig;
  onChangeCfg: (next: FirefoxVPNProfileConfig) => void;
  firefoxvpnStatus?: FirefoxVPNStatus | null;
  firefoxvpnPingEvent?: FirefoxVPNPingStreamEvent | null;
  onRefreshCore?: () => void;
}

export function FirefoxVPNGeneralSection({
  cfg,
  onChangeCfg,
  firefoxvpnStatus,
  firefoxvpnPingEvent,
  onRefreshCore,
}: FirefoxVPNGeneralSectionProps) {
  const { t } = useI18n();
  const { pushToast } = useToast();

  const [accounts, setAccounts] = useState<FirefoxVPNAccount[]>([]);
  const [accountsModalOpen, setAccountsModalOpen] = useState(false);

  const [locations, setLocations] = useState<FirefoxVPNLocation[]>([]);
  const [pingedAt, setPingedAt] = useState<string>("");
  const [loadingLocations, setLoadingLocations] = useState(false);
  const [pingingAll, setPingingAll] = useState(false);
  const [pingingCode, setPingingCode] = useState<string>("");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<"latency" | "name">("latency");
  const [showExplorer, setShowExplorer] = useState(false);

  const installed = Boolean(firefoxvpnStatus?.installed);
  const mode = (cfg.selection_mode || "fastest").toLowerCase();

  const loadAccounts = useCallback(async () => {
    if (!installed) {
      setAccounts([]);
      return;
    }
    try {
      const res = await api.listFirefoxVPNAccounts();
      setAccounts([...(res.accounts || [])].sort((a, b) => a.position - b.position));
    } catch {
      // Ignore quietly while daemon boots or if not ready
    }
  }, [installed]);

  const loadLocations = useCallback(async () => {
    if (!installed) return;
    setLoadingLocations(true);
    try {
      const res = await api.listFirefoxVPNLocations();
      setLocations(res.locations || []);
      if (res.pinged_at) setPingedAt(res.pinged_at);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setLoadingLocations(false);
    }
  }, [installed, pushToast, t]);

  useEffect(() => {
    void loadAccounts();
    void loadLocations();
  }, [loadAccounts, loadLocations]);

  // Apply live WS location ping updates
  useEffect(() => {
    if (!firefoxvpnPingEvent) return;
    if (firefoxvpnPingEvent.type === "ping" && firefoxvpnPingEvent.location) {
      const updated = firefoxvpnPingEvent.location;
      setLocations((prev) => {
        const idx = prev.findIndex((l) => l.code === updated.code);
        if (idx < 0) return [...prev, updated];
        const next = [...prev];
        next[idx] = { ...next[idx], ...updated };
        return next;
      });
    } else if (firefoxvpnPingEvent.type === "result" && firefoxvpnPingEvent.result) {
      setLocations(firefoxvpnPingEvent.result.locations || []);
      if (firefoxvpnPingEvent.result.pinged_at) {
        setPingedAt(firefoxvpnPingEvent.result.pinged_at);
      }
      setPingingAll(false);
      setPingingCode("");
    } else if (firefoxvpnPingEvent.type === "error") {
      setPingingAll(false);
      setPingingCode("");
    }
  }, [firefoxvpnPingEvent]);

  async function handlePingAll() {
    setPingingAll(true);
    try {
      const res = await api.pingFirefoxVPNLocations({ fresh: true });
      if (res.locations?.length) setLocations(res.locations);
      if (res.pinged_at) setPingedAt(res.pinged_at);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setPingingAll(false);
    }
  }

  async function handlePingSingle(code: string) {
    setPingingCode(code);
    try {
      const res = await api.pingFirefoxVPNLocations({ codes: [code], fresh: true });
      if (res.locations?.length) {
        setLocations((prev) => {
          const byCode = new Map(prev.map((l) => [l.code, l]));
          for (const item of res.locations) {
            byCode.set(item.code, item);
          }
          return Array.from(byCode.values());
        });
      }
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setPingingCode("");
    }
  }

  async function handleCancelPing() {
    await api.cancelFirefoxVPNLocationsPing().catch(() => {});
    setPingingAll(false);
    setPingingCode("");
  }

  const filteredLocations = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = locations.filter((loc) => {
      if (!q) return true;
      return (
        loc.code.toLowerCase().includes(q) ||
        loc.name.toLowerCase().includes(q) ||
        (loc.city || "").toLowerCase().includes(q)
      );
    });
    return [...list].sort((a, b) => {
      if (sortBy === "latency") {
        const ams = a.ping_ms && a.ping_ms > 0 ? a.ping_ms : Number.MAX_SAFE_INTEGER;
        const bms = b.ping_ms && b.ping_ms > 0 ? b.ping_ms : Number.MAX_SAFE_INTEGER;
        if (ams !== bms) return ams - bms;
      }
      return a.name.localeCompare(b.name);
    });
  }, [locations, search, sortBy]);

  const readyAccounts = accounts.filter((a) => a.enabled && a.status === "ready");
  const pickerVisible = mode === "country" || showExplorer;

  return (
    <div className="space-y-4">
      {!installed && (
        <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 p-3 text-xs text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{t("firefoxvpn.notInstalledHint")}</span>
        </div>
      )}

      {/* Compact Account Bar + Preferred Account */}
      <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Users className="h-4 w-4 text-orange-600 dark:text-orange-400" />
            <div>
              <div className="font-semibold text-[var(--text-primary)]">
                {t("firefoxvpn.accountSummaryTitle")}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                {accounts.length > 0
                  ? t("firefoxvpn.accountSummaryCount", {
                      ready: readyAccounts.length,
                      total: accounts.length,
                    })
                  : t("firefoxvpn.noAccountsShort")}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setAccountsModalOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-orange-500/40 bg-orange-500/12 px-3 py-1.5 text-xs font-semibold text-orange-700 hover:bg-orange-500/20 dark:border-orange-500/35 dark:bg-orange-500/10 dark:text-orange-400"
          >
            <Users className="h-3.5 w-3.5" />
            {t("firefoxvpn.manageAccountsBtn")}
          </button>
        </div>

        <label className="mt-3 block text-[11px] font-medium text-[var(--text-secondary)]">
          {t("firefoxvpn.preferredAccountLabel")}
          <select
            value={cfg.account_id || ""}
            onChange={(e) =>
              onChangeCfg({ ...cfg, account_id: e.target.value || undefined })
            }
            className="c2ray-input mt-1 text-xs"
          >
            <option value="">{t("firefoxvpn.accountAutoRotate")}</option>
            {accounts.map((acc) => (
              <option key={acc.id} value={acc.id}>
                {acc.email} ({acc.status})
              </option>
            ))}
          </select>
        </label>
      </div>

      {/* Selection Mode Segmented Selector */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-[var(--text-primary)]">
            {t("firefoxvpn.selectionModeLabel")}
          </span>
          {(mode === "fastest" || mode === "recommended") && (
            <button
              type="button"
              onClick={() => setShowExplorer((prev) => !prev)}
              className="text-[11px] font-semibold text-orange-700 hover:underline dark:text-orange-400"
            >
              {showExplorer
                ? t("firefoxvpn.hideCountryExplorer")
                : t("firefoxvpn.exploreCountries")}
            </button>
          )}
        </div>

        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {(
            [
              { id: "fastest", label: t("firefoxvpn.modeFastest"), icon: Zap },
              { id: "recommended", label: t("firefoxvpn.modeRecommended"), icon: Star },
              { id: "country", label: t("firefoxvpn.modeCountry"), icon: FirefoxVPNIcon },
              { id: "server", label: t("firefoxvpn.modeServer"), icon: Server },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = mode === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() =>
                  onChangeCfg({
                    ...cfg,
                    selection_mode: item.id,
                  })
                }
                className={`flex items-center justify-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-semibold transition-colors ${
                  active
                    ? "border-orange-500/50 bg-orange-500/15 text-orange-700 dark:text-orange-300"
                    : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                <Icon className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Custom Server Hostname Input */}
      {mode === "server" && (
        <label className="block text-xs font-medium text-[var(--text-secondary)]">
          {t("firefoxvpn.customServerLabel")}
          <input
            type="text"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            value={cfg.server || ""}
            onChange={(e) =>
              onChangeCfg({ ...cfg, server: e.target.value })
            }
            placeholder="de-fra-wg-001.mullvad.net"
            className="c2ray-input mt-1 font-mono text-xs"
          />
          <span className="mt-1 block text-[11px] text-[var(--text-muted)]">
            {t("firefoxvpn.customServerHint")}
          </span>
        </label>
      )}

      {/* Interactive Country Picker + Live Delay Tester */}
      {pickerVisible && (
        <div className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-semibold text-[var(--text-primary)]">
                {t("firefoxvpn.countryPickerTitle")}
              </div>
              {pingedAt && (
                <div className="text-[10px] text-[var(--text-muted)]">
                  {t("firefoxvpn.lastPingedAt", {
                    date: new Date(pingedAt).toLocaleTimeString(),
                  })}
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                disabled={loadingLocations || !installed}
                onClick={() => void loadLocations()}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3 w-3 ${loadingLocations ? "animate-spin" : ""}`}
                />
                {t("common.refresh")}
              </button>

              {pingingAll ? (
                <button
                  type="button"
                  onClick={() => void handleCancelPing()}
                  className="inline-flex items-center gap-1 rounded-lg bg-red-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--status-danger)]"
                >
                  <Square className="h-3 w-3" />
                  {t("common.cancel")}
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!installed || locations.length === 0}
                  onClick={() => void handlePingAll()}
                  className="inline-flex items-center gap-1 rounded-lg bg-gradient-to-r from-orange-500 to-amber-500 px-2.5 py-1 text-[11px] font-semibold text-white disabled:opacity-50"
                >
                  <Activity className="h-3 w-3" />
                  {t("firefoxvpn.testAllCountries")}
                </button>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[180px] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("firefoxvpn.searchCountriesPlaceholder")}
                className="c2ray-input pl-8 py-1.5 text-xs"
              />
            </div>

            <button
              type="button"
              onClick={() =>
                setSortBy((prev) => (prev === "latency" ? "name" : "latency"))
              }
              className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              <ArrowUpDown className="h-3 w-3" />
              {sortBy === "latency"
                ? t("firefoxvpn.sortByLatency")
                : t("firefoxvpn.sortByName")}
            </button>
          </div>

          {cfg.country && mode === "country" && (
            <div className="flex items-center gap-2 rounded-xl border border-orange-500/40 bg-orange-500/12 px-3 py-1.5 text-[11px] text-orange-800 dark:border-orange-500/35 dark:bg-orange-500/10 dark:text-orange-300">
              <CountryFlag code={cfg.country} />
              <span className="font-semibold">
                {t("firefoxvpn.selectedCountry", {
                  country:
                    locations.find(
                      (l) => l.code.toLowerCase() === cfg.country?.toLowerCase(),
                    )?.name || cfg.country.toUpperCase(),
                })}
              </span>
            </div>
          )}

          <div className="max-h-60 space-y-1 overflow-y-auto pr-1">
            {filteredLocations.length === 0 ? (
              <div className="py-6 text-center text-[11px] text-[var(--text-muted)]">
                {loadingLocations
                  ? t("common.loading")
                  : t("firefoxvpn.noLocationsFound")}
              </div>
            ) : (
              filteredLocations.map((loc) => {
                const selected =
                  mode === "country" &&
                  cfg.country?.toLowerCase() === loc.code.toLowerCase();
                const rowPinging = pingingCode === loc.code;

                return (
                  <div
                    key={loc.code}
                    className={`flex items-center justify-between gap-2 rounded-xl border px-2.5 py-1.5 transition-colors ${
                      selected
                        ? "border-orange-500/50 bg-orange-500/12"
                        : "border-transparent bg-[var(--bg-surface)] hover:border-[var(--border-strong)]"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() =>
                        onChangeCfg({
                          ...cfg,
                          selection_mode: "country",
                          country: loc.code,
                        })
                      }
                      className="flex min-w-0 flex-1 items-center gap-2 text-left"
                    >
                      <CountryFlag code={loc.code} />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-semibold text-[var(--text-primary)]">
                            {loc.name}
                          </span>
                          <span className="font-mono text-[10px] uppercase text-[var(--text-muted)]">
                            {loc.code}
                          </span>
                          {loc.recommended && (
                            <Star className="h-3 w-3 shrink-0 fill-amber-500 text-amber-600 dark:fill-amber-400 dark:text-amber-400" />
                          )}
                        </div>
                        {loc.city && (
                          <div className="truncate text-[10px] text-[var(--text-muted)]">
                            {loc.city}
                          </div>
                        )}
                      </div>
                    </button>

                    <div className="flex items-center gap-1.5">
                      <span
                        title={loc.ping_error || undefined}
                        className={`rounded-md px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${latencyBadgeClass(
                          loc,
                        )}`}
                      >
                        {loc.ping_error
                          ? t("common.timeout")
                          : loc.ping_ms && loc.ping_ms > 0
                            ? `${loc.ping_ms} ms`
                            : "—"}
                      </span>

                      <button
                        type="button"
                        disabled={pingingAll || rowPinging || !installed}
                        onClick={() => void handlePingSingle(loc.code)}
                        title={t("firefoxvpn.pingCountry")}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-40"
                      >
                        <Activity
                          className={`h-3 w-3 ${rowPinging ? "animate-spin" : ""}`}
                        />
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Account Manager Modal */}
      <Modal
        open={accountsModalOpen}
        onClose={() => setAccountsModalOpen(false)}
        title={t("firefoxvpn.accountsModalTitle")}
        subtitle={t("firefoxvpn.accountsDesc")}
        maxWidthClass="max-w-2xl"
      >
        <FirefoxAccountManager
          installed={installed}
          compact
          onAccountsChanged={() => {
            void loadAccounts();
            onRefreshCore?.();
          }}
        />
      </Modal>
    </div>
  );
}

interface FirefoxVPNExtraTabPanelsProps {
  activeTab: string;
  cfg: FirefoxVPNProfileConfig;
  onChangeCfg: (next: FirefoxVPNProfileConfig) => void;
  dialerProxyID: string;
  onChangeDialerProxyID: (val: string) => void;
  relayCandidates: Profile[];
  selectedRelay?: Profile;
  firefoxvpnStatus?: FirefoxVPNStatus | null;
  firefoxvpnRelayEvent?: FirefoxVPNRelayStreamEvent | null;
  buildPayload: () => Partial<Profile>;
}

export function FirefoxVPNExtraTabPanels({
  activeTab,
  cfg,
  onChangeCfg,
  dialerProxyID,
  onChangeDialerProxyID,
  relayCandidates,
  selectedRelay,
  firefoxvpnStatus,
  firefoxvpnRelayEvent,
  buildPayload,
}: FirefoxVPNExtraTabPanelsProps) {
  const { t } = useI18n();
  const { pushToast } = useToast();

  // Relay diagnostic tester state
  const [testingRelay, setTestingRelay] = useState(false);
  const [relaySteps, setRelaySteps] = useState<FirefoxVPNRelayTestStep[]>([]);
  const [relayResultOK, setRelayResultOK] = useState<boolean | null>(null);
  const [relayTotalMS, setRelayTotalMS] = useState<number>(0);

  // Built-in WARP state
  const [warpDetails, setWarpDetails] = useState<FirefoxVPNWarpDetails | null>(null);
  const [loadingWarp, setLoadingWarp] = useState(false);
  const [testingWarp, setTestingWarp] = useState(false);
  const [warpTestRes, setWarpTestRes] = useState<FirefoxVPNWarpTestResult | null>(null);

  // Edges viewer state
  const [edges, setEdges] = useState<FirefoxVPNEdgeResult[]>([]);
  const [edgesScannedAt, setEdgesScannedAt] = useState<string>("");
  const [loadingEdges, setLoadingEdges] = useState(false);

  // DNS test & preview state
  const [dnsText, setDnsText] = useState(() =>
    (cfg.dns_servers && cfg.dns_servers.length > 0
      ? cfg.dns_servers
      : DEFAULT_FIREFOXVPN_CFG.dns_servers || []
    ).join("\n"),
  );
  const [testingDNS, setTestingDNS] = useState(false);
  const [dnsResults, setDnsResults] = useState<FirefoxVPNDNSTestHost[]>([]);
  const [previewJSON, setPreviewJSON] = useState("");
  const [previewWarnings, setPreviewWarnings] = useState<string[]>([]);
  const [loadingPreview, setLoadingPreview] = useState(false);

  useEffect(() => {
    setDnsText(
      (cfg.dns_servers && cfg.dns_servers.length > 0
        ? cfg.dns_servers
        : DEFAULT_FIREFOXVPN_CFG.dns_servers || []
      ).join("\n"),
    );
  }, [cfg.dns_servers]);

  // Apply streamed relay diagnostic events
  useEffect(() => {
    if (!firefoxvpnRelayEvent) return;
    if (firefoxvpnRelayEvent.type === "step" && firefoxvpnRelayEvent.step) {
      const st = firefoxvpnRelayEvent.step;
      setRelaySteps((prev) => {
        const idx = prev.findIndex((x) => x.stage === st.stage);
        if (idx < 0) return [...prev, st];
        const next = [...prev];
        next[idx] = st;
        return next;
      });
    } else if (firefoxvpnRelayEvent.type === "result" && firefoxvpnRelayEvent.result) {
      setRelaySteps(firefoxvpnRelayEvent.result.steps || []);
      setRelayResultOK(firefoxvpnRelayEvent.result.ok);
      setRelayTotalMS(firefoxvpnRelayEvent.result.total_ms);
      setTestingRelay(false);
    }
  }, [firefoxvpnRelayEvent]);

  const installed = Boolean(firefoxvpnStatus?.installed);
  const hasUpstreamProxy = Boolean(dialerProxyID);

  async function handleRunRelayTest() {
    setTestingRelay(true);
    setRelaySteps([]);
    setRelayResultOK(null);
    setRelayTotalMS(0);
    try {
      const res = await api.testFirefoxVPNRelay(cfg.api_relay?.trim() || undefined);
      setRelaySteps(res.steps || []);
      setRelayResultOK(res.ok);
      setRelayTotalMS(res.total_ms);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setTestingRelay(false);
    }
  }

  async function handleLoadWarp() {
    setLoadingWarp(true);
    try {
      const res = await api.getFirefoxVPNWarp();
      setWarpDetails(res);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setLoadingWarp(false);
    }
  }

  async function handleTestWarp() {
    setTestingWarp(true);
    setWarpTestRes(null);
    try {
      const res = await api.testFirefoxVPNWarp();
      setWarpTestRes(res);
      await handleLoadWarp().catch(() => {});
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setTestingWarp(false);
    }
  }

  async function handleClearWarp() {
    try {
      await api.clearFirefoxVPNWarp();
      setWarpTestRes(null);
      await handleLoadWarp().catch(() => {});
      pushToast(t("firefoxvpn.warpCleared"), "info");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    }
  }

  async function handleLoadEdges() {
    setLoadingEdges(true);
    try {
      const res = await api.getFirefoxVPNEdges();
      setEdges(res.edges || []);
      if (res.scanned_at) setEdgesScannedAt(res.scanned_at);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setLoadingEdges(false);
    }
  }

  async function handleTestDNS() {
    setTestingDNS(true);
    try {
      const servers = dnsText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.testFirefoxVPNDNS(servers);
      setDnsResults(res.results || []);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setTestingDNS(false);
    }
  }

  async function handleLoadPreview() {
    setLoadingPreview(true);
    try {
      const res = await api.previewFirefoxVPNConfig(buildPayload());
      setPreviewJSON(res.json);
      setPreviewWarnings(res.warnings || []);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setLoadingPreview(false);
    }
  }

  if (activeTab === "ff_transport") {
    return (
      <div className="space-y-4 pt-1 text-xs">
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block font-medium text-[var(--text-secondary)]">
            {t("firefoxvpn.transportLabel")}
            <select
              value={cfg.transport || "h2"}
              onChange={(e) => onChangeCfg({ ...cfg, transport: e.target.value })}
              className="c2ray-input mt-1"
            >
              <option value="h2">HTTP/2 (h2 · Recommended)</option>
              <option value="h3">HTTP/3 (QUIC · h3)</option>
              <option value="h1">HTTP/1.1 (h1)</option>
            </select>
          </label>

          <label className="block font-medium text-[var(--text-secondary)]">
            {t("firefoxvpn.ipVersionLabel")}
            <select
              value={cfg.ip_version || "auto"}
              onChange={(e) => onChangeCfg({ ...cfg, ip_version: e.target.value })}
              className="c2ray-input mt-1"
            >
              <option value="auto">{t("firefoxvpn.ipAuto")}</option>
              <option value="dual">{t("firefoxvpn.ipDual")}</option>
              <option value="ipv4">IPv4 Only</option>
              <option value="ipv6">IPv6 Only</option>
              <option value="ipv6_first">IPv6 First</option>
            </select>
          </label>

          <label className="block font-medium text-[var(--text-secondary)]">
            {t("firefoxvpn.upstreamConnections")}
            <input
              type="number"
              min={1}
              max={8}
              value={cfg.upstream_connections ?? 2}
              onChange={(e) =>
                onChangeCfg({
                  ...cfg,
                  upstream_connections: Number(e.target.value) || 1,
                })
              }
              className="c2ray-input mt-1 tabular-nums"
            />
          </label>

          <label className="block font-medium text-[var(--text-secondary)]">
            {t("firefoxvpn.maxConnections")}
            <input
              type="number"
              min={0}
              max={4096}
              value={cfg.max_connections ?? 256}
              onChange={(e) =>
                onChangeCfg({
                  ...cfg,
                  max_connections: Math.max(0, Number(e.target.value) || 0),
                })
              }
              className="c2ray-input mt-1 tabular-nums"
            />
          </label>

          <label className="block font-medium text-[var(--text-secondary)] sm:col-span-2">
            {t("firefoxvpn.idleSleepLabel")}
            <input
              type="text"
              value={cfg.idle_sleep ?? "15m"}
              onChange={(e) => onChangeCfg({ ...cfg, idle_sleep: e.target.value })}
              placeholder="15m (or 0 to keep awake)"
              className="c2ray-input mt-1 font-mono"
            />
          </label>
        </div>

        {/* Chain Proxy (dialer_proxy_id) */}
        <div className="space-y-3 rounded-2xl border border-violet-500/20 bg-violet-500/5 p-3.5">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2">
              <Link2 className="h-4 w-4 text-violet-600 dark:text-violet-400" />
              <div>
                <h4 className="text-xs font-semibold text-[var(--text-primary)]">
                  {t("editor.chainProxyTitle")}
                </h4>
                <p className="text-[11px] text-[var(--text-muted)]">
                  {t("firefoxvpn.chainProxyHint")}
                </p>
              </div>
            </div>
            {dialerProxyID && (
              <button
                type="button"
                onClick={() => onChangeDialerProxyID("")}
                className="rounded-lg border border-red-500/20 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-[var(--status-danger)]"
              >
                {t("editor.unchain")}
              </button>
            )}
          </div>

          <select
            aria-label={t("editor.chainProxyTitle")}
            value={dialerProxyID}
            onChange={(e) => onChangeDialerProxyID(e.target.value)}
            className="c2ray-input text-xs"
          >
            <option value="">{t("editor.directNoRelay")}</option>
            {relayCandidates.map((cand) => (
              <option key={cand.id} value={String(cand.id)}>
                {cand.remark} (
                {cand.protocol === "aether"
                  ? `AETHER · ${(cand.settings.aether?.protocol || "masque").toUpperCase()}`
                  : cand.protocol === "psiphon"
                    ? `PSIPHON${cand.settings.psiphon?.region ? ` · ${cand.settings.psiphon.region}` : ""}`
                    : `${cand.protocol.toUpperCase()} · ${cand.address}:${cand.port}`}
                )
              </option>
            ))}
          </select>

          {selectedRelay && (
            <div className="flex flex-wrap items-center gap-1.5 rounded-xl bg-[var(--bg-surface)] px-3 py-2 text-[11px] text-[var(--text-secondary)]">
              <span className="font-semibold text-[var(--text-muted)]">
                {t("editor.hopPath")}
              </span>
              <span className="rounded bg-[var(--bg-muted)] px-1.5 py-0.5 font-medium text-[var(--text-primary)]">
                Client
              </span>
              <ArrowRight className="h-3 w-3 text-violet-600 dark:text-violet-400" />
              <span className="rounded bg-violet-500/15 px-1.5 py-0.5 font-semibold text-violet-700 dark:text-violet-300">
                <FlagText text={selectedRelay.remark} />
              </span>
              <ArrowRight className="h-3 w-3 text-orange-600 dark:text-orange-400" />
              <span className="rounded bg-orange-500/15 px-1.5 py-0.5 font-semibold text-orange-700 dark:text-orange-300">
                Firefox VPN
              </span>
            </div>
          )}
        </div>
      </div>
    );
  }

  if (activeTab === "ff_anticensor") {
    return (
      <div className="space-y-4 pt-1 text-xs">
        {/* Anti-Censorship & Relay */}
        <div className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4">
          <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
            <Shield className="h-4 w-4 text-orange-600 dark:text-orange-400" />
            <span>{t("firefoxvpn.antiCensorSection")}</span>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block font-medium text-[var(--text-secondary)]">
              {t("firefoxvpn.helloSplitLabel")}
              <select
                value={cfg.hello_split || "auto"}
                onChange={(e) => onChangeCfg({ ...cfg, hello_split: e.target.value })}
                className="c2ray-input mt-1"
              >
                <option value="auto">Auto</option>
                <option value="off">Off</option>
                <option value="sni">SNI Split</option>
                <option value="first-byte">First Byte</option>
                <option value="record">TLS Record Split</option>
              </select>
            </label>

            <label className="block font-medium text-[var(--text-secondary)]">
              {t("firefoxvpn.edgeOverrideLabel")}
              <input
                type="text"
                value={cfg.edge || ""}
                onChange={(e) => onChangeCfg({ ...cfg, edge: e.target.value })}
                placeholder="162.159.x.x (optional)"
                className="c2ray-input mt-1 font-mono"
              />
            </label>
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-[var(--text-primary)]">
            <input
              type="checkbox"
              checked={cfg.shared_relay_enabled ?? true}
              onChange={(e) =>
                onChangeCfg({ ...cfg, shared_relay_enabled: e.target.checked })
              }
            />
            <span>{t("firefoxvpn.sharedRelayLabel")}</span>
          </label>

          <label className="flex cursor-pointer items-center gap-2 text-[var(--text-primary)]">
            <input
              type="checkbox"
              checked={Boolean(cfg.api_relay_enabled)}
              onChange={(e) =>
                onChangeCfg({ ...cfg, api_relay_enabled: e.target.checked })
              }
            />
            <span>{t("firefoxvpn.personalRelayEnabled")}</span>
          </label>

          {cfg.api_relay_enabled && (
            <div className="grid gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 sm:grid-cols-2">
              <label className="block font-medium text-[var(--text-secondary)] sm:col-span-2">
                {t("firefoxvpn.apiRelayUrlLabel")}
                <input
                  type="url"
                  value={cfg.api_relay || ""}
                  onChange={(e) => onChangeCfg({ ...cfg, api_relay: e.target.value })}
                  placeholder="https://relay.example.workers.dev/?secret=..."
                  className="c2ray-input mt-1 font-mono"
                />
              </label>

              <label className="block font-medium text-[var(--text-secondary)]">
                {t("firefoxvpn.apiRelayEchLabel")}
                <select
                  value={cfg.api_relay_ech || "on"}
                  onChange={(e) =>
                    onChangeCfg({ ...cfg, api_relay_ech: e.target.value })
                  }
                  className="c2ray-input mt-1"
                >
                  <option value="on">On (Auto / Opportunistic)</option>
                  <option value="require">Require</option>
                  <option value="off">Off</option>
                </select>
              </label>

              <label className="block font-medium text-[var(--text-secondary)]">
                {t("firefoxvpn.guardianEndpointLabel")}
                <input
                  type="url"
                  value={cfg.guardian_endpoint || ""}
                  onChange={(e) =>
                    onChangeCfg({ ...cfg, guardian_endpoint: e.target.value })
                  }
                  placeholder="https://vpn.mozilla.org"
                  className="c2ray-input mt-1 font-mono"
                />
              </label>

              {cfg.api_relay_ech && cfg.api_relay_ech !== "off" && (
                <label className="block font-medium text-[var(--text-secondary)] sm:col-span-2">
                  {t("firefoxvpn.apiRelayEchConfigLabel")}
                  <input
                    type="text"
                    value={cfg.api_relay_ech_config || ""}
                    onChange={(e) =>
                      onChangeCfg({ ...cfg, api_relay_ech_config: e.target.value })
                    }
                    placeholder="domain or base64 ECHConfigList"
                    className="c2ray-input mt-1 font-mono"
                  />
                </label>
              )}
            </div>
          )}

          {/* Relay Diagnostic Tester */}
          <div className="space-y-2 pt-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                disabled={!installed || testingRelay}
                onClick={() => void handleRunRelayTest()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-orange-500/40 bg-orange-500/12 px-3 py-1.5 font-semibold text-orange-700 hover:bg-orange-500/20 disabled:opacity-50 dark:border-orange-500/35 dark:bg-orange-500/10 dark:text-orange-400"
              >
                <Activity className={`h-3.5 w-3.5 ${testingRelay ? "animate-spin" : ""}`} />
                {testingRelay
                  ? t("firefoxvpn.testingRelay")
                  : t("firefoxvpn.testRelayBtn")}
              </button>
              {relayResultOK !== null && (
                <span
                  className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                    relayResultOK
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/15 text-[var(--status-danger)]"
                  }`}
                >
                  {relayResultOK ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : (
                    <XCircle className="h-3 w-3" />
                  )}
                  {relayResultOK ? "PASS" : "FAIL"} · {relayTotalMS} ms
                </span>
              )}
            </div>

            {relaySteps.length > 0 && (
              <div className="space-y-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2.5">
                {relaySteps.map((st) => (
                  <div
                    key={st.stage}
                    className="flex flex-wrap items-center justify-between gap-2 text-[11px]"
                  >
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                          st.status === "pass" || st.status === "ok"
                            ? "bg-emerald-500/15 text-[var(--status-success)]"
                            : st.status === "warn" || st.status === "skip"
                              ? "bg-amber-500/18 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300"
                              : "bg-red-500/15 text-[var(--status-danger)]"
                        }`}
                      >
                        {st.status}
                      </span>
                      <span className="font-semibold text-[var(--text-primary)]">
                        {st.stage}
                      </span>
                      <span className="text-[var(--text-secondary)]">{st.detail}</span>
                    </div>
                    <span className="font-mono text-[10px] tabular-nums text-[var(--text-muted)]">
                      {st.elapsed_ms} ms
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Built-in WARP */}
        <div className="space-y-3 rounded-2xl border border-violet-500/20 bg-violet-500/5 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
              <Sparkles className="h-4 w-4 text-violet-600 dark:text-violet-400" />
              <span>{t("firefoxvpn.warpSectionTitle")}</span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                disabled={!installed || loadingWarp}
                onClick={() => void handleLoadWarp()}
                className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-50"
              >
                {t("common.refresh")}
              </button>
              <button
                type="button"
                disabled={!installed || testingWarp || hasUpstreamProxy}
                onClick={() => void handleTestWarp()}
                className="rounded-lg bg-violet-500/20 px-2.5 py-1 text-[11px] font-semibold text-violet-700 hover:bg-violet-500/30 disabled:opacity-50 dark:text-violet-300"
              >
                {testingWarp ? t("firefoxvpn.testingWarp") : t("firefoxvpn.testWarp")}
              </button>
              <button
                type="button"
                disabled={!installed}
                onClick={() => void handleClearWarp()}
                title={t("firefoxvpn.clearWarp")}
                className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] p-1 text-[var(--text-muted)] hover:text-[var(--status-danger)] disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {hasUpstreamProxy && (
            <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 p-2.5 text-[11px] text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{t("firefoxvpn.warpDisabledByChain")}</span>
            </div>
          )}

          <div className="flex flex-wrap gap-4">
            <label className="flex cursor-pointer items-center gap-2 text-[var(--text-primary)]">
              <input
                type="checkbox"
                disabled={hasUpstreamProxy}
                checked={!hasUpstreamProxy && (cfg.warp_enabled ?? true)}
                onChange={(e) =>
                  onChangeCfg({ ...cfg, warp_enabled: e.target.checked })
                }
              />
              <span>{t("firefoxvpn.warpEnabled")}</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-[var(--text-primary)]">
              <input
                type="checkbox"
                disabled={hasUpstreamProxy}
                checked={!hasUpstreamProxy && Boolean(cfg.warp_always)}
                onChange={(e) =>
                  onChangeCfg({ ...cfg, warp_always: e.target.checked })
                }
              />
              <span>{t("firefoxvpn.warpAlways")}</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-[var(--text-primary)]">
              <input
                type="checkbox"
                disabled={hasUpstreamProxy}
                checked={!hasUpstreamProxy && Boolean(cfg.warp_only)}
                onChange={(e) =>
                  onChangeCfg({ ...cfg, warp_only: e.target.checked })
                }
              />
              <span>{t("firefoxvpn.warpOnly")}</span>
            </label>
          </div>

          {warpDetails && (
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2.5 text-[11px] text-[var(--text-secondary)]">
              <div>
                Available: <b>{warpDetails.available ? "yes" : "no"}</b> · Active:{" "}
                <b>{warpDetails.active ? "yes" : "no"}</b> · Ready:{" "}
                <b>{warpDetails.ready ? "yes" : "no"}</b>
              </div>
              {(warpDetails.exit || warpDetails.colo) && (
                <div className="mt-0.5 font-mono">
                  {warpDetails.colo || ""} {warpDetails.colo_city || ""}{" "}
                  {warpDetails.exit ? `· ${warpDetails.exit}` : ""}{" "}
                  {warpDetails.latency ? `(${warpDetails.latency})` : ""}
                </div>
              )}
            </div>
          )}

          {warpTestRes && (
            <div
              className={`rounded-xl border p-2.5 text-[11px] ${
                warpTestRes.ok
                  ? "border-emerald-500/35 bg-emerald-500/12 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300"
                  : "border-red-500/35 bg-red-500/12 text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400"
              }`}
            >
              {warpTestRes.ok
                ? `WARP OK · ${warpTestRes.ms ?? 0} ms · ${warpTestRes.ip || ""} ${warpTestRes.colo ? `(${warpTestRes.colo})` : ""}`
                : warpTestRes.error || t("common.actionFailed")}
            </div>
          )}
        </div>

        {/* Cloudflare Edges Viewer */}
        <div className="space-y-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-semibold text-[var(--text-primary)]">
                {t("firefoxvpn.edgesTitle")}
              </div>
              {edgesScannedAt && (
                <div className="text-[10px] text-[var(--text-muted)]">
                  {new Date(edgesScannedAt).toLocaleString()}
                </div>
              )}
            </div>
            <button
              type="button"
              disabled={!installed || loadingEdges}
              onClick={() => void handleLoadEdges()}
              className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-1.5 text-[11px] font-semibold text-[var(--text-primary)] disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${loadingEdges ? "animate-spin" : ""}`} />
              {t("firefoxvpn.loadEdgesBtn")}
            </button>
          </div>

          {edges.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {edges.slice(0, 24).map((edge) => (
                <button
                  key={edge.ip}
                  type="button"
                  onClick={() => onChangeCfg({ ...cfg, edge: edge.ip })}
                  className={`rounded-lg border px-2 py-1 font-mono text-[10px] transition-colors ${
                    cfg.edge === edge.ip
                      ? "border-orange-500/50 bg-orange-500/15 text-orange-700 dark:text-orange-300"
                      : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {edge.ip} · {edge.ms} ms
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  if (activeTab !== "ff_dns") {
    return null;
  }

  // ff_dns tab (Custom DNS + DNS Filtering Tester + Live config.json Preview + Allowed Ports)
  return (
    <div className="space-y-4 pt-1 text-xs">
      <div className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4">
        <label className="block font-medium text-[var(--text-secondary)]">
          {t("firefoxvpn.dnsServersLabel")}
          <textarea
            rows={3}
            value={dnsText}
            onChange={(e) => {
              const raw = e.target.value;
              setDnsText(raw);
              const list = raw
                .split(/\r?\n/)
                .map((s) => s.trim())
                .filter(Boolean);
              onChangeCfg({ ...cfg, dns_servers: list });
            }}
            placeholder={"https://1.1.1.1/dns-query\nhttps://8.8.8.8/dns-query"}
            className="c2ray-input mt-1 font-mono text-xs"
          />
        </label>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="flex cursor-pointer items-center gap-2 text-[var(--text-primary)]">
            <input
              type="checkbox"
              checked={cfg.dns_fallback_to_system ?? true}
              onChange={(e) =>
                onChangeCfg({ ...cfg, dns_fallback_to_system: e.target.checked })
              }
            />
            <span>{t("firefoxvpn.fallbackToSystemDns")}</span>
          </label>

          <button
            type="button"
            disabled={!installed || testingDNS}
            onClick={() => void handleTestDNS()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-orange-500/40 bg-orange-500/12 px-3 py-1.5 font-semibold text-orange-700 hover:bg-orange-500/20 disabled:opacity-50 dark:border-orange-500/35 dark:bg-orange-500/10 dark:text-orange-400"
          >
            <Activity className={`h-3.5 w-3.5 ${testingDNS ? "animate-spin" : ""}`} />
            {testingDNS ? t("firefoxvpn.testingDns") : t("firefoxvpn.testDnsBtn")}
          </button>
        </div>

        {dnsResults.length > 0 && (
          <div className="overflow-x-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
            <table className="w-full text-left text-[11px]">
              <thead className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                <tr>
                  <th className="px-2.5 py-2">Host</th>
                  <th className="px-2.5 py-2">Custom DNS</th>
                  <th className="px-2.5 py-2">System DNS</th>
                  <th className="px-2.5 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {dnsResults.map((row) => (
                  <tr key={row.host}>
                    <td className="px-2.5 py-1.5 font-mono font-semibold text-[var(--text-primary)]">
                      {row.host}
                      <div className="text-[10px] font-normal text-[var(--text-muted)]">
                        {row.role}
                      </div>
                    </td>
                    <td className="px-2.5 py-1.5 font-mono">
                      {row.error ? (
                        <span className="text-red-700 dark:text-red-400">{row.error}</span>
                      ) : (
                        <>
                          {(row.addrs || []).join(", ") || "—"} ({row.ms} ms)
                        </>
                      )}
                    </td>
                    <td className="px-2.5 py-1.5 font-mono">
                      {row.system_error ? (
                        <span className="text-red-700 dark:text-red-400">{row.system_error}</span>
                      ) : (
                        <>
                          {(row.system_addrs || []).join(", ") || "—"} ({row.system_ms} ms)
                        </>
                      )}
                    </td>
                    <td className="px-2.5 py-1.5">
                      {row.filtered ? (
                        <span className="rounded bg-amber-500/18 px-1.5 py-0.5 text-[10px] font-bold text-amber-800 dark:bg-amber-500/15 dark:text-amber-300">
                          FILTERED
                        </span>
                      ) : row.differs ? (
                        <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-bold text-cyan-700 dark:text-cyan-400">
                          DIFFERS
                        </span>
                      ) : (
                        <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-bold text-emerald-700 dark:text-emerald-400">
                          OK
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Mozilla Allowed Ports Notice */}
      <div className="flex items-start gap-2 rounded-2xl border border-amber-500/40 bg-amber-500/15 p-3.5 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
        <span>{t("firefoxvpn.allowedPortsNotice")}</span>
      </div>

      {/* Live config.json Preview */}
      <div className="space-y-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
            <Code2 className="h-4 w-4 text-orange-600 dark:text-orange-400" />
            <span>{t("firefoxvpn.previewConfigTitle")}</span>
          </div>
          <button
            type="button"
            disabled={loadingPreview}
            onClick={() => void handleLoadPreview()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-1.5 text-[11px] font-semibold text-[var(--text-primary)] disabled:opacity-50"
          >
            <RefreshCw className={`h-3 w-3 ${loadingPreview ? "animate-spin" : ""}`} />
            {t("firefoxvpn.previewConfigBtn")}
          </button>
        </div>

        {previewWarnings.length > 0 && (
          <div className="space-y-1">
            {previewWarnings.map((w, i) => (
              <div
                key={i}
                className="rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300"
              >
                {w}
              </div>
            ))}
          </div>
        )}

        {previewJSON && (
          <pre className="max-h-60 overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 font-mono text-[11px] text-[var(--text-primary)]">
            {previewJSON}
          </pre>
        )}
      </div>
    </div>
  );
}
