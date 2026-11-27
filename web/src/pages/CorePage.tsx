import {
  Activity,
  ArrowDownToLine,
  BarChart3,
  Cpu,
  Globe2,
  KeyRound,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Square,
  Trash2,
  Upload,
} from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { CountryFlag, FlagText } from "../components/FlagText";
import { formatBytesPerSec } from "../components/StatusDock";
import { useToast } from "../components/Toast";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type {
  AetherKeyStatus,
  AetherStatus,
  CoreStatus,
  DailyTraffic,
  DownloadProgress,
  GeoStatus,
  ReleaseInfo,
  TrafficSample,
} from "../lib/types";

interface CorePageProps {
  coreStatus: CoreStatus | null;
  aetherStatus: AetherStatus | null;
  geoStatus: GeoStatus | null;
  geoSource: string;
  trafficHistory: TrafficSample[];
  coreProgress: DownloadProgress | null;
  coreSpeedHistory: number[];
  aetherProgress: DownloadProgress | null;
  aetherSpeedHistory: number[];
  geoProgress: DownloadProgress | null;
  geoSpeedHistory: number[];
  onRefreshStatus: () => void;
}

function DownloadProgressPanel({
  progress,
  speedHistory,
  active,
  variant,
}: {
  progress: DownloadProgress | null;
  speedHistory: number[];
  active: boolean;
  variant: "core" | "geo" | "aether";
}) {
  const { t } = useI18n();
  if (!progress && !active) return null;

  const stage = progress?.stage ?? "resolving";
  const pct = Math.min(100, Math.max(0, progress?.percent ?? 0));
  const indeterminate =
    active &&
    (!progress ||
      stage === "resolving" ||
      (stage === "downloading" && progress.total_bytes <= 0));

  const stageBadgeClass =
    stage === "done"
      ? "bg-emerald-500/15 text-[var(--status-success)]"
      : stage === "error"
        ? "bg-red-500/15 text-[var(--status-danger)]"
        : variant === "geo"
          ? "bg-emerald-500/12 text-[var(--status-success)]"
          : variant === "aether"
            ? "bg-violet-500/15 text-violet-400"
            : "bg-cyan-500/12 text-[var(--brand-primary)]";

  const maxSpeed = Math.max(1024, ...speedHistory);
  const speedPath =
    speedHistory.length >= 2
      ? speedHistory
          .map((bps, idx) => {
            const x = (idx / (speedHistory.length - 1)) * 220;
            const y = 32 - (bps / maxSpeed) * 28;
            return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(" ")
      : "";
  const strokeColor =
    variant === "geo"
      ? "var(--status-success)"
      : variant === "aether"
        ? "#a78bfa"
        : "var(--brand-primary)";

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      role="status"
      aria-live="polite"
      className="space-y-2.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span
            className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${stageBadgeClass}`}
          >
            {stage}
          </span>
          <span className="truncate font-medium text-[var(--text-primary)]">
            {progress?.message || t("core.preparingDownload")}
          </span>
        </div>
        <span className="shrink-0 tabular-nums text-sm font-bold text-[var(--text-primary)]">
          {indeterminate ? "..." : `${pct.toFixed(1)}%`}
        </span>
      </div>

      <progress
        aria-label={
          variant === "geo"
            ? "GeoIP and GeoSite download progress"
            : variant === "aether"
              ? "Aether core download progress"
              : "Xray-core download progress"
        }
        value={indeterminate ? undefined : pct}
        max={100}
        className={`c2ray-progress ${variant === "geo" ? "c2ray-progress-geo" : ""}`}
      />

      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)]">
        <span className="tabular-nums">
          {progress?.filename ? (
            <>
              <span className="font-mono text-[var(--text-primary)]">
                {progress.filename}
              </span>
              {progress.file_count > 1 && (
                <span>
                  {" "}
                  ({progress.file_index}/{progress.file_count})
                </span>
              )}
              {progress.downloaded_bytes > 0 && (
                <span>
                  {" "}
                  · {formatBytes(progress.downloaded_bytes)}
                  {progress.total_bytes > 0
                    ? ` / ${formatBytes(progress.total_bytes)}`
                    : ""}
                </span>
              )}
            </>
          ) : (
            t("core.connecting")
          )}
        </span>
        <span className="tabular-nums font-semibold text-[var(--brand-primary)]">
          {progress && progress.speed_bps > 0 && stage === "downloading"
            ? formatBytesPerSec(progress.speed_bps)
            : stage === "done"
              ? t("core.complete100")
              : ""}
        </span>
      </div>

      {speedHistory.length >= 2 && (
        <div className="pt-0.5">
          <svg
            viewBox="0 0 220 36"
            className="h-9 w-full overflow-visible"
            aria-hidden="true"
          >
            <line
              x1="0"
              y1="32"
              x2="220"
              y2="32"
              stroke="var(--border-subtle)"
              strokeWidth="1"
            />
            <path
              d={speedPath}
              fill="none"
              stroke={strokeColor}
              strokeWidth="2"
              strokeLinecap="round"
            />
          </svg>
        </div>
      )}
    </motion.div>
  );
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function CorePage({
  coreStatus,
  aetherStatus,
  geoStatus,
  geoSource,
  trafficHistory,
  coreProgress,
  coreSpeedHistory,
  aetherProgress,
  aetherSpeedHistory,
  geoProgress,
  geoSpeedHistory,
  onRefreshStatus,
}: CorePageProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const [releases, setReleases] = useState<ReleaseInfo[]>([]);
  const [daily, setDaily] = useState<DailyTraffic[]>([]);
  const [selectedVer, setSelectedVer] = useState("latest");
  const [useProxy, setUseProxy] = useState(false);
  const [mirrorURL, setMirrorURL] = useState("");
  const [loadingReleases, setLoadingReleases] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [updatingGeo, setUpdatingGeo] = useState(false);
  const [busyAction, setBusyAction] = useState(false);

  // Aether core updater & WARP identity manager state
  const [aetherReleases, setAetherReleases] = useState<ReleaseInfo[]>([]);
  const [aetherVer, setAetherVer] = useState("latest");
  const [loadingAetherReleases, setLoadingAetherReleases] = useState(false);
  const [installingAether, setInstallingAether] = useState(false);
  const [stoppingAether, setStoppingAether] = useState(false);
  const [aetherKeys, setAetherKeys] = useState<AetherKeyStatus[]>([]);
  const [regKind, setRegKind] = useState("all");
  const [regUseProxy, setRegUseProxy] = useState(false);
  const [regAPIAddr, setRegAPIAddr] = useState("");
  const [regAPISNI, setRegAPISNI] = useState("");
  const [regAPIHost, setRegAPIHost] = useState("");
  const [regFingerprint, setRegFingerprint] = useState("chrome");
  const [regFragment, setRegFragment] = useState(false);
  const [regFragSize, setRegFragSize] = useState("");
  const [regFragDelay, setRegFragDelay] = useState("");
  const [regECH, setRegECH] = useState(false);
  const [regECHDNS, setRegECHDNS] = useState("");
  const [regECHDomain, setRegECHDomain] = useState("");
  const [registeringKeys, setRegisteringKeys] = useState(false);

  async function fetchAetherReleases(proxyFlag = useProxy) {
    setLoadingAetherReleases(true);
    try {
      const res = await api.getAetherReleases(proxyFlag);
      setAetherReleases(res.releases || []);
      if (res.releases?.length) {
        setAetherVer(res.releases[0].tag_name);
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setLoadingAetherReleases(false);
    }
  }

  async function fetchAetherKeys() {
    try {
      const res = await api.listAetherKeys();
      setAetherKeys(res.keys || []);
    } catch {
      // ignore
    }
  }

  async function fetchReleases(proxyFlag = useProxy) {
    setLoadingReleases(true);
    try {
      const res = await api.getCoreReleases(proxyFlag);
      setReleases(res.releases || []);
      if (res.releases?.length) {
        setSelectedVer(res.releases[0].tag_name);
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setLoadingReleases(false);
    }
  }

  useEffect(() => {
    void fetchReleases(false);
    void fetchAetherReleases(false);
    void fetchAetherKeys();
    void api
      .getDailyTraffic(14)
      .then((res) => setDaily((res.days || []).slice().reverse()))
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleInstallAether() {
    setInstallingAether(true);
    try {
      const res = await api.installAether({
        version: aetherVer,
        use_proxy: useProxy,
        mirror_url: mirrorURL.trim(),
      });
      pushToast(
        t("core.toastInstalledAether", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingAether(false);
    }
  }

  async function handleUploadAether(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setInstallingAether(true);
    try {
      const res = await api.uploadAether(file);
      pushToast(
        t("core.toastUploadedAether", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingAether(false);
    }
  }

  async function handleStopAether() {
    setStoppingAether(true);
    try {
      await api.stopAether();
      pushToast(t("core.toastStoppedAether"), "info");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setStoppingAether(false);
    }
  }

  async function handleRegisterKeys(e: FormEvent) {
    e.preventDefault();
    setRegisteringKeys(true);
    try {
      const res = await api.registerAetherKeys({
        kind: regKind,
        use_proxy: regUseProxy,
        api_address: regAPIAddr.trim() || undefined,
        api_sni: regAPISNI.trim() || undefined,
        api_host: regAPIHost.trim() || undefined,
        fingerprint: regFingerprint || undefined,
        fragment: regFragment || undefined,
        fragment_size: regFragSize.trim() || undefined,
        fragment_delay: regFragDelay.trim() || undefined,
        ech: regECH || undefined,
        ech_dns: regECHDNS.trim() || undefined,
        ech_domain: regECHDomain.trim() || undefined,
      });
      setAetherKeys(res.keys || []);
      pushToast(t("core.toastKeysRegistered"), "success");
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setRegisteringKeys(false);
    }
  }

  async function handleDeleteKey(file: string) {
    try {
      const res = await api.deleteAetherKey(file);
      setAetherKeys(res.keys || []);
      pushToast(t("core.toastDeletedKey", { file }), "info");
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handlePower(action: "start" | "stop" | "restart") {
    setBusyAction(true);
    try {
      if (action === "start") await api.startCore();
      if (action === "stop") await api.stopCore();
      if (action === "restart") await api.restartCore();
      pushToast(t("core.toastPowerAction", { action }), "success");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setBusyAction(false);
    }
  }

  async function handleInstall() {
    setInstalling(true);
    try {
      const res = await api.installCore({
        version: selectedVer,
        use_proxy: useProxy,
        mirror_url: mirrorURL.trim(),
      });
      pushToast(
        t("core.toastInstalledXray", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstalling(false);
    }
  }

  async function handleUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setInstalling(true);
    try {
      const res = await api.uploadCore(file);
      pushToast(
        t("core.toastUploadedXray", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstalling(false);
    }
  }

  async function handleGeoUpdate() {
    setUpdatingGeo(true);
    try {
      await api.updateGeo({
        use_proxy: useProxy,
        mirror_url: mirrorURL.trim(),
      });
      pushToast(t("core.toastGeoUpdated"), "success");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setUpdatingGeo(false);
    }
  }

  // Build SVG sparkline points
  const samples = trafficHistory.slice(-40);
  const maxBps = Math.max(
    1024,
    ...samples.map((s) => Math.max(s.uplink_bps, s.downlink_bps)),
  );
  const sparkPath = (getter: (s: TrafficSample) => number) => {
    if (samples.length < 2) return "";
    return samples
      .map((s, idx) => {
        const x = (idx / (samples.length - 1)) * 300;
        const y = 70 - (getter(s) / maxBps) * 62;
        return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  };

  const maxDaily = Math.max(
    1,
    ...daily.map((d) => d.uplink_bytes + d.downlink_bytes),
  );

  return (
    <div className="space-y-5">
      {/* Live Runtime Card */}
      <motion.section
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        className="glass-elevated rounded-3xl p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div
              className={`flex h-12 w-12 items-center justify-center rounded-2xl ring-1 ${
                coreStatus?.running
                  ? "bg-emerald-500/15 text-[var(--status-success)] ring-emerald-500/30"
                  : "bg-cyan-500/12 text-[var(--brand-primary)] ring-cyan-500/25"
              }`}
            >
              <Cpu className="h-6 w-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
                  {t("core.xrayTitle")}
                </h1>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                    coreStatus?.running
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-[var(--bg-muted)] text-[var(--text-secondary)]"
                  }`}
                >
                  {coreStatus?.running ? t("common.running") : t("common.stopped")}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                {coreStatus?.installed ? (
                  <>
                    {t("core.installedVer", { version: coreStatus.version })}
                    {coreStatus.pid ? (
                      <>
                        {" "}
                        · <bdi dir="ltr">PID {coreStatus.pid}</bdi>
                      </>
                    ) : null}
                    {coreStatus.active_remark ? (
                      <>
                        {" "}
                        · {t("core.activePrefix")}{" "}
                        <FlagText text={coreStatus.active_remark} />
                      </>
                    ) : null}
                  </>
                ) : (
                  t("core.noXrayBinary")
                )}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {!coreStatus?.running ? (
              <button
                type="button"
                disabled={busyAction || !coreStatus?.installed}
                onClick={() => void handlePower("start")}
                className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-500 px-4 py-2 text-xs font-semibold text-white shadow-md disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {t("core.startCore")}
              </button>
            ) : (
              <>
                <button
                  type="button"
                  disabled={busyAction}
                  onClick={() => void handlePower("restart")}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-cyan-500/40"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  {t("core.restart")}
                </button>
                <button
                  type="button"
                  disabled={busyAction}
                  onClick={() => void handlePower("stop")}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-red-500/15 px-3.5 py-2 text-xs font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 hover:bg-red-500/25"
                >
                  <Square className="h-3.5 w-3.5" />
                  {t("core.stop")}
                </button>
              </>
            )}
          </div>
        </div>

        <div className="mt-5 grid gap-3 sm:grid-cols-4">
          <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">
              {t("core.liveUpload")}
            </div>
            <div className="mt-1 tabular-nums text-lg font-bold text-[var(--brand-primary)]">
              {formatBytesPerSec(coreStatus?.traffic.uplink_bps ?? 0)}
            </div>
          </div>
          <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">
              {t("core.liveDownload")}
            </div>
            <div className="mt-1 tabular-nums text-lg font-bold text-[var(--status-success)]">
              {formatBytesPerSec(coreStatus?.traffic.downlink_bps ?? 0)}
            </div>
          </div>
          <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">
              {t("core.sessionUploaded")}
            </div>
            <div className="mt-1 tabular-nums text-lg font-bold text-[var(--text-primary)]">
              {formatBytes(coreStatus?.traffic.total_uplink ?? 0)}
            </div>
          </div>
          <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">
              {t("core.sessionDownloaded")}
            </div>
            <div className="mt-1 tabular-nums text-lg font-bold text-[var(--text-primary)]">
              {formatBytes(coreStatus?.traffic.total_downlink ?? 0)}
            </div>
          </div>
        </div>

        {/* Live Sparkline & Daily History */}
        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4">
            <div className="mb-2 flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                <Activity className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
                {t("core.liveThroughput")}
              </span>
              <span className="text-[11px] text-[var(--text-muted)]">
                {t("core.throughputLegend")}
              </span>
            </div>
            <svg viewBox="0 0 300 76" className="h-20 w-full overflow-visible">
              <line
                x1="0"
                y1="70"
                x2="300"
                y2="70"
                stroke="var(--border-subtle)"
                strokeWidth="1"
              />
              {samples.length >= 2 && (
                <>
                  <path
                    d={sparkPath((s) => s.downlink_bps)}
                    fill="none"
                    stroke="var(--status-success)"
                    strokeWidth="2"
                    strokeLinecap="round"
                  />
                  <path
                    d={sparkPath((s) => s.uplink_bps)}
                    fill="none"
                    stroke="var(--brand-primary)"
                    strokeWidth="2"
                    strokeLinecap="round"
                  />
                </>
              )}
            </svg>
          </div>

          <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4">
            <div className="mb-2 flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                <BarChart3 className="h-3.5 w-3.5 text-[var(--brand-secondary)]" />
                {t("core.dailyTraffic")}
              </span>
            </div>
            {daily.length === 0 ? (
              <div className="flex h-20 items-center justify-center text-xs text-[var(--text-muted)]">
                {t("core.noDailyTraffic")}
              </div>
            ) : (
              <div className="flex h-20 items-end gap-1.5 pt-2">
                {daily.map((d) => {
                  const total = d.uplink_bytes + d.downlink_bytes;
                  const hPct = Math.max(8, Math.round((total / maxDaily) * 100));
                  return (
                    <div
                      key={d.day}
                      title={`${d.day}: ${formatBytes(total)}`}
                      className="flex flex-1 flex-col items-center gap-1"
                    >
                      <div
                        className="w-full rounded-t-md bg-gradient-to-t from-cyan-500/70 to-indigo-500/80"
                        style={{ height: `${hPct}%` }}
                      />
                      <span className="text-[9px] tabular-nums text-[var(--text-muted)]">
                        {d.day.slice(8)}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {coreStatus?.last_error && (
          <div className="mt-4 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-[var(--status-danger)]">
            {coreStatus.last_error}
          </div>
        )}
      </motion.section>

      <div className="grid gap-5 lg:grid-cols-2">
        {/* Core Updater */}
        <section className="glass-surface space-y-4 rounded-3xl p-6">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-[var(--text-primary)]">
                {t("core.updateInstallXray")}
              </h2>
              <p className="text-xs text-[var(--text-secondary)]">
                {t("core.xrayReleaseDesc")}
              </p>
            </div>
            <button
              type="button"
              disabled={loadingReleases}
              onClick={() => void fetchReleases(useProxy)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loadingReleases ? "animate-spin" : ""}`}
              />
              {t("common.refresh")}
            </button>
          </div>

          <div className="space-y-3">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("core.releaseVersion")}
              <select
                value={selectedVer}
                onChange={(e) => setSelectedVer(e.target.value)}
                className="c2ray-input mt-1.5"
              >
                <option value="latest">{t("core.latestStable")}</option>
                {releases.map((r) => (
                  <option key={r.tag_name} value={r.tag_name}>
                    {r.tag_name} {r.prerelease ? t("core.prerelease") : ""} —{" "}
                    {formatBytes(r.asset_size)}
                  </option>
                ))}
              </select>
            </label>

            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("core.mirrorPrefix")}
              <input
                type="url"
                value={mirrorURL}
                onChange={(e) => setMirrorURL(e.target.value)}
                placeholder="e.g. https://ghproxy.net/"
                className="c2ray-input mt-1.5"
              />
            </label>

            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={useProxy}
                onChange={(e) => setUseProxy(e.target.checked)}
              />
              <span>{t("core.routeViaProxy")}</span>
            </label>
          </div>

          <DownloadProgressPanel
            progress={coreProgress}
            speedHistory={coreSpeedHistory}
            active={installing}
            variant="core"
          />

          <div className="flex flex-wrap gap-2.5 pt-1">
            <button
              type="button"
              disabled={installing}
              onClick={() => void handleInstall()}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 py-2 text-xs font-semibold text-white shadow-md disabled:opacity-60"
            >
              <ArrowDownToLine className="h-4 w-4" />
              {installing ? t("core.installing") : t("core.downloadInstall")}
            </button>

            <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-cyan-500/40">
              <Upload className="h-4 w-4 text-[var(--brand-primary)]" />
              <span>{t("core.uploadZip")}</span>
              <input
                type="file"
                accept=".zip,.exe,application/zip,application/octet-stream"
                onChange={handleUpload}
                className="sr-only"
              />
            </label>
          </div>
        </section>

        {/* Geo Assets Panel */}
        <section className="glass-surface space-y-4 rounded-3xl p-6">
          <div className="flex items-center gap-2.5">
            <Globe2 className="h-5 w-5 text-[var(--status-success)]" />
            <div>
              <h2 className="text-base font-semibold text-[var(--text-primary)]">
                {t("core.geoTitle")}
              </h2>
              <p className="text-xs text-[var(--text-secondary)]">
                {t("core.sourceLabel")}{" "}
                <bdi dir="ltr" className="font-medium">
                  {geoSource}
                </bdi>
              </p>
            </div>
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center justify-between rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-4 py-3 text-xs">
              <div>
                <div className="font-semibold text-[var(--text-primary)]">
                  geoip.dat
                </div>
                <div className="text-[var(--text-muted)]">
                  {geoStatus?.geoip.exists
                    ? t("core.updatedAt", {
                        date: geoStatus.geoip.updated_at
                          ? new Date(geoStatus.geoip.updated_at).toLocaleString()
                          : "",
                      })
                    : t("core.notDownloaded")}
                </div>
              </div>
              <span className="tabular-nums font-semibold text-[var(--text-primary)]">
                {geoStatus?.geoip.exists
                  ? formatBytes(geoStatus.geoip.size)
                  : t("common.missing")}
              </span>
            </div>

            <div className="flex items-center justify-between rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-4 py-3 text-xs">
              <div>
                <div className="font-semibold text-[var(--text-primary)]">
                  geosite.dat
                </div>
                <div className="text-[var(--text-muted)]">
                  {geoStatus?.geosite.exists
                    ? t("core.updatedAt", {
                        date: geoStatus.geosite.updated_at
                          ? new Date(geoStatus.geosite.updated_at).toLocaleString()
                          : "",
                      })
                    : t("core.notDownloaded")}
                </div>
              </div>
              <span className="tabular-nums font-semibold text-[var(--text-primary)]">
                {geoStatus?.geosite.exists
                  ? formatBytes(geoStatus.geosite.size)
                  : t("common.missing")}
              </span>
            </div>
          </div>

          <DownloadProgressPanel
            progress={geoProgress}
            speedHistory={geoSpeedHistory}
            active={updatingGeo}
            variant="geo"
          />

          <button
            type="button"
            disabled={updatingGeo}
            onClick={() => void handleGeoUpdate()}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-500 px-4 py-2 text-xs font-semibold text-white shadow-md disabled:opacity-60"
          >
            <RefreshCw className={`h-4 w-4 ${updatingGeo ? "animate-spin" : ""}`} />
            {updatingGeo ? t("core.updatingGeo") : t("core.updateGeo")}
          </button>
        </section>
      </div>

      {/* Aether Companion Core (WARP / MASQUE) Runtime + Updater + WARP Identities */}
      <motion.section
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        className="glass-elevated space-y-5 rounded-3xl p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div
              className={`flex h-12 w-12 items-center justify-center rounded-2xl ring-1 ${
                aetherStatus?.running
                  ? "bg-violet-500/18 text-violet-400 ring-violet-500/35"
                  : "bg-indigo-500/12 text-[var(--brand-secondary)] ring-indigo-500/25"
              }`}
            >
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
                  {t("core.aetherTitle")}
                </h2>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                    aetherStatus?.running
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-[var(--bg-muted)] text-[var(--text-secondary)]"
                  }`}
                >
                  {aetherStatus?.running
                    ? aetherStatus.stage || t("common.running")
                    : t("common.idle")}
                </span>
                {aetherStatus?.running && aetherStatus.protocol && (
                  <span className="rounded-full bg-violet-500/15 px-2.5 py-0.5 text-[11px] font-bold uppercase text-violet-400">
                    {aetherStatus.protocol}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                {aetherStatus?.installed ? (
                  <>
                    {t("core.installedVer", { version: aetherStatus.version })}
                    {aetherStatus.running
                      ? ` · PID ${aetherStatus.pid} · Local SOCKS 127.0.0.1:${aetherStatus.listen_port || 1819}`
                      : t("core.aetherReady")}
                  </>
                ) : (
                  t("core.aetherNotInstalled")
                )}
              </p>
            </div>
          </div>

          {aetherStatus?.running && (
            <button
              type="button"
              disabled={stoppingAether}
              onClick={() => void handleStopAether()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-red-500/15 px-3.5 py-2 text-xs font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 hover:bg-red-500/25 disabled:opacity-50"
            >
              <Square className="h-3.5 w-3.5" />
              {stoppingAether ? t("core.stopping") : t("core.stopAether")}
            </button>
          )}
        </div>

        {aetherStatus?.running && (
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
              <div className="text-[11px] font-medium text-[var(--text-muted)]">
                {t("core.activeProfile")}
              </div>
              <div className="mt-1 truncate font-semibold text-[var(--text-primary)]">
                {aetherStatus.active_remark ? (
                  <FlagText text={aetherStatus.active_remark} />
                ) : (
                  "—"
                )}
              </div>
            </div>
            <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
              <div className="text-[11px] font-medium text-[var(--text-muted)]">
                {t("core.resolvedEndpoint")}
              </div>
              <div className="mt-1 truncate font-mono font-semibold text-[var(--text-primary)]">
                {aetherStatus.endpoint || t("core.autoScanning")}
                {aetherStatus.inner_endpoint
                  ? ` → ${aetherStatus.inner_endpoint}`
                  : ""}
              </div>
            </div>
            <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
              <div className="text-[11px] font-medium text-[var(--text-muted)]">
                {t("core.exitLocation")}
              </div>
              <div className="mt-1 inline-flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                {aetherStatus.exit_country ? (
                  <>
                    <CountryFlag code={aetherStatus.exit_country} />
                    <span>{aetherStatus.exit_country}</span>
                  </>
                ) : (
                  <span className="text-[var(--text-muted)]">{t("common.auto")}</span>
                )}
              </div>
            </div>
          </div>
        )}

        {aetherStatus?.last_error && (
          <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-[var(--status-danger)]">
            {aetherStatus.last_error}
          </div>
        )}

        <div className="grid gap-5 lg:grid-cols-2">
          {/* Aether Binary Updater */}
          <div className="space-y-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/60 p-5">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  {t("core.updateInstallAether")}
                </h3>
                <p className="text-xs text-[var(--text-secondary)]">
                  {t("core.aetherReleaseDesc")}
                </p>
              </div>
              <button
                type="button"
                disabled={loadingAetherReleases}
                onClick={() => void fetchAetherReleases(useProxy)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loadingAetherReleases ? "animate-spin" : ""}`}
                />
                {t("common.refresh")}
              </button>
            </div>

            <div className="space-y-3">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("core.aetherReleaseVersion")}
                <select
                  value={aetherVer}
                  onChange={(e) => setAetherVer(e.target.value)}
                  className="c2ray-input mt-1.5"
                >
                  <option value="latest">{t("core.latestStable")}</option>
                  {aetherReleases.map((r) => (
                    <option key={r.tag_name} value={r.tag_name}>
                      {r.tag_name} {r.prerelease ? t("core.prerelease") : ""} —{" "}
                      {formatBytes(r.asset_size)}
                    </option>
                  ))}
                </select>
              </label>

              <p className="text-[11px] text-[var(--text-muted)]">
                {t("core.aetherReuseMirror")}
              </p>
            </div>

            <DownloadProgressPanel
              progress={aetherProgress}
              speedHistory={aetherSpeedHistory}
              active={installingAether}
              variant="aether"
            />

            <div className="flex flex-wrap gap-2.5 pt-1">
              <button
                type="button"
                disabled={installingAether}
                onClick={() => void handleInstallAether()}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-violet-500 to-indigo-500 px-4 py-2 text-xs font-semibold text-white shadow-md disabled:opacity-60"
              >
                <ArrowDownToLine className="h-4 w-4" />
                {installingAether
                  ? t("core.installing")
                  : t("core.downloadInstallAether")}
              </button>

              <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-violet-500/40">
                <Upload className="h-4 w-4 text-violet-400" />
                <span>{t("core.uploadAether")}</span>
                <input
                  type="file"
                  accept=".zip,.gz,.tgz,.exe,application/zip,application/gzip,application/octet-stream"
                  onChange={handleUploadAether}
                  className="sr-only"
                />
              </label>
            </div>
          </div>

          {/* Persistent WARP Keys & Identities Manager */}
          <div className="space-y-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/60 p-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-violet-400" />
                <div>
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    {t("core.warpKeysTitle")}
                  </h3>
                  <p className="text-xs text-[var(--text-secondary)]">
                    {t("core.warpKeysDesc")}{" "}
                    <code className="font-mono">data/aether/</code>
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void fetchAetherKeys()}
                className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <RefreshCw className="h-3 w-3" />
                {t("common.refresh")}
              </button>
            </div>

            <div className="space-y-2">
              {aetherKeys.map((k) => (
                <div
                  key={k.file}
                  className="flex items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-[var(--text-primary)]">
                        {k.label}
                      </span>
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                          k.exists
                            ? "bg-emerald-500/15 text-[var(--status-success)]"
                            : "bg-slate-500/15 text-[var(--text-muted)]"
                        }`}
                      >
                        {k.exists ? t("common.ready") : t("common.missing")}
                      </span>
                    </div>
                    <div className="truncate font-mono text-[11px] text-[var(--text-muted)]">
                      {k.exists
                        ? `${k.device_id ? `id:${k.device_id.slice(0, 12)}… ` : ""}${k.ipv4 || ""}${k.ipv6 ? ` · ${k.ipv6}` : ""}`
                        : k.file}
                    </div>
                  </div>
                  {k.exists && (
                    <button
                      type="button"
                      onClick={() => void handleDeleteKey(k.file)}
                      aria-label={`Delete ${k.label}`}
                      title={`${t("common.delete")} ${k.file}`}
                      className="shrink-0 rounded-lg border border-red-500/20 bg-red-500/10 p-1.5 text-[var(--status-danger)] hover:bg-red-500/20"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>

            <form
              onSubmit={handleRegisterKeys}
              className="space-y-3 border-t border-[var(--border-subtle)] pt-3"
            >
              <div className="grid gap-2.5 sm:grid-cols-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("core.regScope")}
                  <select
                    value={regKind}
                    onChange={(e) => setRegKind(e.target.value)}
                    className="c2ray-input mt-1 text-xs"
                  >
                    <option value="all">{t("core.regAll")}</option>
                    <option value="masque">{t("core.regMasque")}</option>
                    <option value="wg">{t("core.regWg")}</option>
                    <option value="gool">{t("core.regGool")}</option>
                    <option value="gool-classic">{t("core.regGoolClassic")}</option>
                    <option value="mim">{t("core.regMim")}</option>
                  </select>
                </label>

                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("core.tlsFingerprint")}
                  <select
                    value={regFingerprint}
                    onChange={(e) => setRegFingerprint(e.target.value)}
                    className="c2ray-input mt-1 text-xs"
                  >
                    <option value="chrome">Chrome</option>
                    <option value="chrome-120">Chrome 120</option>
                    <option value="firefox">Firefox</option>
                    <option value="semi-python">Semi-Python</option>
                    <option value="go">Go</option>
                  </select>
                </label>
              </div>

              <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={regUseProxy}
                  onChange={(e) => setRegUseProxy(e.target.checked)}
                />
                <span>{t("core.routeWarpProxy")}</span>
              </label>

              <details className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 p-3 text-xs">
                <summary className="cursor-pointer font-medium text-[var(--text-secondary)]">
                  {t("core.advancedWarpOptions")}
                </summary>
                <div className="mt-3 space-y-2.5">
                  <div className="grid gap-2 sm:grid-cols-3">
                    <label className="block text-[11px] text-[var(--text-secondary)]">
                      {t("core.apiAddress")}
                      <input
                        type="text"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={regAPIAddr}
                        onChange={(e) => setRegAPIAddr(e.target.value)}
                        placeholder="162.159.192.1:443"
                        className="c2ray-input mt-1 py-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-[11px] text-[var(--text-secondary)]">
                      {t("core.apiSni")}
                      <input
                        type="text"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={regAPISNI}
                        onChange={(e) => setRegAPISNI(e.target.value)}
                        placeholder="api.cloudflareclient.com"
                        className="c2ray-input mt-1 py-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-[11px] text-[var(--text-secondary)]">
                      {t("core.apiHost")}
                      <input
                        type="text"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={regAPIHost}
                        onChange={(e) => setRegAPIHost(e.target.value)}
                        placeholder="api.cloudflareclient.com"
                        className="c2ray-input mt-1 py-1 font-mono text-xs"
                      />
                    </label>
                  </div>
                  <div className="flex flex-wrap items-center gap-4">
                    <label className="inline-flex cursor-pointer items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={regFragment}
                        onChange={(e) => setRegFragment(e.target.checked)}
                      />
                      <span>{t("core.tlsFragment")}</span>
                    </label>
                    <label className="inline-flex cursor-pointer items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={regECH}
                        onChange={(e) => setRegECH(e.target.checked)}
                      />
                      <span>{t("core.echLabel")}</span>
                    </label>
                  </div>
                  {regFragment && (
                    <div className="grid gap-2 sm:grid-cols-2">
                      <input
                        type="text"
                        autoCorrect="off"
                        spellCheck={false}
                        value={regFragSize}
                        onChange={(e) => setRegFragSize(e.target.value)}
                        placeholder={t("core.fragSizePlaceholder")}
                        className="c2ray-input py-1 font-mono text-xs"
                      />
                      <input
                        type="text"
                        autoCorrect="off"
                        spellCheck={false}
                        value={regFragDelay}
                        onChange={(e) => setRegFragDelay(e.target.value)}
                        placeholder={t("core.fragDelayPlaceholder")}
                        className="c2ray-input py-1 font-mono text-xs"
                      />
                    </div>
                  )}
                  {regECH && (
                    <div className="grid gap-2 sm:grid-cols-2">
                      <input
                        type="text"
                        autoCorrect="off"
                        spellCheck={false}
                        value={regECHDNS}
                        onChange={(e) => setRegECHDNS(e.target.value)}
                        placeholder={t("core.echDnsPlaceholder")}
                        className="c2ray-input py-1 font-mono text-xs"
                      />
                      <input
                        type="text"
                        autoCorrect="off"
                        spellCheck={false}
                        value={regECHDomain}
                        onChange={(e) => setRegECHDomain(e.target.value)}
                        placeholder={t("core.echDomainPlaceholder")}
                        className="c2ray-input py-1 font-mono text-xs"
                      />
                    </div>
                  )}
                </div>
              </details>

              <button
                type="submit"
                disabled={registeringKeys || !aetherStatus?.installed}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-violet-500 px-4 py-2 text-xs font-semibold text-white shadow-md disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {registeringKeys
                  ? t("core.registeringKeys")
                  : t("core.registerKeysBtn")}
              </button>
            </form>
          </div>
        </div>
      </motion.section>
    </div>
  );
}
