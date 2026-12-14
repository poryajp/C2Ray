import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  BarChart3,
  Check,
  KeyRound,
  Play,
  Radar,
  RefreshCw,
  RotateCcw,
  SlidersHorizontal,
  Square,
  Trash2,
  Upload,
} from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect, useRef, useState, type ChangeEvent, type FormEvent, type ReactNode } from "react";
import { CoreIcon } from "../components/CoreIcons";
import { FirefoxAccountManager } from "../components/FirefoxAccountManager";
import { CountryFlag, FlagText } from "../components/FlagText";
import { formatBytesPerSec } from "../components/StatusDock";
import { useToast } from "../components/Toast";
import * as api from "../lib/api";
import { CORE_THEME, type CoreAccentId, type CoreId } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type {
  AetherKeyStatus,
  AetherStatus,
  CoreStatus,
  DNSTunnelEngineId,
  DNSTunnelStatus,
  DailyTraffic,
  DownloadProgress,
  FirefoxVPNConnectionTestResult,
  FirefoxVPNStatus,
  GeoStatus,
  HysteriaStatus,
  PsiphonStatus,
  ReleaseInfo,
  TrafficSample,
} from "../lib/types";

interface CorePageProps {
  coreStatus: CoreStatus | null;
  aetherStatus: AetherStatus | null;
  psiphonStatus: PsiphonStatus | null;
  hysteriaStatus: HysteriaStatus | null;
  firefoxvpnStatus: FirefoxVPNStatus | null;
  geoStatus: GeoStatus | null;
  geoSource: string;
  trafficHistory: TrafficSample[];
  coreProgress: DownloadProgress | null;
  coreSpeedHistory: number[];
  aetherProgress: DownloadProgress | null;
  aetherSpeedHistory: number[];
  psiphonProgress: DownloadProgress | null;
  psiphonSpeedHistory: number[];
  hysteriaProgress: DownloadProgress | null;
  hysteriaSpeedHistory: number[];
  dnstunnelStatus: DNSTunnelStatus | null;
  dnstunnelProgress: Record<string, DownloadProgress | null>;
  dnstunnelSpeedHistory: Record<string, number[]>;
  firefoxvpnProgress: DownloadProgress | null;
  firefoxvpnSpeedHistory: number[];
  geoProgress: DownloadProgress | null;
  geoSpeedHistory: number[];
  onRefreshStatus: () => void;
  onFirefoxVPNStatusChange?: (status: FirefoxVPNStatus) => void;
  onOpenDNSScanner: (opts?: { tab?: "pools" | "scanner"; targetProfileId?: number }) => void;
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
  variant: CoreAccentId;
}) {
  const { t } = useI18n();
  if (!progress && !active) return null;

  const theme = CORE_THEME[variant];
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
        : theme.badge;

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

  const ariaLabel =
    variant === "geo"
      ? "GeoIP and GeoSite download progress"
      : variant === "aether"
        ? "Aether core download progress"
        : variant === "hysteria"
          ? "Hysteria 2 core download progress"
          : variant === "firefoxvpn"
            ? "Firefox VPN core download progress"
            : variant === "dnstunnel"
              ? "DNS tunnel engine download progress"
              : variant === "psiphon"
                ? "Psiphon core download progress"
                : "Xray-core download progress";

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
        aria-label={ariaLabel}
        value={indeterminate ? undefined : pct}
        max={100}
        className={`c2ray-progress ${theme.progressClass}`}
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
        <span className={`tabular-nums font-semibold ${theme.iconColor}`}>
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
              stroke={theme.accentHex}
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
  psiphonStatus,
  hysteriaStatus,
  firefoxvpnStatus,
  geoStatus,
  geoSource,
  trafficHistory,
  coreProgress,
  coreSpeedHistory,
  aetherProgress,
  aetherSpeedHistory,
  psiphonProgress,
  psiphonSpeedHistory,
  hysteriaProgress,
  hysteriaSpeedHistory,
  dnstunnelStatus,
  dnstunnelProgress,
  dnstunnelSpeedHistory,
  firefoxvpnProgress,
  firefoxvpnSpeedHistory,
  geoProgress,
  geoSpeedHistory,
  onRefreshStatus,
  onFirefoxVPNStatusChange,
  onOpenDNSScanner,
}: CorePageProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();

  const [selectedCore, setSelectedCore] = useState<CoreId>("xray");
  const [showDownloadOpts, setShowDownloadOpts] = useState(false);

  const [releases, setReleases] = useState<ReleaseInfo[]>([]);
  const [daily, setDaily] = useState<DailyTraffic[]>([]);
  const [xraySource, setXraySource] = useState<"xtls" | "patterniha">(
    coreStatus?.source === "patterniha" ? "patterniha" : "xtls",
  );
  const syncedXraySourceRef = useRef(false);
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
  const [regInsecure, setRegInsecure] = useState(false);
  const [registeringKeys, setRegisteringKeys] = useState(false);

  // Psiphon core updater state
  const [psiphonReleases, setPsiphonReleases] = useState<ReleaseInfo[]>([]);
  const [psiphonVer, setPsiphonVer] = useState("latest");
  const [loadingPsiphonReleases, setLoadingPsiphonReleases] = useState(false);
  const [installingPsiphon, setInstallingPsiphon] = useState(false);
  const [stoppingPsi, setStoppingPsi] = useState(false);

  // Hysteria 2 core updater state
  const [hyReleases, setHyReleases] = useState<ReleaseInfo[]>([]);
  const [hyVer, setHyVer] = useState("latest");
  const [loadingHyReleases, setLoadingHyReleases] = useState(false);
  const [installingHy, setInstallingHy] = useState(false);
  const [stoppingHy, setStoppingHy] = useState(false);

  // DNS Tunnel engines updater state
  const [dnsReleases, setDnsReleases] = useState<Record<string, ReleaseInfo[]>>({});
  const [dnsSelectedVer, setDnsSelectedVer] = useState<Record<string, string>>({
    cottendns: "latest",
    masterdns: "latest",
    stormdns: "latest",
  });
  const [dnsLoadingReleases, setDnsLoadingReleases] = useState<Record<string, boolean>>({});
  const [dnsInstalling, setDnsInstalling] = useState<Record<string, boolean>>({});
  const [stoppingDNS, setStoppingDNS] = useState(false);

  // Firefox VPN core state
  const [ffReleases, setFFReleases] = useState<ReleaseInfo[]>([]);
  const [ffVer, setFFVer] = useState("latest");
  const [loadingFFReleases, setLoadingFFReleases] = useState(false);
  const [installingFF, setInstallingFF] = useState(false);
  const [stoppingFF, setStoppingFF] = useState(false);
  const [testingFF, setTestingFF] = useState(false);
  const [ffConnTest, setFFConnTest] = useState<FirefoxVPNConnectionTestResult | null>(null);

  async function fetchFirefoxVPNReleases(proxyFlag = useProxy) {
    setLoadingFFReleases(true);
    try {
      const res = await api.getFirefoxVPNReleases(proxyFlag);
      setFFReleases(res.releases || []);
      if (res.releases?.length) {
        setFFVer(res.releases[0].tag_name);
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setLoadingFFReleases(false);
    }
  }

  async function handleInstallFirefoxVPN() {
    setInstallingFF(true);
    try {
      const res = await api.installFirefoxVPN({
        version: ffVer,
        use_proxy: useProxy,
        mirror_url: mirrorURL.trim(),
      });
      if (res.firefoxvpn) onFirefoxVPNStatusChange?.(res.firefoxvpn);
      pushToast(
        t("firefoxvpn.toastInstalled", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingFF(false);
    }
  }

  async function handleUploadFirefoxVPN(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setInstallingFF(true);
    try {
      const res = await api.uploadFirefoxVPN(file);
      if (res.firefoxvpn) onFirefoxVPNStatusChange?.(res.firefoxvpn);
      pushToast(
        t("firefoxvpn.toastUploaded", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingFF(false);
    }
  }

  async function handleStopFirefoxVPN() {
    setStoppingFF(true);
    try {
      const res = await api.stopFirefoxVPN();
      if (res.firefoxvpn) onFirefoxVPNStatusChange?.(res.firefoxvpn);
      pushToast(t("firefoxvpn.toastStopped"), "info");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setStoppingFF(false);
    }
  }

  async function handleTestFirefoxVPNConnection() {
    setTestingFF(true);
    try {
      const res = await api.testFirefoxVPNConnection();
      setFFConnTest(res);
      if (res.ok) {
        pushToast(
          t("firefoxvpn.connTestPass", { ms: res.total_ms }),
          "success",
        );
      } else {
        pushToast(res.error || t("firefoxvpn.connTestFailed"), "error");
      }
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setTestingFF(false);
    }
  }

  async function fetchDNSTunnelReleases(engine: DNSTunnelEngineId, proxyFlag = useProxy) {
    setDnsLoadingReleases((prev) => ({ ...prev, [engine]: true }));
    try {
      const res = await api.getDNSTunnelReleases(engine, proxyFlag);
      setDnsReleases((prev) => ({ ...prev, [engine]: res.releases || [] }));
      if (res.releases?.length) {
        setDnsSelectedVer((prev) => ({ ...prev, [engine]: res.releases[0].tag_name }));
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setDnsLoadingReleases((prev) => ({ ...prev, [engine]: false }));
    }
  }

  async function handleInstallDNSTunnel(engine: DNSTunnelEngineId) {
    setDnsInstalling((prev) => ({ ...prev, [engine]: true }));
    try {
      const res = await api.installDNSTunnel({
        engine,
        version: dnsSelectedVer[engine] || "latest",
        use_proxy: useProxy,
        mirror_url: mirrorURL.trim(),
      });
      pushToast(t("core.dnsInstalled", { engine, version: res.core.version }), "success");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setDnsInstalling((prev) => ({ ...prev, [engine]: false }));
    }
  }

  async function handleUploadDNSTunnel(engine: DNSTunnelEngineId, e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setDnsInstalling((prev) => ({ ...prev, [engine]: true }));
    try {
      const res = await api.uploadDNSTunnel(engine, file);
      pushToast(t("core.dnsInstalled", { engine, version: res.core.version }), "success");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setDnsInstalling((prev) => ({ ...prev, [engine]: false }));
    }
  }

  async function handleStopDNSTunnel() {
    setStoppingDNS(true);
    try {
      await api.stopDNSTunnel();
      pushToast(t("core.dnsStopped"), "info");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setStoppingDNS(false);
    }
  }

  async function fetchHysteriaReleases(proxyFlag = useProxy) {
    setLoadingHyReleases(true);
    try {
      const res = await api.getHysteriaReleases(proxyFlag);
      setHyReleases(res.releases || []);
      if (res.releases?.length) {
        setHyVer(res.releases[0].tag_name);
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setLoadingHyReleases(false);
    }
  }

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

  async function fetchPsiphonReleases(proxyFlag = useProxy) {
    setLoadingPsiphonReleases(true);
    try {
      const res = await api.getPsiphonReleases(proxyFlag);
      setPsiphonReleases(res.releases || []);
      if (res.releases?.length) {
        setPsiphonVer(res.releases[0].tag_name);
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setLoadingPsiphonReleases(false);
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

  async function fetchReleases(
    proxyFlag = useProxy,
    source: "xtls" | "patterniha" = xraySource,
  ) {
    setLoadingReleases(true);
    try {
      const res = await api.getCoreReleases(proxyFlag, source);
      setReleases(res.releases || []);
      if (res.releases?.length) {
        setSelectedVer(res.releases[0].tag_name);
      } else {
        setSelectedVer("latest");
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setLoadingReleases(false);
    }
  }

  useEffect(() => {
    if (syncedXraySourceRef.current || !coreStatus?.source) return;
    syncedXraySourceRef.current = true;
    if (coreStatus.source === "patterniha" && xraySource !== "patterniha") {
      setXraySource("patterniha");
      void fetchReleases(useProxy, "patterniha");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [coreStatus?.source]);

  useEffect(() => {
    void fetchReleases(false, xraySource);
    void fetchAetherReleases(false);
    void fetchPsiphonReleases(false);
    void fetchHysteriaReleases(false);
    void fetchFirefoxVPNReleases(false);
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

  async function handleInstallPsiphon() {
    setInstallingPsiphon(true);
    try {
      const res = await api.installPsiphon({
        version: psiphonVer,
        use_proxy: useProxy,
        mirror_url: mirrorURL.trim(),
      });
      pushToast(
        t("core.toastInstalledPsiphon", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingPsiphon(false);
    }
  }

  async function handleUploadPsiphon(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setInstallingPsiphon(true);
    try {
      const res = await api.uploadPsiphon(file);
      pushToast(
        t("core.toastUploadedPsiphon", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingPsiphon(false);
    }
  }

  async function handleStopPsiphon() {
    setStoppingPsi(true);
    try {
      await api.stopPsiphon();
      pushToast(t("core.toastStoppedPsiphon"), "info");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setStoppingPsi(false);
    }
  }

  async function handleInstallHysteria() {
    setInstallingHy(true);
    try {
      const res = await api.installHysteria({
        version: hyVer,
        use_proxy: useProxy,
        mirror_url: mirrorURL.trim(),
      });
      pushToast(
        t("core.toastInstalledHysteria", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingHy(false);
    }
  }

  async function handleUploadHysteria(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setInstallingHy(true);
    try {
      const res = await api.uploadHysteria(file);
      pushToast(
        t("core.toastUploadedHysteria", { version: res.core.version }),
        "success",
      );
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingHy(false);
    }
  }

  async function handleStopHysteria() {
    setStoppingHy(true);
    try {
      await api.stopHysteria();
      pushToast(t("core.toastStoppedHysteria"), "info");
      onRefreshStatus();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setStoppingHy(false);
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
        insecure: regInsecure || undefined,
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
        source: xraySource,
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

  // Derived DNS Tunnel engine availability
  const dnsEngineIds: DNSTunnelEngineId[] = ["soar", "cottendns", "masterdns", "stormdns"];
  const dnsReadyCount = dnsEngineIds.filter(
    (id) => id === "soar" || Boolean(dnstunnelStatus?.engines?.[id]?.installed),
  ).length;
  const anyDnsInstalling = Object.values(dnsInstalling).some(Boolean);
  const activeDnsProgressPct =
    dnsEngineIds
      .map((id) => dnstunnelProgress[id]?.percent)
      .find((pct) => typeof pct === "number") ?? 0;

  const hasDownloadOpts = useProxy || Boolean(mirrorURL.trim());

  interface FleetCardMeta {
    id: CoreId;
    title: string;
    subtitle: string;
    installed: boolean;
    running: boolean;
    statusLabel: string;
    statusTone: "running" | "ready" | "standby" | "warning" | "missing";
    versionText: string;
    contextInfo: ReactNode;
    hasError: boolean;
    isPrimary?: boolean;
    downloading?: boolean;
    downloadPct?: number;
    quickAction?: ReactNode;
  }

  const fleetCards: FleetCardMeta[] = [
    {
      id: "xray",
      title: t("core.xrayTitle"),
      subtitle: t("core.xrayShortDesc"),
      installed: Boolean(coreStatus?.installed),
      running: Boolean(coreStatus?.running),
      statusLabel: coreStatus?.running
        ? t("common.running")
        : coreStatus?.installed
          ? t("common.stopped")
          : t("common.missing"),
      statusTone: coreStatus?.running
        ? "running"
        : coreStatus?.installed
          ? "ready"
          : "missing",
      versionText: coreStatus?.installed ? `v${coreStatus.version}` : t("common.missing"),
      contextInfo: coreStatus?.running ? (
        coreStatus.active_remark ? (
          <span className="inline-flex items-center gap-1 truncate">
            <FlagText text={coreStatus.active_remark} />
          </span>
        ) : (
          <span className="font-mono">PID {coreStatus.pid}</span>
        )
      ) : (
        <span>
          {formatBytesPerSec(coreStatus?.traffic.downlink_bps ?? 0)}
        </span>
      ),
      hasError: Boolean(coreStatus?.last_error),
      isPrimary: true,
      downloading: installing || updatingGeo,
      downloadPct: installing ? coreProgress?.percent : geoProgress?.percent,
      quickAction: !coreStatus?.running ? (
        <button
          type="button"
          disabled={busyAction || !coreStatus?.installed}
          onClick={() => void handlePower("start")}
          className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--status-success)] ring-1 ring-emerald-500/30 transition-colors hover:bg-emerald-500/25 disabled:opacity-45"
        >
          <Play className="h-3 w-3" />
          {t("core.startCore")}
        </button>
      ) : (
        <div className="flex items-center gap-1">
          <button
            type="button"
            disabled={busyAction}
            onClick={() => void handlePower("restart")}
            title={t("core.restart")}
            aria-label={t("core.restart")}
            className="inline-flex items-center justify-center rounded-lg border border-[var(--border-strong)] bg-[var(--bg-muted)] p-1 text-[var(--text-primary)] transition-colors hover:border-cyan-500/40 disabled:opacity-45"
          >
            <RotateCcw className="h-3 w-3" />
          </button>
          <button
            type="button"
            disabled={busyAction}
            onClick={() => void handlePower("stop")}
            className="inline-flex items-center gap-1 rounded-lg bg-red-500/15 px-2 py-1 text-[11px] font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 transition-colors hover:bg-red-500/25 disabled:opacity-45"
          >
            <Square className="h-3 w-3" />
            {t("core.stop")}
          </button>
        </div>
      ),
    },
    {
      id: "aether",
      title: t("core.aetherTitle"),
      subtitle: t("core.aetherShortDesc"),
      installed: Boolean(aetherStatus?.installed),
      running: Boolean(aetherStatus?.running),
      statusLabel: aetherStatus?.running
        ? aetherStatus.stage || t("common.running")
        : aetherStatus?.installed
          ? t("common.ready")
          : t("common.missing"),
      statusTone: aetherStatus?.running
        ? "running"
        : aetherStatus?.installed
          ? "ready"
          : "missing",
      versionText: aetherStatus?.installed ? `v${aetherStatus.version}` : t("common.missing"),
      contextInfo: aetherStatus?.running ? (
        <span className="inline-flex items-center gap-1.5 truncate">
          {aetherStatus.exit_country && <CountryFlag code={aetherStatus.exit_country} />}
          <span className="uppercase">{aetherStatus.protocol || "masque"}</span>
          <span>· :{aetherStatus.listen_port || 1819}</span>
        </span>
      ) : (
        <span className="tabular-nums">
          {aetherKeys.filter((k) => k.exists).length}/{aetherKeys.length || 5} WARP
        </span>
      ),
      hasError: Boolean(aetherStatus?.last_error),
      downloading: installingAether,
      downloadPct: aetherProgress?.percent,
      quickAction: aetherStatus?.running ? (
        <button
          type="button"
          disabled={stoppingAether}
          onClick={() => void handleStopAether()}
          className="inline-flex items-center gap-1 rounded-lg bg-red-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 transition-colors hover:bg-red-500/25 disabled:opacity-45"
        >
          <Square className="h-3 w-3" />
          {stoppingAether ? t("core.stopping") : t("core.stop")}
        </button>
      ) : undefined,
    },
    {
      id: "psiphon",
      title: t("core.psiphonTitle"),
      subtitle: t("core.psiphonShortDesc"),
      installed: Boolean(psiphonStatus?.installed),
      running: Boolean(psiphonStatus?.running),
      statusLabel: psiphonStatus?.running
        ? psiphonStatus.stage || t("common.running")
        : psiphonStatus?.installed
          ? t("common.ready")
          : t("common.missing"),
      statusTone: psiphonStatus?.running
        ? "running"
        : psiphonStatus?.installed
          ? "ready"
          : "missing",
      versionText: psiphonStatus?.installed ? psiphonStatus.version : t("common.missing"),
      contextInfo: psiphonStatus?.running ? (
        <span className="inline-flex items-center gap-1.5 truncate">
          {psiphonStatus.egress_region && <CountryFlag code={psiphonStatus.egress_region} />}
          <span className="uppercase">{psiphonStatus.mode || "bridge"}</span>
          <span>· :{psiphonStatus.listen_port || 1821}</span>
        </span>
      ) : (
        <span>SOCKS5 :1821</span>
      ),
      hasError: Boolean(psiphonStatus?.last_error),
      downloading: installingPsiphon,
      downloadPct: psiphonProgress?.percent,
      quickAction: psiphonStatus?.running ? (
        <button
          type="button"
          disabled={stoppingPsi}
          onClick={() => void handleStopPsiphon()}
          className="inline-flex items-center gap-1 rounded-lg bg-red-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 transition-colors hover:bg-red-500/25 disabled:opacity-45"
        >
          <Square className="h-3 w-3" />
          {stoppingPsi ? t("core.stopping") : t("core.stop")}
        </button>
      ) : undefined,
    },
    {
      id: "hysteria",
      title: t("core.hysteriaTitle"),
      subtitle: t("core.hysteriaShortDesc"),
      installed: Boolean(hysteriaStatus?.installed),
      running: Boolean(hysteriaStatus?.running),
      statusLabel: hysteriaStatus?.running
        ? hysteriaStatus.stage || t("common.running")
        : hysteriaStatus?.installed
          ? t("common.ready")
          : t("common.missing"),
      statusTone: hysteriaStatus?.running
        ? "running"
        : hysteriaStatus?.installed
          ? "ready"
          : "missing",
      versionText: hysteriaStatus?.installed ? `v${hysteriaStatus.version}` : t("common.missing"),
      contextInfo: hysteriaStatus?.running ? (
        <span className="truncate font-mono">
          {hysteriaStatus.mode || "bridge"} · :{hysteriaStatus.listen_port || 1829}
        </span>
      ) : (
        <span>QUIC · UDP</span>
      ),
      hasError: Boolean(hysteriaStatus?.last_error),
      downloading: installingHy,
      downloadPct: hysteriaProgress?.percent,
      quickAction: hysteriaStatus?.running ? (
        <button
          type="button"
          disabled={stoppingHy}
          onClick={() => void handleStopHysteria()}
          className="inline-flex items-center gap-1 rounded-lg bg-red-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 transition-colors hover:bg-red-500/25 disabled:opacity-45"
        >
          <Square className="h-3 w-3" />
          {stoppingHy ? t("core.stopping") : t("core.stop")}
        </button>
      ) : undefined,
    },
    {
      id: "dnstunnel",
      title: t("core.dnsEnginesTitle"),
      subtitle: t("core.dnsShortDesc"),
      installed: dnsReadyCount > 0,
      running: Boolean(dnstunnelStatus?.running),
      statusLabel: dnstunnelStatus?.running
        ? `${dnstunnelStatus.active_engine || "DNS"} · ${dnstunnelStatus.readiness_pct ?? 0}%`
        : t("core.enginesReadyCount", { ready: dnsReadyCount, total: 4 }),
      statusTone: dnstunnelStatus?.running ? "running" : "ready",
      versionText: t("core.enginesReadyCount", { ready: dnsReadyCount, total: 4 }),
      contextInfo: dnstunnelStatus?.running ? (
        <span className="truncate font-mono">
          :{dnstunnelStatus.listen_port || 1839} · {dnstunnelStatus.healthy_paths}/
          {dnstunnelStatus.total_paths}
        </span>
      ) : (
        <span>Soar + 3</span>
      ),
      hasError: Boolean(dnstunnelStatus?.last_error),
      downloading: anyDnsInstalling,
      downloadPct: activeDnsProgressPct,
      quickAction: dnstunnelStatus?.running ? (
        <button
          type="button"
          disabled={stoppingDNS}
          onClick={() => void handleStopDNSTunnel()}
          className="inline-flex items-center gap-1 rounded-lg bg-red-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 transition-colors hover:bg-red-500/25 disabled:opacity-45"
        >
          <Square className="h-3 w-3" />
          {t("core.stop")}
        </button>
      ) : undefined,
    },
    {
      id: "firefoxvpn",
      title: t("firefoxvpn.coreTitle"),
      subtitle: t("core.firefoxvpnShortDesc"),
      installed: Boolean(firefoxvpnStatus?.installed),
      running: Boolean(firefoxvpnStatus?.running && !firefoxvpnStatus?.daemon_only),
      statusLabel: firefoxvpnStatus?.running
        ? firefoxvpnStatus.daemon_only
          ? t("firefoxvpn.phaseDaemonStandby")
          : firefoxvpnStatus.sleeping
            ? t("firefoxvpn.phaseSleeping")
            : firefoxvpnStatus.phase || t("common.running")
        : firefoxvpnStatus?.installed
          ? t("common.ready")
          : t("common.missing"),
      statusTone: firefoxvpnStatus?.running
        ? firefoxvpnStatus.phase === "error"
          ? "warning"
          : firefoxvpnStatus.daemon_only
            ? "standby"
            : firefoxvpnStatus.sleeping || firefoxvpnStatus.phase === "idle"
              ? "warning"
              : "running"
        : firefoxvpnStatus?.installed
          ? "ready"
          : "missing",
      versionText: firefoxvpnStatus?.installed
        ? `v${firefoxvpnStatus.version || "unknown"}`
        : t("common.missing"),
      contextInfo: firefoxvpnStatus?.running ? (
        <span className="inline-flex items-center gap-1.5 truncate">
          {firefoxvpnStatus.country_code && (
            <CountryFlag code={firefoxvpnStatus.country_code} />
          )}
          <span className="truncate">
            {firefoxvpnStatus.country_name ||
              firefoxvpnStatus.selection_name ||
              `:${firefoxvpnStatus.listen_port || 1849}`}
          </span>
        </span>
      ) : firefoxvpnStatus?.installed ? (
        <span className="tabular-nums">
          {firefoxvpnStatus.accounts_ready}/{firefoxvpnStatus.accounts_total}{" "}
          {t("firefoxvpn.accountsReadyShort")}
        </span>
      ) : (
        <span>Mozilla VPN</span>
      ),
      hasError: Boolean(firefoxvpnStatus?.last_error),
      downloading: installingFF,
      downloadPct: firefoxvpnProgress?.percent,
      quickAction: firefoxvpnStatus?.running ? (
        <button
          type="button"
          disabled={stoppingFF}
          onClick={() => void handleStopFirefoxVPN()}
          className="inline-flex items-center gap-1 rounded-lg bg-red-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 transition-colors hover:bg-red-500/25 disabled:opacity-45"
        >
          <Square className="h-3 w-3" />
          {stoppingFF ? t("core.stopping") : t("core.stop")}
        </button>
      ) : undefined,
    },
  ];

  const installedCount = fleetCards.filter((c) => c.installed).length;
  const activeCount = fleetCards.filter((c) => c.running).length;
  const activeTheme = CORE_THEME[selectedCore];

  function fleetStatusPillClass(tone: FleetCardMeta["statusTone"], coreThemeBadge: string): string {
    switch (tone) {
      case "running":
        return "bg-emerald-500/15 text-[var(--status-success)] ring-1 ring-emerald-500/25";
      case "warning":
        return "bg-amber-500/18 text-amber-800 ring-1 ring-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";
      case "standby":
        return coreThemeBadge;
      case "ready":
        return "bg-[var(--bg-muted)] text-[var(--text-secondary)] ring-1 ring-[var(--border-subtle)]";
      case "missing":
        return "bg-slate-500/12 text-[var(--text-muted)] ring-1 ring-[var(--border-subtle)]";
    }
  }

  return (
    <div className="space-y-5">
      {/* Layer 1: Compact Hub Header & Shared Download Settings */}
      <section className="glass-surface rounded-3xl p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-lg font-bold tracking-tight text-[var(--text-primary)] sm:text-xl">
                {t("core.hubTitle")}
              </h1>
              <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-0.5 text-[11px] font-semibold tabular-nums text-[var(--text-secondary)]">
                {t("core.fleetInstalled", { installed: installedCount, total: fleetCards.length })}
              </span>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold tabular-nums ${
                  activeCount > 0
                    ? "bg-emerald-500/15 text-[var(--status-success)] ring-1 ring-emerald-500/25"
                    : "bg-[var(--bg-muted)] text-[var(--text-muted)]"
                }`}
              >
                {t("core.fleetActive", { active: activeCount })}
              </span>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">{t("core.hubSubtitle")}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              aria-expanded={showDownloadOpts}
              onClick={() => setShowDownloadOpts((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-semibold transition-colors ${
                showDownloadOpts || hasDownloadOpts
                  ? "border-cyan-500/45 bg-cyan-500/12 text-[var(--brand-primary)]"
                  : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span>{t("core.downloadOptions")}</span>
              {hasDownloadOpts && (
                <span className="h-1.5 w-1.5 rounded-full bg-cyan-500" aria-hidden="true" />
              )}
            </button>

            <button
              type="button"
              onClick={onRefreshStatus}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 text-xs font-semibold text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t("common.refresh")}</span>
            </button>
          </div>
        </div>

        {showDownloadOpts && (
          <div className="mt-4 grid gap-3 border-t border-[var(--border-subtle)] pt-4 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("core.mirrorPrefix")}
              <input
                type="url"
                value={mirrorURL}
                onChange={(e) => setMirrorURL(e.target.value)}
                placeholder="e.g. https://ghproxy.net/"
                className="c2ray-input mt-1.5 font-mono text-xs"
              />
            </label>

            <div className="flex flex-col justify-end gap-2">
              <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 text-xs text-[var(--text-primary)]">
                <input
                  type="checkbox"
                  checked={useProxy}
                  onChange={(e) => setUseProxy(e.target.checked)}
                />
                <span>{t("core.routeViaProxy")}</span>
              </label>
              <p className="text-[11px] text-[var(--text-muted)]">
                {t("core.downloadOptionsDesc")}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* Layer 2: 3x2 Core Fleet Grid */}
      <section aria-label="Installed core engines" className="grid gap-3.5 sm:grid-cols-2 xl:grid-cols-3">
        {fleetCards.map((card) => {
          const theme = CORE_THEME[card.id];
          const isSelected = selectedCore === card.id;
          return (
            <article
              key={card.id}
              data-selected={isSelected ? "true" : undefined}
              className={`core-fleet-card glass-surface group flex flex-col justify-between overflow-hidden rounded-2xl border ${
                isSelected
                  ? theme.selectedCard
                  : `border-[var(--border-subtle)] opacity-85 hover:opacity-100 ${theme.hoverBorder}`
              }`}
            >
              {isSelected && (
                <div
                  aria-hidden="true"
                  className={`pointer-events-none absolute -top-10 -right-10 h-28 w-28 rounded-full opacity-20 blur-2xl ${theme.dot}`}
                />
              )}
              <div
                className={`w-full transition-opacity duration-150 ${
                  isSelected
                    ? `h-1.5 ${theme.topBar}`
                    : `h-1 opacity-45 group-hover:opacity-100 ${theme.topBar}`
                }`}
                aria-hidden="true"
              />

              <div className="flex flex-1 flex-col justify-between gap-3.5 p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-3">
                    <div
                      className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl transition-colors ${
                        isSelected ? theme.iconBoxActive : theme.iconBox
                      }`}
                    >
                      <CoreIcon name={card.id} className="h-5 w-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h2 className="truncate text-sm font-bold text-[var(--text-primary)]">
                          <button
                            type="button"
                            onClick={() => setSelectedCore(card.id)}
                            aria-pressed={isSelected}
                            className="core-card-select text-left"
                          >
                            {card.title}
                          </button>
                        </h2>
                        {card.isPrimary && (
                          <span className={`rounded-md px-1.5 py-0.5 text-[10px] font-bold uppercase ${theme.badge}`}>
                            {t("core.primaryBadge")}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 truncate text-[11px] text-[var(--text-secondary)]">
                        {card.subtitle}
                      </p>
                    </div>
                  </div>

                  <div className="flex shrink-0 flex-col items-end gap-1">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${fleetStatusPillClass(
                        card.statusTone,
                        theme.badge,
                      )}`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          card.statusTone === "running"
                            ? "bg-emerald-500"
                            : card.statusTone === "warning"
                              ? "bg-amber-500"
                              : card.statusTone === "standby"
                                ? theme.dot
                                : "bg-current opacity-50"
                        }`}
                        aria-hidden="true"
                      />
                      <span className="max-w-[110px] truncate">{card.statusLabel}</span>
                    </span>
                    {card.hasError && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-red-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-[var(--status-danger)]">
                        <AlertTriangle className="h-2.5 w-2.5" />
                        {t("core.hasError")}
                      </span>
                    )}
                  </div>
                </div>

                {card.downloading && (
                  <div
                    className={`flex items-center justify-between rounded-xl px-2.5 py-1.5 text-[11px] font-semibold ${theme.badge}`}
                  >
                    <span>
                      {t("core.downloadingPct", {
                        pct: Math.round(card.downloadPct ?? 0),
                      })}
                    </span>
                    <span className="tabular-nums">{Math.round(card.downloadPct ?? 0)}%</span>
                  </div>
                )}

                <div className="flex items-center justify-between gap-2 border-t border-[var(--border-subtle)] pt-2.5 text-[11px]">
                  <div className="flex min-w-0 items-center gap-2 text-[var(--text-secondary)]">
                    <span className="shrink-0 font-mono font-semibold text-[var(--text-primary)]">
                      {card.versionText}
                    </span>
                    <span className="text-[var(--text-muted)]" aria-hidden="true">
                      ·
                    </span>
                    <div className="min-w-0 truncate text-[var(--text-muted)]">
                      {card.contextInfo}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {card.quickAction}
                    {isSelected && (
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${theme.buttonGradient}`}
                      >
                        <Check className="h-2.5 w-2.5" />
                        {t("core.selectedBadge")}
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </article>
          );
        })}
      </section>

      {/* Layer 3: Focused Core Workspace */}
      <AnimatePresence mode="wait">
        <motion.section
          key={selectedCore}
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -6 }}
          transition={{ duration: 0.16, ease: "easeOut" }}
          style={{ borderColor: `${activeTheme.accentHex}55` }}
          className="glass-elevated overflow-hidden rounded-3xl border"
        >
          <div className={`h-1.5 w-full ${activeTheme.topBar}`} aria-hidden="true" />

          <div className="space-y-5 p-6">
            {/* ==================== XRAY WORKSPACE ==================== */}
            {selectedCore === "xray" && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5">
                    <div
                      className={`flex h-12 w-12 items-center justify-center rounded-2xl ${
                        coreStatus?.running ? activeTheme.iconBoxActive : activeTheme.iconBox
                      }`}
                    >
                      <CoreIcon name="xray" className="h-6 w-6" />
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
                          {t("core.xrayTitle")}
                        </h2>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                            coreStatus?.running
                              ? "bg-emerald-500/15 text-[var(--status-success)]"
                              : "bg-[var(--bg-muted)] text-[var(--text-secondary)]"
                          }`}
                        >
                          {coreStatus?.running ? t("common.running") : t("common.stopped")}
                        </span>
                        {coreStatus?.installed && coreStatus?.source && (
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                              coreStatus.source === "patterniha"
                                ? "bg-cyan-500/15 text-[var(--brand-primary)] ring-1 ring-cyan-500/30"
                                : "bg-[var(--bg-muted)] text-[var(--text-secondary)]"
                            }`}
                          >
                            {coreStatus.source === "patterniha"
                              ? "patterniha"
                              : coreStatus.source === "custom"
                                ? "custom"
                                : "XTLS"}
                          </span>
                        )}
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

                <div className="grid gap-3 sm:grid-cols-4">
                  <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5">
                    <div className="text-[11px] font-medium text-[var(--text-muted)]">
                      {t("core.liveUpload")}
                    </div>
                    <div className={`mt-1 tabular-nums text-lg font-bold ${activeTheme.iconColor}`}>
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
                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4">
                    <div className="mb-2 flex items-center justify-between text-xs">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                        <Activity className={`h-3.5 w-3.5 ${activeTheme.iconColor}`} />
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
                            stroke={activeTheme.accentHex}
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
                                className="w-full rounded-t-md bg-gradient-to-t from-cyan-500/70 to-sky-400/80"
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
                  <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-[var(--status-danger)]">
                    {coreStatus.last_error}
                  </div>
                )}

                <div className="grid gap-5 lg:grid-cols-2">
                  {/* Xray Core Updater */}
                  <div className="space-y-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/60 p-5">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                          {t("core.updateInstallXray")}
                        </h3>
                        <p className="text-xs text-[var(--text-secondary)]">
                          {t("core.xrayReleaseDesc")}
                        </p>
                      </div>
                      <button
                        type="button"
                        disabled={loadingReleases}
                        onClick={() => void fetchReleases(useProxy, xraySource)}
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
                        {t("core.xraySource")}
                        <select
                          value={xraySource}
                          onChange={(e) => {
                            const next =
                              e.target.value === "patterniha" ? "patterniha" : "xtls";
                            setXraySource(next);
                            void fetchReleases(useProxy, next);
                          }}
                          className="c2ray-input mt-1.5"
                        >
                          <option value="xtls">{t("core.xraySourceXTLS")}</option>
                          <option value="patterniha">
                            {t("core.xraySourcePatterniha")}
                          </option>
                        </select>
                      </label>

                      {xraySource === "patterniha" && (
                        <p className="rounded-xl border border-cyan-500/25 bg-cyan-500/10 px-3 py-2 text-[11px] text-[var(--text-secondary)]">
                          {t("core.xraySourcePatternihaHint")}
                        </p>
                      )}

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

                      <p className="text-[11px] text-[var(--text-muted)]">
                        {t("core.aetherReuseMirror")}
                      </p>
                    </div>

                    <DownloadProgressPanel
                      progress={coreProgress}
                      speedHistory={coreSpeedHistory}
                      active={installing}
                      variant="xray"
                    />

                    <div className="flex flex-wrap gap-2.5 pt-1">
                      <button
                        type="button"
                        disabled={installing}
                        onClick={() => void handleInstall()}
                        className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60 ${activeTheme.buttonGradient}`}
                      >
                        <ArrowDownToLine className="h-4 w-4" />
                        {installing ? t("core.installing") : t("core.downloadInstall")}
                      </button>

                      <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-cyan-500/40">
                        <Upload className={`h-4 w-4 ${activeTheme.iconColor}`} />
                        <span>{t("core.uploadZip")}</span>
                        <input
                          type="file"
                          accept=".zip,.exe,application/zip,application/octet-stream"
                          onChange={handleUpload}
                          className="sr-only"
                        />
                      </label>
                    </div>
                  </div>

                  {/* Geo Assets Panel */}
                  <div className="space-y-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/60 p-5">
                    <div className="flex items-center gap-2.5">
                      <div className={`flex h-9 w-9 items-center justify-center rounded-xl ${CORE_THEME.geo.iconBox}`}>
                        <CoreIcon name="geo" className="h-5 w-5" />
                      </div>
                      <div>
                        <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                          {t("core.geoTitle")}
                        </h3>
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
                      className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60 ${CORE_THEME.geo.buttonGradient}`}
                    >
                      <RefreshCw className={`h-4 w-4 ${updatingGeo ? "animate-spin" : ""}`} />
                      {updatingGeo ? t("core.updatingGeo") : t("core.updateGeo")}
                    </button>
                  </div>
                </div>
              </>
            )}

            {/* ==================== AETHER WORKSPACE ==================== */}
            {selectedCore === "aether" && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5">
                    <div
                      className={`flex h-12 w-12 items-center justify-center rounded-2xl ${
                        aetherStatus?.running ? activeTheme.iconBoxActive : activeTheme.iconBox
                      }`}
                    >
                      <CoreIcon name="aether" className="h-6 w-6" />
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
                          <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold uppercase ${activeTheme.badge}`}>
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
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                        {aetherStatus.exit_country ? (
                          <>
                            <CountryFlag code={aetherStatus.exit_country} />
                            <span>{aetherStatus.exit_country}</span>
                          </>
                        ) : (
                          <span className="text-[var(--text-muted)]">{t("common.auto")}</span>
                        )}
                        {aetherStatus.handshake_via && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-violet-500/15 px-2 py-0.5 text-[10px] font-semibold text-violet-700 dark:text-violet-300">
                            <span>{t("core.handshakeViaBadge")}:</span>
                            {/^[A-Za-z]{2}$/.test(aetherStatus.handshake_via) && (
                              <CountryFlag code={aetherStatus.handshake_via} className="h-3 w-4" />
                            )}
                            <span className="font-mono">{aetherStatus.handshake_via}</span>
                          </span>
                        )}
                        {aetherStatus.nat64 && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                            {t("core.nat64Badge")}: {aetherStatus.nat64}
                          </span>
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

                <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-pink-500/25 bg-pink-500/5 px-4 py-2.5 text-xs">
                  <div className="flex items-center gap-2 text-[var(--text-secondary)]">
                    <CoreIcon name="psiphon" className={`h-4 w-4 shrink-0 ${CORE_THEME.psiphon.iconColor}`} />
                    <span>{t("core.aetherBundledPsiphonNote")}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedCore("psiphon")}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition-colors ${CORE_THEME.psiphon.outlineButton}`}
                  >
                    {t("core.managePsiphonLink")}
                  </button>
                </div>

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
                        className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60 ${activeTheme.buttonGradient}`}
                      >
                        <ArrowDownToLine className="h-4 w-4" />
                        {installingAether
                          ? t("core.installing")
                          : t("core.downloadInstallAether")}
                      </button>

                      <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-violet-500/40">
                        <Upload className={`h-4 w-4 ${activeTheme.iconColor}`} />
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
                        <KeyRound className={`h-4 w-4 ${activeTheme.iconColor}`} />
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
                            <label className="inline-flex cursor-pointer items-center gap-1.5">
                              <input
                                type="checkbox"
                                checked={regInsecure}
                                onChange={(e) => setRegInsecure(e.target.checked)}
                              />
                              <span>{t("core.regInsecure")}</span>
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
                        className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-50 ${activeTheme.buttonGradient}`}
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        {registeringKeys
                          ? t("core.registeringKeys")
                          : t("core.registerKeysBtn")}
                      </button>
                    </form>
                  </div>
                </div>
              </>
            )}

            {/* ==================== PSIPHON WORKSPACE ==================== */}
            {selectedCore === "psiphon" && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5">
                    <div
                      className={`flex h-12 w-12 items-center justify-center rounded-2xl ${
                        psiphonStatus?.running ? activeTheme.iconBoxActive : activeTheme.iconBox
                      }`}
                    >
                      <CoreIcon name="psiphon" className="h-6 w-6" />
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
                          {t("core.psiphonBundledTitle")}
                        </h2>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                            psiphonStatus?.running
                              ? "bg-emerald-500/15 text-[var(--status-success)]"
                              : psiphonStatus?.installed
                                ? activeTheme.badge
                                : "bg-[var(--bg-muted)] text-[var(--text-secondary)]"
                          }`}
                        >
                          {psiphonStatus?.running
                            ? psiphonStatus.stage || t("common.running")
                            : psiphonStatus?.installed
                              ? t("common.ready")
                              : t("common.missing")}
                        </span>
                        {psiphonStatus?.running && psiphonStatus.mode && (
                          <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold uppercase ${activeTheme.badge}`}>
                            {psiphonStatus.mode}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                        {psiphonStatus?.installed ? (
                          <>
                            {t("core.installedVer", { version: psiphonStatus.version })}
                            {psiphonStatus.running
                              ? ` · PID ${psiphonStatus.pid} · SOCKS5 :${psiphonStatus.listen_port || 1821}`
                              : t("core.psiphonReady")}
                          </>
                        ) : (
                          t("core.psiphonNotInstalled")
                        )}
                      </p>
                    </div>
                  </div>

                  {psiphonStatus?.running && (
                    <button
                      type="button"
                      disabled={stoppingPsi}
                      onClick={() => void handleStopPsiphon()}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-red-500/15 px-3.5 py-2 text-xs font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 hover:bg-red-500/25 disabled:opacity-50"
                    >
                      <Square className="h-3.5 w-3.5" />
                      {stoppingPsi ? t("core.stopping") : t("core.stopPsiphon")}
                    </button>
                  )}
                </div>

                {psiphonStatus?.running && (
                  <div className="space-y-3">
                    <div className="grid gap-3 sm:grid-cols-3">
                      <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                        <div className="text-[11px] font-medium text-[var(--text-muted)]">
                          {t("core.activeProfile")}
                        </div>
                        <div className="mt-1 truncate font-semibold text-[var(--text-primary)]">
                          {psiphonStatus.active_remark ? (
                            <FlagText text={psiphonStatus.active_remark} />
                          ) : (
                            "—"
                          )}
                        </div>
                      </div>
                      <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                        <div className="text-[11px] font-medium text-[var(--text-muted)]">
                          {t("core.psiphonServer")}
                        </div>
                        <div className="mt-1 truncate font-mono font-semibold text-[var(--text-primary)]">
                          {psiphonStatus.connected_server || "—"}
                          {psiphonStatus.tunnel_protocol
                            ? ` (${psiphonStatus.tunnel_protocol})`
                            : ""}
                        </div>
                      </div>
                      <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                        <div className="text-[11px] font-medium text-[var(--text-muted)]">
                          {t("core.psiphonRegion")}
                        </div>
                        <div className="mt-1 flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                          {psiphonStatus.egress_region ? (
                            <>
                              <CountryFlag code={psiphonStatus.egress_region} />
                              <span>{psiphonStatus.egress_region}</span>
                            </>
                          ) : (
                            <span>{t("common.auto")}</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {(psiphonStatus.available_regions?.length ?? 0) > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3.5 py-2.5 text-xs">
                        <span className="mr-1 text-[11px] font-medium text-[var(--text-muted)]">
                          {t("psi.liveRegions")}:
                        </span>
                        {psiphonStatus.available_regions!.map((cc) => (
                          <span
                            key={cc}
                            className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--text-primary)]"
                          >
                            <CountryFlag code={cc} className="h-2.5 w-3.5" />
                            <span>{cc}</span>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {psiphonStatus?.last_error && (
                  <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-[var(--status-danger)]">
                    {psiphonStatus.last_error}
                  </div>
                )}

                <div className="space-y-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/60 p-5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                        {t("core.updateInstallPsiphon")}
                      </h3>
                      <p className="text-xs text-[var(--text-secondary)]">
                        {t("core.psiphonReleaseDesc")}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={loadingPsiphonReleases}
                      onClick={() => void fetchPsiphonReleases(useProxy)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${loadingPsiphonReleases ? "animate-spin" : ""}`}
                      />
                      {t("common.refresh")}
                    </button>
                  </div>

                  <div className="space-y-3">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("core.psiphonReleaseVersion")}
                      <select
                        value={psiphonVer}
                        onChange={(e) => setPsiphonVer(e.target.value)}
                        className="c2ray-input mt-1.5"
                      >
                        <option value="latest">{t("core.latestStable")}</option>
                        {psiphonReleases.map((r) => (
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
                    progress={psiphonProgress}
                    speedHistory={psiphonSpeedHistory}
                    active={installingPsiphon}
                    variant="psiphon"
                  />

                  <div className="flex flex-wrap gap-2.5 pt-1">
                    <button
                      type="button"
                      disabled={installingPsiphon}
                      onClick={() => void handleInstallPsiphon()}
                      className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60 ${activeTheme.buttonGradient}`}
                    >
                      <ArrowDownToLine className="h-4 w-4" />
                      {installingPsiphon
                        ? t("core.installing")
                        : t("core.downloadInstallPsiphon")}
                    </button>

                    <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-pink-500/40">
                      <Upload className={`h-4 w-4 ${activeTheme.iconColor}`} />
                      <span>{t("core.uploadPsiphon")}</span>
                      <input
                        type="file"
                        accept=".zip,.gz,.tgz,.exe,application/zip,application/gzip,application/octet-stream"
                        onChange={handleUploadPsiphon}
                        className="sr-only"
                      />
                    </label>
                  </div>
                </div>
              </>
            )}

            {/* ==================== HYSTERIA 2 WORKSPACE ==================== */}
            {selectedCore === "hysteria" && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5">
                    <div
                      className={`flex h-12 w-12 items-center justify-center rounded-2xl ${
                        hysteriaStatus?.running ? activeTheme.iconBoxActive : activeTheme.iconBox
                      }`}
                    >
                      <CoreIcon name="hysteria" className="h-6 w-6" />
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
                          {t("core.hysteriaTitle")}
                        </h2>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                            hysteriaStatus?.running
                              ? "bg-emerald-500/15 text-[var(--status-success)]"
                              : "bg-[var(--bg-muted)] text-[var(--text-secondary)]"
                          }`}
                        >
                          {hysteriaStatus?.running
                            ? hysteriaStatus.stage || t("common.running")
                            : t("common.idle")}
                        </span>
                        {hysteriaStatus?.running && hysteriaStatus.mode && (
                          <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold uppercase ${activeTheme.badge}`}>
                            {hysteriaStatus.mode}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                        {hysteriaStatus?.installed ? (
                          <>
                            {t("core.installedVer", { version: hysteriaStatus.version })}
                            {hysteriaStatus.running
                              ? ` · PID ${hysteriaStatus.pid} · SOCKS5 :${hysteriaStatus.listen_port || 1829}`
                              : t("core.hysteriaReady")}
                          </>
                        ) : (
                          t("core.hysteriaNotInstalled")
                        )}
                      </p>
                    </div>
                  </div>

                  {hysteriaStatus?.running && (
                    <button
                      type="button"
                      disabled={stoppingHy}
                      onClick={() => void handleStopHysteria()}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-red-500/15 px-3.5 py-2 text-xs font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 hover:bg-red-500/25 disabled:opacity-50"
                    >
                      <Square className="h-3.5 w-3.5" />
                      {stoppingHy ? t("core.stopping") : t("core.stopHysteria")}
                    </button>
                  )}
                </div>

                {hysteriaStatus?.running && (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("core.activeProfile")}
                      </div>
                      <div className="mt-1 truncate font-semibold text-[var(--text-primary)]">
                        {hysteriaStatus.active_remark ? (
                          <FlagText text={hysteriaStatus.active_remark} />
                        ) : (
                          "—"
                        )}
                      </div>
                    </div>
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("core.hysteriaServer")}
                      </div>
                      <div className="mt-1 truncate font-mono font-semibold text-[var(--text-primary)]">
                        {hysteriaStatus.server || "—"}
                      </div>
                    </div>
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("core.hysteriaUdp")}
                      </div>
                      <div className="mt-1 font-semibold text-[var(--text-primary)]">
                        {hysteriaStatus.udp_enabled ? t("common.enabled") : "—"}
                      </div>
                    </div>
                  </div>
                )}

                {hysteriaStatus?.last_error && (
                  <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-[var(--status-danger)]">
                    {hysteriaStatus.last_error}
                  </div>
                )}

                <div className="space-y-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/60 p-5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                        {t("core.updateInstallHysteria")}
                      </h3>
                      <p className="text-xs text-[var(--text-secondary)]">
                        {t("core.hysteriaReleaseDesc")}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={loadingHyReleases}
                      onClick={() => void fetchHysteriaReleases(useProxy)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${loadingHyReleases ? "animate-spin" : ""}`}
                      />
                      {t("common.refresh")}
                    </button>
                  </div>

                  <div className="space-y-3">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("core.hysteriaReleaseVersion")}
                      <select
                        value={hyVer}
                        onChange={(e) => setHyVer(e.target.value)}
                        className="c2ray-input mt-1.5"
                      >
                        <option value="latest">{t("core.latestStable")}</option>
                        {hyReleases.map((r) => (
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
                    progress={hysteriaProgress}
                    speedHistory={hysteriaSpeedHistory}
                    active={installingHy}
                    variant="hysteria"
                  />

                  <div className="flex flex-wrap gap-2.5 pt-1">
                    <button
                      type="button"
                      disabled={installingHy}
                      onClick={() => void handleInstallHysteria()}
                      className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60 ${activeTheme.buttonGradient}`}
                    >
                      <ArrowDownToLine className="h-4 w-4" />
                      {installingHy
                        ? t("core.installing")
                        : t("core.downloadInstallHysteria")}
                    </button>

                    <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-amber-500/40">
                      <Upload className={`h-4 w-4 ${activeTheme.iconColor}`} />
                      <span>{t("core.uploadHysteria")}</span>
                      <input
                        type="file"
                        accept=".zip,.gz,.tgz,.exe,application/zip,application/gzip,application/octet-stream"
                        onChange={handleUploadHysteria}
                        className="sr-only"
                      />
                    </label>
                  </div>
                </div>
              </>
            )}

            {/* ==================== DNS TUNNEL WORKSPACE ==================== */}
            {selectedCore === "dnstunnel" && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5">
                    <div
                      className={`flex h-12 w-12 items-center justify-center rounded-2xl ${
                        dnstunnelStatus?.running ? activeTheme.iconBoxActive : activeTheme.iconBox
                      }`}
                    >
                      <CoreIcon name="dnstunnel" className="h-6 w-6" />
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
                          {t("core.dnsEnginesTitle")}
                        </h2>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                            dnstunnelStatus?.running
                              ? "bg-emerald-500/15 text-[var(--status-success)]"
                              : activeTheme.badge
                          }`}
                        >
                          {dnstunnelStatus?.running
                            ? `${dnstunnelStatus.active_engine || t("core.running")} · ${dnstunnelStatus.readiness_pct ?? 0}%`
                            : t("core.enginesReadyCount", { ready: dnsReadyCount, total: 4 })}
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                        {t("core.dnsEnginesDesc")}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onOpenDNSScanner({ tab: "scanner" })}
                      className={`inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-semibold transition-colors ${activeTheme.outlineButton}`}
                    >
                      <Radar className="h-3.5 w-3.5" />
                      {t("dnsScanner.toolbarBtn")}
                    </button>
                    {dnstunnelStatus?.running && (
                      <button
                        type="button"
                        disabled={stoppingDNS}
                        onClick={() => void handleStopDNSTunnel()}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-red-500/15 px-3.5 py-2 text-xs font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 hover:bg-red-500/25"
                      >
                        <Square className="h-3.5 w-3.5" />
                        {t("core.stop")}
                      </button>
                    )}
                  </div>
                </div>

                {dnstunnelStatus?.running && (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("core.dnsActivePort")}
                      </div>
                      <div className="mt-1 truncate font-mono font-semibold text-[var(--text-primary)]">
                        {dnstunnelStatus.active_engine || "dnstunnel"} · 127.0.0.1:
                        {dnstunnelStatus.listen_port || 1839}
                      </div>
                    </div>
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("core.dnsReadiness")}
                      </div>
                      <div className="mt-1 tabular-nums font-semibold text-[var(--text-primary)]">
                        {dnstunnelStatus.readiness_pct ?? 0}%
                      </div>
                    </div>
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("core.dnsHealthyPaths")}
                      </div>
                      <div className="mt-1 tabular-nums font-semibold text-[var(--text-primary)]">
                        {dnstunnelStatus.healthy_paths}/{dnstunnelStatus.total_paths}
                      </div>
                    </div>
                  </div>
                )}

                {dnstunnelStatus?.last_error && (
                  <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-[var(--status-danger)]">
                    {dnstunnelStatus.last_error}
                  </div>
                )}

                <div className="grid gap-3.5 md:grid-cols-2">
                  {(
                    [
                      { id: "soar", name: "Soar", sub: t("core.dnsSoarSub"), native: true },
                      {
                        id: "cottendns",
                        name: "CottenDNS / CottenMax",
                        sub: t("core.dnsCottenSub"),
                        native: false,
                      },
                      {
                        id: "masterdns",
                        name: "MasterDNS",
                        sub: t("core.dnsMasterSub"),
                        native: false,
                      },
                      {
                        id: "stormdns",
                        name: "StormDNS",
                        sub: t("core.dnsStormSub"),
                        native: false,
                      },
                    ] as const
                  ).map((item) => {
                    const info = dnstunnelStatus?.engines?.[item.id];
                    const isActive =
                      dnstunnelStatus?.running && dnstunnelStatus.active_engine === item.id;
                    const relList = dnsReleases[item.id] || [];
                    const isBusy = Boolean(dnsInstalling[item.id]);
                    const isLoadingRels = Boolean(dnsLoadingReleases[item.id]);
                    const prog = dnstunnelProgress[item.id] ?? null;
                    const spdHist = dnstunnelSpeedHistory[item.id] || [];

                    return (
                      <div
                        key={item.id}
                        className={`flex flex-col justify-between gap-3 rounded-2xl border p-4 ${
                          isActive
                            ? "border-blue-500/45 bg-blue-500/8"
                            : "border-[var(--border-subtle)] bg-[var(--bg-muted)]"
                        }`}
                      >
                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <CoreIcon
                                name="dnstunnel"
                                className={`h-4 w-4 shrink-0 ${activeTheme.iconColor}`}
                              />
                              <span className="text-sm font-semibold text-[var(--text-primary)]">
                                {item.name}
                              </span>
                              {item.native ? (
                                <span
                                  className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${activeTheme.badge}`}
                                >
                                  {t("core.dnsNativeBadge")}
                                </span>
                              ) : info?.installed ? (
                                <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-bold uppercase text-[var(--status-success)]">
                                  {info.version || t("core.installedVer", { version: "" })}
                                </span>
                              ) : (
                                <span className="rounded-full bg-amber-500/18 px-2 py-0.5 text-[10px] font-bold uppercase text-amber-800 dark:bg-amber-500/15 dark:text-amber-300">
                                  {t("core.notInstalled")}
                                </span>
                              )}
                              {isActive && (
                                <span className="rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-bold uppercase text-[var(--status-success)]">
                                  {t("core.running")} · {dnstunnelStatus?.readiness_pct ?? 0}%
                                </span>
                              )}
                            </div>
                          </div>
                          <p className="text-xs text-[var(--text-muted)]">{item.sub}</p>
                          {item.native && info?.version && (
                            <p className="font-mono text-[11px] text-[var(--text-secondary)]">
                              {info.version}
                            </p>
                          )}
                        </div>

                        {!item.native && (
                          <div className="space-y-2.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <select
                                aria-label={`${item.name} release`}
                                value={dnsSelectedVer[item.id] || "latest"}
                                onChange={(e) =>
                                  setDnsSelectedVer((prev) => ({
                                    ...prev,
                                    [item.id]: e.target.value,
                                  }))
                                }
                                className="c2ray-input min-w-[140px] flex-1 py-1.5 text-xs"
                              >
                                <option value="latest">{t("core.latestRelease")}</option>
                                {relList.map((r) => (
                                  <option key={r.tag_name} value={r.tag_name}>
                                    {r.tag_name} ({formatBytes(r.asset_size)})
                                  </option>
                                ))}
                              </select>
                              <button
                                type="button"
                                disabled={isLoadingRels}
                                onClick={() => void fetchDNSTunnelReleases(item.id, useProxy)}
                                className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-60"
                              >
                                <RefreshCw
                                  className={`h-3.5 w-3.5 ${isLoadingRels ? "animate-spin" : ""}`}
                                />
                                {t("common.refresh")}
                              </button>
                            </div>

                            <DownloadProgressPanel
                              progress={prog}
                              speedHistory={spdHist}
                              active={isBusy}
                              variant="dnstunnel"
                            />

                            <div className="flex flex-wrap gap-2">
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleInstallDNSTunnel(item.id)}
                                className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold disabled:opacity-60 ${activeTheme.buttonGradient}`}
                              >
                                <ArrowDownToLine className="h-3.5 w-3.5" />
                                {isBusy ? t("core.installing") : t("core.installOrUpdate")}
                              </button>
                              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)] hover:border-blue-500/40">
                                <Upload className={`h-3.5 w-3.5 ${activeTheme.iconColor}`} />
                                <span>{t("core.uploadBinary")}</span>
                                <input
                                  type="file"
                                  accept=".zip,.tar.gz,.tgz,.exe,application/zip,application/gzip,application/octet-stream"
                                  onChange={(e) => void handleUploadDNSTunnel(item.id, e)}
                                  className="sr-only"
                                />
                              </label>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </>
            )}

            {/* ==================== FIREFOX VPN WORKSPACE ==================== */}
            {selectedCore === "firefoxvpn" && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5">
                    <div
                      className={`flex h-12 w-12 items-center justify-center rounded-2xl ${
                        firefoxvpnStatus?.running && !firefoxvpnStatus?.daemon_only
                          ? activeTheme.iconBoxActive
                          : activeTheme.iconBox
                      }`}
                    >
                      <CoreIcon name="firefoxvpn" className="h-6 w-6" />
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
                          {t("firefoxvpn.coreTitle")}
                        </h2>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                            firefoxvpnStatus?.running && !firefoxvpnStatus?.daemon_only
                              ? firefoxvpnStatus.phase === "error"
                                ? "bg-red-500/15 text-[var(--status-danger)]"
                                : firefoxvpnStatus.sleeping || firefoxvpnStatus.phase === "idle"
                                  ? "bg-amber-500/18 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300"
                                  : "bg-emerald-500/15 text-[var(--status-success)]"
                              : firefoxvpnStatus?.running && firefoxvpnStatus?.daemon_only
                                ? activeTheme.badge
                                : "bg-[var(--bg-muted)] text-[var(--text-secondary)]"
                          }`}
                        >
                          {firefoxvpnStatus?.running
                            ? firefoxvpnStatus.daemon_only
                              ? t("firefoxvpn.phaseDaemonStandby")
                              : firefoxvpnStatus.sleeping
                                ? t("firefoxvpn.phaseSleeping")
                                : firefoxvpnStatus.phase || t("common.running")
                            : t("common.idle")}
                        </span>
                        {firefoxvpnStatus?.warp_active && (
                          <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold uppercase ${CORE_THEME.aether.badge}`}>
                            {firefoxvpnStatus.warp_only ? "WARP Only" : "WARP"}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                        {firefoxvpnStatus?.installed ? (
                          <>
                            {t("core.installedVer", {
                              version: firefoxvpnStatus.version || "unknown",
                            })}
                            {firefoxvpnStatus.running
                              ? ` · PID ${firefoxvpnStatus.pid} · SOCKS5 :${firefoxvpnStatus.listen_port || 1849} · API :${firefoxvpnStatus.api_port || 1850}`
                              : ` · ${t("firefoxvpn.readyHint")}`}
                          </>
                        ) : (
                          t("firefoxvpn.notInstalledHint")
                        )}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {firefoxvpnStatus?.installed && (
                      <button
                        type="button"
                        disabled={testingFF}
                        onClick={() => void handleTestFirefoxVPNConnection()}
                        className={`inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-semibold disabled:opacity-50 ${activeTheme.outlineButton}`}
                      >
                        <Activity className={`h-3.5 w-3.5 ${testingFF ? "animate-spin" : ""}`} />
                        {testingFF ? t("firefoxvpn.testingConnection") : t("firefoxvpn.testConnection")}
                      </button>
                    )}
                    {firefoxvpnStatus?.running && (
                      <button
                        type="button"
                        disabled={stoppingFF}
                        onClick={() => void handleStopFirefoxVPN()}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-red-500/15 px-3.5 py-2 text-xs font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 hover:bg-red-500/25 disabled:opacity-50"
                      >
                        <Square className="h-3.5 w-3.5" />
                        {stoppingFF ? t("core.stopping") : t("firefoxvpn.stopCore")}
                      </button>
                    )}
                  </div>
                </div>

                {/* Runtime Grid */}
                {firefoxvpnStatus?.running && (
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("core.activeProfile")}
                      </div>
                      <div className="mt-1 truncate font-semibold text-[var(--text-primary)]">
                        {firefoxvpnStatus.active_remark ? (
                          <FlagText text={firefoxvpnStatus.active_remark} />
                        ) : (
                          "—"
                        )}
                      </div>
                    </div>

                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("firefoxvpn.exitLocation")}
                      </div>
                      <div className="mt-1 flex items-center gap-1.5 truncate font-semibold text-[var(--text-primary)]">
                        {firefoxvpnStatus.country_code && (
                          <CountryFlag code={firefoxvpnStatus.country_code} />
                        )}
                        <span className="truncate">
                          {firefoxvpnStatus.country_name ||
                            firefoxvpnStatus.selection_name ||
                            firefoxvpnStatus.selection ||
                            "—"}
                          {firefoxvpnStatus.city_name ? ` · ${firefoxvpnStatus.city_name}` : ""}
                        </span>
                        {firefoxvpnStatus.transport && (
                          <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${activeTheme.badge}`}>
                            {firefoxvpnStatus.transport}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("firefoxvpn.activeAccount")}
                      </div>
                      <div className="mt-1 truncate font-semibold text-[var(--text-primary)]">
                        <bdi dir="ltr">{firefoxvpnStatus.active_account_email || "—"}</bdi>
                      </div>
                      <div className="mt-0.5 text-[10px] text-[var(--text-muted)]">
                        {firefoxvpnStatus.accounts_ready}/{firefoxvpnStatus.accounts_total}{" "}
                        {t("firefoxvpn.accountsReadyShort")}
                        {!firefoxvpnStatus.active_account_unlimited &&
                        typeof firefoxvpnStatus.active_account_used_pct === "number" &&
                        firefoxvpnStatus.active_account_limit_bytes
                          ? ` · ${firefoxvpnStatus.active_account_used_pct.toFixed(0)}%`
                          : ""}
                      </div>
                    </div>

                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-xs">
                      <div className="text-[11px] font-medium text-[var(--text-muted)]">
                        {t("firefoxvpn.exitIPs")}
                      </div>
                      <div className="mt-1 truncate font-mono text-[11px] font-semibold text-[var(--text-primary)]">
                        {firefoxvpnStatus.exit_ipv4 || firefoxvpnStatus.exit_ipv6 || "—"}
                      </div>
                      {firefoxvpnStatus.exit_network && (
                        <div className="mt-0.5 truncate text-[10px] text-[var(--text-muted)]">
                          {firefoxvpnStatus.exit_network}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* Warnings: Exit Mismatch, Errors, Refused Port Notices */}
                {firefoxvpnStatus?.last_error && (
                  <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-[var(--status-danger)]">
                    {firefoxvpnStatus.last_error}
                  </div>
                )}
                {firefoxvpnStatus?.exit_mismatch && (
                  <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-4 py-2.5 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>
                      {t("firefoxvpn.exitMismatchWarn", {
                        chosen:
                          firefoxvpnStatus.exit_mismatch.chosen_country_name ||
                          firefoxvpnStatus.exit_mismatch.chosen_country_code,
                        actual:
                          firefoxvpnStatus.exit_mismatch.exit_country_name ||
                          firefoxvpnStatus.exit_mismatch.exit_country_code,
                      })}
                    </span>
                  </div>
                )}
                {(firefoxvpnStatus?.notices || []).map((notice, idx) => (
                  <div
                    key={`${notice.kind}-${idx}`}
                    className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-4 py-2.5 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300"
                  >
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <div className="min-w-0">
                      <div className="font-semibold">
                        {notice.kind} ({notice.count}×): {notice.detail}
                      </div>
                      {notice.hosts && notice.hosts.length > 0 && (
                        <div className="mt-0.5 truncate font-mono text-[11px] opacity-90">
                          {notice.hosts.join(", ")}
                        </div>
                      )}
                    </div>
                  </div>
                ))}

                {/* Connection Test Result */}
                {(ffConnTest || firefoxvpnStatus?.last_test) &&
                  (() => {
                    const ct = ffConnTest || firefoxvpnStatus?.last_test;
                    if (!ct) return null;
                    return (
                      <div
                        className={`rounded-2xl border p-3.5 text-xs ${
                          ct.ok
                            ? "border-emerald-500/30 bg-emerald-500/5"
                            : "border-red-500/30 bg-red-500/5"
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                            <span>
                              {ct.ok ? t("firefoxvpn.connTestOK") : t("firefoxvpn.connTestFailed")}
                            </span>
                            <span className="font-mono text-[11px] text-[var(--text-muted)]">
                              {ct.target}
                            </span>
                          </div>
                          <span className="font-mono text-[11px] font-bold tabular-nums text-[var(--text-primary)]">
                            {t("firefoxvpn.connTestStages", {
                              tunnel: ct.tunnel_ms,
                              tls: ct.tls_ms,
                              resp: ct.response_ms,
                              total: ct.total_ms,
                            })}
                          </span>
                        </div>
                        {ct.error && (
                          <div className="mt-1 text-red-700 dark:text-red-400">{ct.error}</div>
                        )}
                        {(ct.exit_ipv4 || ct.exit_ipv6 || ct.exit_country) && (
                          <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-secondary)]">
                            {ct.exit_country && (
                              <span className="inline-flex items-center gap-1 font-medium text-[var(--text-primary)]">
                                <CountryFlag code={ct.exit_country} />
                                {ct.exit_country}
                                {ct.exit_city ? ` · ${ct.exit_city}` : ""}
                              </span>
                            )}
                            {ct.exit_ipv4 && (
                              <span className="font-mono">IPv4: {ct.exit_ipv4}</span>
                            )}
                            {ct.exit_ipv6 && (
                              <span className="font-mono">IPv6: {ct.exit_ipv6}</span>
                            )}
                            {ct.exit_network && <span>{ct.exit_network}</span>}
                          </div>
                        )}
                      </div>
                    );
                  })()}

                {/* Binary Updater & Account Manager */}
                <div className="grid gap-6 lg:grid-cols-2">
                  <div className="space-y-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/60 p-5">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                          {t("firefoxvpn.updateInstallTitle")}
                        </h3>
                        <p className="text-xs text-[var(--text-secondary)]">
                          {t("firefoxvpn.releaseDesc")}
                        </p>
                      </div>
                      <button
                        type="button"
                        disabled={loadingFFReleases}
                        onClick={() => void fetchFirefoxVPNReleases(useProxy)}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${loadingFFReleases ? "animate-spin" : ""}`}
                        />
                        {t("common.refresh")}
                      </button>
                    </div>

                    <div className="space-y-3">
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("firefoxvpn.releaseVersion")}
                        <select
                          value={ffVer}
                          onChange={(e) => setFFVer(e.target.value)}
                          className="c2ray-input mt-1.5"
                        >
                          <option value="latest">{t("core.latestStable")}</option>
                          {ffReleases.map((r) => (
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
                      progress={firefoxvpnProgress}
                      speedHistory={firefoxvpnSpeedHistory}
                      active={installingFF}
                      variant="firefoxvpn"
                    />

                    <div className="flex flex-wrap gap-2.5 pt-1">
                      <button
                        type="button"
                        disabled={installingFF}
                        onClick={() => void handleInstallFirefoxVPN()}
                        className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60 ${activeTheme.buttonGradient}`}
                      >
                        <ArrowDownToLine className="h-4 w-4" />
                        {installingFF ? t("core.installing") : t("core.installOrUpdate")}
                      </button>

                      <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-orange-500/40">
                        <Upload className={`h-4 w-4 ${activeTheme.iconColor}`} />
                        <span>{t("firefoxvpn.uploadArchive")}</span>
                        <input
                          type="file"
                          accept=".zip,.tar.gz,.tgz,.exe,application/zip,application/gzip,application/octet-stream"
                          onChange={handleUploadFirefoxVPN}
                          className="sr-only"
                        />
                      </label>
                    </div>
                  </div>

                  {/* Account & Backup Manager */}
                  <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/60 p-5">
                    <FirefoxAccountManager
                      installed={Boolean(firefoxvpnStatus?.installed)}
                      onAccountsChanged={onRefreshStatus}
                    />
                  </div>
                </div>
              </>
            )}
          </div>
        </motion.section>
      </AnimatePresence>
    </div>
  );
}
