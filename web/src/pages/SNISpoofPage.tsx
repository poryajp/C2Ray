import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Loader2,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Shield,
  ShieldAlert,
  Square,
  Terminal,
  Trash2,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useToast } from "../components/Toast";
import * as api from "../lib/api";
import { useI18n, type TranslationKey } from "../lib/i18n";
import type {
  DownloadProgress,
  Profile,
  SNISpoofProxyConfig,
  SNISpoofProxyLogEntry,
  SNISpoofProxyMeta,
  SNISpoofProxyProbeDoneEvent,
  SNISpoofProxyProbeResult,
  SNISpoofProxyScanDoneEvent,
  SNISpoofProxyScanResult,
  SNISpoofProxyScanRowEvent,
  SNISpoofProxyStatus,
} from "../lib/types";

interface SNISpoofPageProps {
  status: SNISpoofProxyStatus | null;
  profiles: Profile[];
  socksPort: number;
  winDivertProgress: DownloadProgress | null;
  probeDoneEvent: SNISpoofProxyProbeDoneEvent | null;
  scanRowEvent: SNISpoofProxyScanRowEvent | null;
  scanDoneEvent: SNISpoofProxyScanDoneEvent | null;
  logEvent: SNISpoofProxyLogEntry | null;
  onStatusChange: (st: SNISpoofProxyStatus) => void;
  onReloadWorkspace: () => Promise<void>;
}

type SubTab = "dash" | "config" | "probe" | "scan" | "logs";

const STRATEGY_GROUPS: Array<{
  catKey: TranslationKey;
  noteKey: TranslationKey;
  items: Array<[string, TranslationKey]>;
}> = [
  {
    catKey: "snispoofProxy.stratCatSmart",
    noteKey: "snispoofProxy.stratNoteSmart",
    items: [
      ["rotate", "snispoofProxy.stratRotate"],
      ["rotate-ttl", "snispoofProxy.stratRotateTtl"],
      ["auto", "snispoofProxy.stratAuto"],
      ["auto-ipopt", "snispoofProxy.stratAutoIpopt"],
      ["auto-ttl", "snispoofProxy.stratAutoTtl"],
      ["auto-hybrid", "snispoofProxy.stratAutoHybrid"],
    ],
  },
  {
    catKey: "snispoofProxy.stratCatMd5",
    noteKey: "snispoofProxy.stratNoteMd5",
    items: [
      ["md5sig+d222@0ms", "snispoofProxy.stratMd5Fast"],
      ["md5sig+d222@10ms", "snispoofProxy.stratMd510ms"],
      ["badsum+d222+rto", "snispoofProxy.stratBadsum"],
    ],
  },
  {
    catKey: "snispoofProxy.stratCatIpopt",
    noteKey: "snispoofProxy.stratNoteIpopt",
    items: [
      ["ipopt-ra+d222@10ms", "snispoofProxy.stratIpoptRa"],
      ["ipopt-rr+d222@10ms", "snispoofProxy.stratIpoptRr"],
      ["ipopt-ts+d222@10ms", "snispoofProxy.stratIpoptTs"],
      ["ipopt-sec+d222@140ms", "snispoofProxy.stratIpoptSec"],
      ["ipopt-ts36+d222@140ms", "snispoofProxy.stratIpoptTs36"],
      ["ipopt-rr39+d222@140ms", "snispoofProxy.stratIpoptRr39"],
    ],
  },
  {
    catKey: "snispoofProxy.stratCatTtl",
    noteKey: "snispoofProxy.stratNoteTtl",
    items: [
      ["ttl:9+d222@0ms", "snispoofProxy.stratTtl9"],
      ["ttl:10+d222@10ms", "snispoofProxy.stratTtl10"],
    ],
  },
];

function fmtBytes(n: number): string {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  let val = n;
  while (val >= 1024 && i < u.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(i === 0 ? 0 : 1)} ${u[i]}`;
}

function fmtUptime(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (h > 0) return `${h}h ${m}m ${sec}s`;
  if (m > 0) return `${m}m ${sec}s`;
  return `${sec}s`;
}

function shortScanDetail(r: SNISpoofProxyScanResult): string {
  if (!r.Err) return `${r.TotalMs}ms`;
  const e = r.Err;
  const up = e.startsWith("upload:") ? "up: " : "";
  if (/timeout|deadline/i.test(e)) return `${up}timeout`;
  if (/DNS resolve/i.test(e)) return "DNS error";
  if (/forcibly closed|reset/i.test(e)) return `${up}RST`;
  if (/EOF/i.test(e)) return `${up}EOF`;
  if (/short read/i.test(e)) return e;
  return e.length > 26 ? `${e.slice(0, 26)}…` : e;
}

export function SNISpoofPage({
  status,
  profiles,
  socksPort,
  winDivertProgress,
  probeDoneEvent,
  scanRowEvent,
  scanDoneEvent,
  logEvent,
  onStatusChange,
  onReloadWorkspace,
}: SNISpoofPageProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const [subTab, setSubTab] = useState<SubTab>("dash");
  const [meta, setMeta] = useState<SNISpoofProxyMeta | null>(null);
  const [cfg, setCfg] = useState<SNISpoofProxyConfig | null>(null);
  const [destText, setDestText] = useState("{}");
  const [sniInput, setSniInput] = useState("");
  const [savedProfiles, setSavedProfiles] = useState<string[]>([]);
  const [selectedSavedProf, setSelectedSavedProf] = useState("");
  const [newSavedProfName, setNewSavedProfName] = useState("");

  // Live service & driver state
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [installingDriver, setInstallingDriver] = useState(false);
  const [elevating, setElevating] = useState(false);

  // Quick-connect C2Ray profile state
  const compatibleProfiles = useMemo(
    () =>
      profiles.filter((p) => {
        const proto = (p.protocol || "").toLowerCase();
        return !p.is_custom && (proto === "vless" || proto === "vmess" || proto === "trojan");
      }),
    [profiles],
  );
  const [quickProfileId, setQuickProfileId] = useState<string>("");
  const [quickStartSvc, setQuickStartSvc] = useState(true);
  const [quickDisableFrag, setQuickDisableFrag] = useState(true);
  const [quickActivate, setQuickActivate] = useState(true);
  const [applyingQuick, setApplyingQuick] = useState(false);

  // Throughput rate estimate
  const lastBytesRef = useRef<{ bytes: number; at: number }>({ bytes: 0, at: 0 });
  const [rateMbps, setRateMbps] = useState(0);

  // Probe state
  const [prIP, setPrIP] = useState("104.17.148.22");
  const [prPort, setPrPort] = useState(443);
  const [prSuite, setPrSuite] = useState("default");
  const [prTargetSNI, setPrTargetSNI] = useState("pages.dev");
  const [prDecoySNI, setPrDecoySNI] = useState("www.speedtest.net");
  const [prRepeat, setPrRepeat] = useState(1);
  const [prPayload, setPrPayload] = useState("clienthello");
  const [probeRows, setProbeRows] = useState<SNISpoofProxyProbeResult[]>([]);
  const [probeMsg, setProbeMsg] = useState("");

  // Scan-SNI state
  const [scResolveEach, setScResolveEach] = useState(true);
  const [scIP, setScIP] = useState("104.17.148.22");
  const [scSocks5, setScSocks5] = useState(`127.0.0.1:${socksPort || 1088}`);
  const [scDrop, setScDrop] = useState("md5sig+d222@10ms");
  const [scDownBytes, setScDownBytes] = useState(2000000);
  const [scUpBytes, setScUpBytes] = useState(500000);
  const [scTimeout, setScTimeout] = useState(14000);
  const [scPayload, setScPayload] = useState("clienthello");
  const [scCandidates, setScCandidates] = useState("");
  const [scanRows, setScanRows] = useState<SNISpoofProxyScanRowEvent[]>([]);
  const [scanPassed, setScanPassed] = useState<string[]>([]);
  const [scanMsg, setScanMsg] = useState("");

  // Logs state
  const [logs, setLogs] = useState<SNISpoofProxyLogEntry[]>([]);
  const [logLevel, setLogLevel] = useState("ALL");
  const [logSearch, setLogSearch] = useState("");
  const [logPaused, setLogPaused] = useState(false);
  const logBoxRef = useRef<HTMLDivElement | null>(null);

  // Sync quick-profile default selection
  useEffect(() => {
    if (!quickProfileId && compatibleProfiles.length > 0) {
      const active = compatibleProfiles.find((p) => p.is_active);
      setQuickProfileId(String((active ?? compatibleProfiles[0]).id));
    }
  }, [compatibleProfiles, quickProfileId]);

  useEffect(() => {
    setScSocks5((prev) => (prev ? prev : `127.0.0.1:${socksPort || 1088}`));
  }, [socksPort]);

  const applyConfigToForm = useCallback((loaded: SNISpoofProxyConfig) => {
    setCfg(loaded);
    setDestText(JSON.stringify(loaded.destinations || {}, null, 2));
    const targetAddr = loaded.target || loaded.fallback || "104.17.148.22:443";
    const ipOnly = targetAddr.split(":")[0];
    if (ipOnly) {
      setPrIP(ipOnly);
      setScIP(ipOnly);
    }
    if (loaded.spoof?.sni_pool?.[0]) {
      setPrDecoySNI(loaded.spoof.sni_pool[0]);
    }
    if (loaded.spoof?.probe_target_sni) {
      setPrTargetSNI(loaded.spoof.probe_target_sni);
    }
  }, []);

  const loadInitial = useCallback(async () => {
    try {
      const [m, c, st, profs, logRes] = await Promise.all([
        api.getSNISpoofProxyMeta(),
        api.getSNISpoofProxyConfig(),
        api.getSNISpoofProxyStatus(),
        api.listSNISpoofProxyProfiles(),
        api.getSNISpoofProxyLogs(),
      ]);
      setMeta(m);
      applyConfigToForm(c);
      onStatusChange(st);
      setSavedProfiles(profs.profiles || []);
      if ((profs.profiles || []).length > 0) {
        setSelectedSavedProf(profs.profiles[0]);
      }
      setLogs(logRes.logs || []);
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }, [applyConfigToForm, onStatusChange, pushToast]);

  useEffect(() => {
    void loadInitial();
  }, [loadInitial]);

  // Throughput estimate
  useEffect(() => {
    const down = status?.stats?.bytes_down ?? 0;
    const now = Date.now();
    if (lastBytesRef.current.at > 0 && now > lastBytesRef.current.at && down >= lastBytesRef.current.bytes) {
      const mbps = ((down - lastBytesRef.current.bytes) * 8) / ((now - lastBytesRef.current.at) * 1000);
      setRateMbps(mbps);
    }
    lastBytesRef.current = { bytes: down, at: now };
  }, [status?.stats?.bytes_down]);

  // WS live events
  useEffect(() => {
    if (!logEvent) return;
    setLogs((prev) => [...prev.slice(-499), logEvent]);
  }, [logEvent]);

  useEffect(() => {
    if (!logPaused && logBoxRef.current) {
      logBoxRef.current.scrollTop = logBoxRef.current.scrollHeight;
    }
  }, [logs, logPaused]);

  useEffect(() => {
    if (!probeDoneEvent) return;
    if (probeDoneEvent.error) {
      setProbeMsg(t("snispoofProxy.probeErr", { error: probeDoneEvent.error }));
      pushToast(probeDoneEvent.error, "error");
      return;
    }
    const rows = probeDoneEvent.results || [];
    const winners = probeDoneEvent.winners || [];
    setProbeRows(rows);
    setProbeMsg(
      t("snispoofProxy.probeDone", {
        total: rows.length,
        winners: winners.length,
      }),
    );
  }, [probeDoneEvent, pushToast, t]);

  useEffect(() => {
    if (!scanRowEvent) return;
    setScanRows((prev) => [...prev, scanRowEvent]);
    setScanMsg(
      t("snispoofProxy.scanProgress", {
        index: scanRowEvent.index,
        total: scanRowEvent.total,
        sni: scanRowEvent.result.SNI,
        ip: scanRowEvent.result.TargetIP || "-",
      }),
    );
  }, [scanRowEvent, t]);

  useEffect(() => {
    if (!scanDoneEvent) return;
    const passed = scanDoneEvent.passed || [];
    setScanPassed(passed);
    setScanMsg(
      scanDoneEvent.error
        ? t("snispoofProxy.scanErr", { error: scanDoneEvent.error })
        : t("snispoofProxy.scanDone", { count: passed.length }),
    );
  }, [scanDoneEvent, t]);

  async function handleStart() {
    setBusyAction("start");
    try {
      const st = await api.startSNISpoofProxy();
      onStatusChange(st);
      pushToast(t("snispoofProxy.toastStarted"), "success");
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setBusyAction(null);
    }
  }

  async function handleStop() {
    setBusyAction("stop");
    try {
      const st = await api.stopSNISpoofProxy();
      onStatusChange(st);
      pushToast(t("snispoofProxy.toastStopped"), "info");
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRestart() {
    setBusyAction("restart");
    try {
      const st = await api.restartSNISpoofProxy();
      onStatusChange(st);
      pushToast(t("snispoofProxy.toastRestarted"), "success");
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setBusyAction(null);
    }
  }

  async function handleInstallDriver() {
    setInstallingDriver(true);
    try {
      const res = await api.installSNISpoofProxyDriver();
      onStatusChange(res.status);
      pushToast(
        res.capabilities.os === "windows"
          ? t("snispoofProxy.toastWinDivertInstalled")
          : t("snispoofProxy.toastNfqueueVerified"),
        "success",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingDriver(false);
    }
  }

  async function handleElevateAdmin() {
    setElevating(true);
    try {
      const res = await api.elevateTUN();
      if (res.already_elevated) {
        onStatusChange(await api.getSNISpoofProxyStatus());
        pushToast(t("snispoofProxy.toastAlreadyAdmin"), "success");
        return;
      }
      if (res.restarting) {
        pushToast(t("snispoofProxy.toastElevating"), "info");
        for (let i = 0; i < 20; i++) {
          await new Promise((r) => setTimeout(r, 800));
          try {
            const fresh = await api.getSNISpoofProxyStatus();
            if (fresh.capabilities.admin_privileges) {
              onStatusChange(fresh);
              pushToast(t("snispoofProxy.toastAdminReady"), "success");
              return;
            }
          } catch {
            // transient while port hands off
          }
        }
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setElevating(false);
    }
  }

  async function handleSaveConfig(restart: boolean, overrideCfg?: SNISpoofProxyConfig) {
    const base = overrideCfg ?? cfg;
    if (!base) return;
    try {
      let parsedDest = base.destinations || {};
      if (!overrideCfg) {
        parsedDest = destText.trim() ? (JSON.parse(destText) as Record<string, string>) : {};
      }
      const next: SNISpoofProxyConfig = {
        ...base,
        fallback: base.target || base.fallback || "",
        destinations: parsedDest,
      };
      const res = await api.updateSNISpoofProxyConfig(next, restart);
      applyConfigToForm(res.config);
      onStatusChange(res.status);
      pushToast(
        restart ? t("snispoofProxy.toastConfigApplied") : t("snispoofProxy.toastConfigSaved"),
        "success",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleQuickConnect() {
    if (!quickProfileId) return;
    setApplyingQuick(true);
    try {
      const res = await api.applySNISpoofProxyToProfile({
        profile_id: Number(quickProfileId),
        start_service: quickStartSvc,
        activate_profile: quickActivate,
        disable_fragment: quickDisableFrag,
      });
      onStatusChange(res.status);
      await onReloadWorkspace();
      pushToast(
        t("snispoofProxy.toastQuickConnected", { name: res.profile.remark }),
        "success",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setApplyingQuick(false);
    }
  }

  const caps = status?.capabilities;
  const listenPort = (status?.listen || cfg?.listen || "127.0.0.1:40443").split(":").pop() || "40443";
  const allRotateModes = meta?.default_rotate_ttl_pool?.length
    ? meta.default_rotate_ttl_pool
    : [
        "md5sig+d222",
        "ipopt-ra+d222",
        "ipopt-rr+d222",
        "ipopt-ts+d222",
        "ipopt-sec+d222",
        "ipopt-ts36+d222",
        "ipopt-rr39+d222",
        "ttl:9+d222",
        "ttl:10+d222",
      ];
  const payloadModes = meta?.payload_modes?.length ? meta.payload_modes : ["clienthello", "hex", "http"];

  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return logs.filter((l) => {
      if (logLevel !== "ALL" && l.level !== logLevel) return false;
      if (!q) return true;
      const attrs = l.attrs ? JSON.stringify(l.attrs) : "";
      return `${l.time} ${l.level} ${l.msg} ${attrs}`.toLowerCase().includes(q);
    });
  }, [logs, logLevel, logSearch]);

  return (
    <div className="space-y-5">
      {/* Header & Service Controls */}
      <div className="glass-elevated flex flex-wrap items-center justify-between gap-4 rounded-2xl p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-400 ring-1 ring-cyan-400/30">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
                SNI-spoof
              </h1>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                  status?.starting
                    ? "bg-amber-500/15 text-amber-400 ring-1 ring-amber-400/30"
                    : status?.running
                      ? "bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-400/30"
                      : "bg-rose-500/15 text-rose-400 ring-1 ring-rose-400/30"
                }`}
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    status?.starting
                      ? "bg-amber-400"
                      : status?.running
                        ? "bg-emerald-400"
                        : "bg-rose-400"
                  }`}
                />
                {status?.starting
                  ? t("snispoofProxy.statusStarting")
                  : status?.running
                    ? t("snispoofProxy.statusRunning")
                    : t("snispoofProxy.statusStopped")}
              </span>
              {caps?.backend && (
                <span className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
                  {caps.backend} ({caps.os}/{caps.arch})
                </span>
              )}
            </div>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              {t("snispoofProxy.subtitle")}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={Boolean(status?.running || status?.starting || status?.scan_running || busyAction)}
            onClick={() => void handleStart()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-45"
          >
            {busyAction === "start" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            {t("snispoofProxy.btnStart")}
          </button>
          <button
            type="button"
            disabled={Boolean((!status?.running && !status?.starting) || busyAction)}
            onClick={() => void handleStop()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-45"
          >
            {busyAction === "stop" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Square className="h-3.5 w-3.5" />}
            {t("snispoofProxy.btnStop")}
          </button>
          <button
            type="button"
            disabled={Boolean(busyAction)}
            onClick={() => void handleRestart()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] transition hover:border-[var(--border-strong)] disabled:opacity-45"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busyAction === "restart" ? "animate-spin" : ""}`} />
            {t("snispoofProxy.btnRestart")}
          </button>
        </div>
      </div>

      {/* OS / Driver Preflight Banner */}
      {caps && !caps.supported && (
        <div className="rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <div className="space-y-1">
                <p className="font-semibold text-amber-200">
                  {t("snispoofProxy.preflightIncomplete")}
                </p>
                <p className="text-[var(--text-secondary)]">{caps.reason}</p>
                {caps.hints && caps.hints.length > 0 && (
                  <ul className="list-inside list-disc space-y-0.5 pt-1 text-[var(--text-muted)]">
                    {caps.hints.map((h, i) => (
                      <li key={i} className="font-mono text-[11px]">
                        {h}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {caps.can_install_driver && (
                <button
                  type="button"
                  disabled={installingDriver}
                  onClick={() => void handleInstallDriver()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-3 py-1.5 font-semibold text-white transition hover:bg-cyan-500 disabled:opacity-50"
                >
                  {installingDriver ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
                  {t("snispoofProxy.btnInstallWinDivert")}
                </button>
              )}
              {caps.os === "linux" && (
                <button
                  type="button"
                  disabled={installingDriver}
                  onClick={() => void handleInstallDriver()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-amber-400/35 bg-amber-500/15 px-3 py-1.5 font-semibold text-amber-200 transition hover:bg-amber-500/25 disabled:opacity-50"
                >
                  {installingDriver ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                  {t("snispoofProxy.btnRecheckLinux")}
                </button>
              )}
              {caps.can_elevate && (
                <button
                  type="button"
                  disabled={elevating}
                  onClick={() => void handleElevateAdmin()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-amber-600 px-3 py-1.5 font-semibold text-white transition hover:bg-amber-500 disabled:opacity-50"
                >
                  {elevating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
                  {t("snispoofProxy.btnElevateAdmin")}
                </button>
              )}
            </div>
          </div>

          {installingDriver && winDivertProgress && (
            <div className="mt-3 space-y-1">
              <div className="flex justify-between text-[11px] text-[var(--text-secondary)]">
                <span>{winDivertProgress.message || winDivertProgress.stage}</span>
                <span>{Math.round(winDivertProgress.percent || 0)}%</span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-muted)]">
                <div
                  className="h-full bg-cyan-400 transition-all"
                  style={{ width: `${Math.min(100, Math.round(winDivertProgress.percent || 0))}%` }}
                />
              </div>
            </div>
          )}
        </div>
      )}

      {caps?.supported && (
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--text-secondary)]">
          <span className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/12 px-2.5 py-1 font-medium text-emerald-400 ring-1 ring-emerald-500/25">
            <CheckCircle2 className="h-3.5 w-3.5" />
            {caps.os === "windows"
              ? t("snispoofProxy.readyWindows", { ver: caps.driver_version || "2.2.2" })
              : t("snispoofProxy.readyLinux", { backend: caps.backend })}
          </span>
          {caps.driver_dir && (
            <span className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 font-mono">
              {caps.driver_dir}
            </span>
          )}
        </div>
      )}

      {status?.last_error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{t("snispoofProxy.errorPrefix", { error: status.last_error })}</span>
        </div>
      )}

      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap gap-1.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5">
        {(
          [
            ["dash", t("snispoofProxy.tabDash")],
            ["config", t("snispoofProxy.tabConfig")],
            ["probe", t("snispoofProxy.tabProbe")],
            ["scan", t("snispoofProxy.tabScan")],
            ["logs", t("snispoofProxy.tabLogs")],
          ] as Array<[SubTab, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setSubTab(id)}
            className={`rounded-xl px-3.5 py-2 text-xs font-semibold transition ${
              subTab === id
                ? "bg-cyan-500/20 text-[var(--text-primary)] ring-1 ring-cyan-400/40"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: DASHBOARD */}
      {subTab === "dash" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="glass-elevated rounded-2xl p-4">
              <div className="text-xs text-[var(--text-muted)]">{t("snispoofProxy.kpiListenTitle")}</div>
              <div className="mt-1 font-mono text-sm font-bold text-[var(--text-primary)]" dir="ltr">
                {status?.listen || "127.0.0.1:40443"}
              </div>
              <div className="mt-0.5 font-mono text-xs text-[var(--text-secondary)]" dir="ltr">
                → {status?.target || "-"}
              </div>
            </div>
            <div className="glass-elevated rounded-2xl p-4">
              <div className="text-xs text-[var(--text-muted)]">{t("snispoofProxy.kpiMethodTitle")}</div>
              <div className="mt-1 font-mono text-sm font-bold text-cyan-400" dir="ltr">
                {status?.active_spec || status?.drop_mode || "-"}
              </div>
              <div className="mt-0.5 text-xs text-[var(--text-secondary)]">
                {t("snispoofProxy.kpiUptime", { uptime: fmtUptime(status?.uptime_sec || 0) })}
              </div>
            </div>
            <div className="glass-elevated rounded-2xl p-4">
              <div className="text-xs text-[var(--text-muted)]">{t("snispoofProxy.kpiConnsTitle")}</div>
              <div className="mt-1 inline-flex items-center gap-1.5 font-mono text-sm font-bold text-[var(--text-primary)]">
                <span dir="ltr">{status?.stats?.active_conns || 0}</span>
                <span className="text-[var(--text-muted)]">/</span>
                <span dir="ltr">{status?.stats?.total_conns || 0}</span>
              </div>
              <div className="mt-0.5 text-xs text-[var(--text-secondary)]">
                {t("snispoofProxy.kpiConnsSub", {
                  ok: status?.stats?.success_conns || 0,
                  err: status?.stats?.error_conns || 0,
                })}
              </div>
            </div>
            <div className="glass-elevated rounded-2xl p-4">
              <div className="text-xs text-[var(--text-muted)]">{t("snispoofProxy.kpiTrafficTitle")}</div>
              <div className="mt-1 inline-flex items-center gap-1.5 font-mono text-sm font-bold text-[var(--text-primary)]">
                <span dir="ltr">{fmtBytes(status?.stats?.bytes_down || 0)}</span>
                <span className="text-[var(--text-muted)]">/</span>
                <span dir="ltr">{fmtBytes(status?.stats?.bytes_up || 0)}</span>
              </div>
              <div className="mt-0.5 font-mono text-xs text-emerald-400" dir="ltr">
                {rateMbps.toFixed(2)} Mbps
              </div>
            </div>
          </div>

          {/* Quick-Connect C2Ray Profile Card */}
          <div className="glass-elevated rounded-2xl p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-bold text-[var(--text-primary)]">
                  <Zap className="h-4 w-4 text-cyan-400" />
                  {t("snispoofProxy.quickTitle")}
                </h2>
                <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                  {t("snispoofProxy.quickDesc", { listen: status?.listen || "127.0.0.1:40443" })}
                </p>
              </div>
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-3">
              <select
                value={quickProfileId}
                onChange={(e) => setQuickProfileId(e.target.value)}
                className="min-w-[220px] flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 text-xs text-[var(--text-primary)]"
              >
                {compatibleProfiles.length === 0 ? (
                  <option value="">{t("snispoofProxy.quickNoProfiles")}</option>
                ) : (
                  compatibleProfiles.map((p) => (
                    <option key={p.id} value={String(p.id)}>
                      {p.remark} ({p.protocol.toUpperCase()} — {p.address}:{p.port})
                    </option>
                  ))
                )}
              </select>
              <label className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={quickStartSvc}
                  onChange={(e) => setQuickStartSvc(e.target.checked)}
                />
                {t("snispoofProxy.quickOptStart")}
              </label>
              <label className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={quickDisableFrag}
                  onChange={(e) => setQuickDisableFrag(e.target.checked)}
                />
                {t("snispoofProxy.quickOptDisableFrag")}
              </label>
              <label className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={quickActivate}
                  onChange={(e) => setQuickActivate(e.target.checked)}
                />
                {t("snispoofProxy.quickOptActivate")}
              </label>
              <button
                type="button"
                disabled={!quickProfileId || applyingQuick}
                onClick={() => void handleQuickConnect()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-cyan-500 disabled:opacity-45"
              >
                {applyingQuick ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
                {t("snispoofProxy.quickApplyBtn")}
              </button>
            </div>
          </div>

          {/* Rotator Health Table */}
          <div className="glass-elevated rounded-2xl p-4">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-sm font-bold text-[var(--text-primary)]">
                <Activity className="h-4 w-4 text-emerald-400" />
                {t("snispoofProxy.rotatorTitle")}
              </h2>
              <button
                type="button"
                onClick={() =>
                  void api
                    .resetSNISpoofProxyRotator()
                    .then((st) => {
                      onStatusChange(st);
                      pushToast(t("snispoofProxy.toastRotatorReset"), "info");
                    })
                    .catch((e: Error) => pushToast(e.message, "error"))
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {t("snispoofProxy.rotatorResetBtn")}
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                    <th className="py-2 pe-3">{t("snispoofProxy.colStrategy")}</th>
                    <th className="py-2 pe-3">{t("snispoofProxy.colWeight")}</th>
                    <th className="py-2 pe-3">{t("snispoofProxy.colSuccess")}</th>
                    <th className="py-2 pe-3">{t("snispoofProxy.colFailures")}</th>
                    <th className="py-2 pe-3">{t("snispoofProxy.colConsecFails")}</th>
                    <th className="py-2">{t("snispoofProxy.colStatus")}</th>
                  </tr>
                </thead>
                <tbody>
                  {!status?.rotator || status.rotator.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-4 text-center text-[var(--text-muted)]">
                        {t("snispoofProxy.rotatorEmpty")}
                      </td>
                    </tr>
                  ) : (
                    status.rotator.map((r) => (
                      <tr key={r.Name} className="border-b border-[var(--border-subtle)]/50">
                        <td className="py-2 pr-3 font-mono text-[var(--text-primary)]">{r.Name}</td>
                        <td className="py-2 pr-3">
                          <div className="flex items-center gap-2">
                            <div className="h-1.5 w-20 overflow-hidden rounded-full bg-[var(--bg-muted)]">
                              <div
                                className="h-full bg-cyan-400"
                                style={{ width: `${Math.min(100, r.Weight)}%` }}
                              />
                            </div>
                            <span className="font-mono">{r.Weight}</span>
                          </div>
                        </td>
                        <td className="py-2 pr-3 font-mono text-emerald-400">{r.Successes}</td>
                        <td className={`py-2 pr-3 font-mono ${r.Failures ? "text-rose-400" : "text-[var(--text-muted)]"}`}>
                          {r.Failures}
                        </td>
                        <td className="py-2 pr-3 font-mono">{r.ConsecutiveFails}</td>
                        <td className="py-2">
                          <span
                            className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                              r.OnCooldown
                                ? "bg-amber-500/15 text-amber-400"
                                : "bg-emerald-500/15 text-emerald-400"
                            }`}
                          >
                            {r.OnCooldown ? "Cooldown" : "Active"}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: CONFIG & METHODS */}
      {subTab === "config" && cfg && (
        <div className="space-y-4">
          {/* Saved Profiles */}
          <div className="glass-elevated flex flex-wrap items-center justify-between gap-3 rounded-2xl p-4">
            <h2 className="text-sm font-bold text-[var(--text-primary)]">{t("snispoofProxy.profilesTitle")}</h2>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedSavedProf}
                onChange={(e) => setSelectedSavedProf(e.target.value)}
                className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs"
              >
                {savedProfiles.length === 0 ? (
                  <option value="">{t("snispoofProxy.profilesEmpty")}</option>
                ) : (
                  savedProfiles.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))
                )}
              </select>
              <button
                type="button"
                disabled={!selectedSavedProf}
                onClick={() =>
                  void api
                    .loadSNISpoofProxyProfile(selectedSavedProf, true)
                    .then((res) => {
                      applyConfigToForm(res.config);
                      onStatusChange(res.status);
                      pushToast(t("snispoofProxy.toastProfileLoaded", { name: selectedSavedProf }), "success");
                    })
                    .catch((e: Error) => pushToast(e.message, "error"))
                }
                className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-semibold hover:border-[var(--border-strong)] disabled:opacity-45"
              >
                {t("snispoofProxy.btnLoad")}
              </button>
              <input
                type="text"
                placeholder={t("snispoofProxy.profileNamePlaceholder")}
                value={newSavedProfName}
                onChange={(e) => setNewSavedProfName(e.target.value)}
                className="w-36 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs"
              />
              <button
                type="button"
                onClick={() => {
                  const name = newSavedProfName.trim();
                  if (!name) return pushToast(t("snispoofProxy.toastProfileNameRequired"), "error");
                  void api
                    .saveSNISpoofProxyProfile(name, cfg)
                    .then((res) => {
                      setSavedProfiles(res.profiles || []);
                      setSelectedSavedProf(name);
                      setNewSavedProfName("");
                      pushToast(t("snispoofProxy.toastProfileSaved", { name }), "success");
                    })
                    .catch((e: Error) => pushToast(e.message, "error"));
                }}
                className="rounded-xl bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                {t("snispoofProxy.btnSave")}
              </button>
              <button
                type="button"
                disabled={!selectedSavedProf}
                onClick={() =>
                  void api
                    .deleteSNISpoofProxyProfile(selectedSavedProf)
                    .then((res) => {
                      const next = res.profiles || [];
                      setSavedProfiles(next);
                      setSelectedSavedProf(next[0] || "");
                      pushToast(t("snispoofProxy.toastProfileDeleted", { name: selectedSavedProf }), "info");
                    })
                    .catch((e: Error) => pushToast(e.message, "error"))
                }
                className="rounded-xl bg-rose-600/80 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-45"
              >
                {t("snispoofProxy.btnDelete")}
              </button>
            </div>
          </div>

          {/* Listen & Target */}
          <div className="glass-elevated grid grid-cols-1 gap-4 rounded-2xl p-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                {t("snispoofProxy.listenLabel")} (<span className="font-mono">listen</span>)
              </label>
              <input
                type="text"
                dir="ltr"
                value={cfg.listen}
                onChange={(e) => setCfg({ ...cfg, listen: e.target.value })}
                className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 font-mono text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                {t("snispoofProxy.targetLabel")} (<span className="font-mono">target</span>)
              </label>
              <input
                type="text"
                dir="ltr"
                placeholder="104.17.148.22:443"
                value={cfg.target || cfg.fallback || ""}
                onChange={(e) => setCfg({ ...cfg, target: e.target.value, fallback: e.target.value })}
                className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 font-mono text-xs"
              />
            </div>
          </div>

          {/* Strategy Selector */}
          <div className="glass-elevated space-y-4 rounded-2xl p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-bold text-[var(--text-primary)]">{t("snispoofProxy.strategyTitle")}</h2>
              <span className="text-xs text-[var(--text-secondary)]">
                {t("snispoofProxy.strategySelected")} <b className="font-mono text-cyan-400" dir="ltr">{cfg.spoof.drop_mode}</b>
              </span>
            </div>

            <div className="space-y-3">
              {STRATEGY_GROUPS.map((g) => (
                <div key={g.catKey} className="space-y-1.5">
                  <div className="text-xs font-semibold text-[var(--text-secondary)]">
                    {t(g.catKey)} <span className="font-normal text-[var(--text-muted)]">— {t(g.noteKey)}</span>
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                    {g.items.map(([val, descKey]) => {
                      const active = cfg.spoof.drop_mode === val;
                      return (
                        <button
                          key={val}
                          type="button"
                          onClick={() =>
                            setCfg({ ...cfg, spoof: { ...cfg.spoof, drop_mode: val } })
                          }
                          className={`flex flex-col items-start rounded-xl border p-2.5 text-start transition ${
                            active
                              ? "border-cyan-400/60 bg-cyan-500/15"
                              : "border-[var(--border-subtle)] bg-[var(--bg-muted)] hover:border-[var(--border-strong)]"
                          }`}
                        >
                          <span className="font-mono text-xs font-bold text-[var(--text-primary)]" dir="ltr">
                            {val}
                          </span>
                          <span className="mt-0.5 text-[11px] text-[var(--text-secondary)]">
                            {t(descKey)}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>

            <div>
              <label className="mb-1 block text-xs text-[var(--text-secondary)]">
                {t("snispoofProxy.dropModeCustomLabel")} (<span className="font-mono">drop_mode</span>)
              </label>
              <input
                type="text"
                dir="ltr"
                value={cfg.spoof.drop_mode}
                onChange={(e) =>
                  setCfg({ ...cfg, spoof: { ...cfg.spoof, drop_mode: e.target.value } })
                }
                className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 font-mono text-xs"
              />
            </div>
          </div>

          {/* SNI Pool */}
          <div className="glass-elevated space-y-3 rounded-2xl p-4">
            <h2 className="text-sm font-bold text-[var(--text-primary)]">
              {t("snispoofProxy.sniPoolTitle")} (<span className="font-mono text-xs text-[var(--text-muted)]">sni_pool</span>)
            </h2>
            <div className="flex flex-wrap gap-2">
              {cfg.spoof.sni_pool.map((sni, idx) => (
                <span
                  key={`${sni}-${idx}`}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-500/12 px-2.5 py-1 font-mono text-xs text-[var(--text-primary)]"
                >
                  {sni}
                  <button
                    type="button"
                    onClick={() =>
                      setCfg({
                        ...cfg,
                        spoof: {
                          ...cfg.spoof,
                          sni_pool: cfg.spoof.sni_pool.filter((_, i) => i !== idx),
                        },
                      })
                    }
                    className="text-rose-400 hover:text-rose-300"
                  >
                    ×
                  </button>
                </span>
              ))}
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                dir="ltr"
                placeholder="www.speedtest.net"
                value={sniInput}
                onChange={(e) => setSniInput(e.target.value)}
                className="max-w-xs flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
              />
              <button
                type="button"
                onClick={() => {
                  const v = sniInput.trim();
                  if (v && !cfg.spoof.sni_pool.includes(v)) {
                    setCfg({
                      ...cfg,
                      spoof: { ...cfg.spoof, sni_pool: [...cfg.spoof.sni_pool, v] },
                    });
                  }
                  setSniInput("");
                }}
                className="rounded-xl bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                {t("snispoofProxy.btnAdd")}
              </button>
            </div>
          </div>

          {/* Core Spoof Params + Advanced */}
          <div className="glass-elevated space-y-4 rounded-2xl p-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">
                  {t("snispoofProxy.splitModeLabel")} (<span className="font-mono">d222_split_mode</span>)
                </label>
                <select
                  dir="ltr"
                  value={cfg.spoof.d222_split_mode || "sni"}
                  onChange={(e) =>
                    setCfg({ ...cfg, spoof: { ...cfg.spoof, d222_split_mode: e.target.value } })
                  }
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 font-mono text-xs"
                >
                  <option value="sni">{t("snispoofProxy.splitModeSni")}</option>
                  <option value="decoy">{t("snispoofProxy.splitModeDecoy")}</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">
                  {t("snispoofProxy.settleLabel")}
                </label>
                <div className="flex gap-2">
                  <input
                    type="number"
                    min={0}
                    max={2000}
                    value={cfg.spoof.settle_min_ms}
                    onChange={(e) =>
                      setCfg({ ...cfg, spoof: { ...cfg.spoof, settle_min_ms: Number(e.target.value) } })
                    }
                    className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 font-mono text-xs"
                  />
                  <input
                    type="number"
                    min={0}
                    max={2000}
                    value={cfg.spoof.settle_max_ms}
                    onChange={(e) =>
                      setCfg({ ...cfg, spoof: { ...cfg.spoof, settle_max_ms: Number(e.target.value) } })
                    }
                    className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 font-mono text-xs"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">{t("snispoofProxy.logLevelLabel")}</label>
                <select
                  dir="ltr"
                  value={cfg.log.level || "info"}
                  onChange={(e) => setCfg({ ...cfg, log: { ...cfg.log, level: e.target.value } })}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 font-mono text-xs"
                >
                  <option value="info">info</option>
                  <option value="debug">debug</option>
                  <option value="warn">warn</option>
                  <option value="error">error</option>
                </select>
              </div>
            </div>

            <details className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/50 p-3">
              <summary className="cursor-pointer text-xs font-semibold text-[var(--text-primary)]">
                {t("snispoofProxy.advancedTitle")}
              </summary>
              <div className="mt-3 space-y-4">
                <div>
                  <div className="mb-1.5 text-xs text-[var(--text-secondary)]">
                    {t("snispoofProxy.rotatePoolLabel")} (<span className="font-mono">rotate_pool</span>)
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {allRotateModes.map((m) => {
                      const pool = cfg.spoof.rotate_pool || [];
                      const checked = pool.includes(m);
                      return (
                        <label
                          key={m}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 font-mono text-[11px]"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              const nextPool = e.target.checked
                                ? [...pool, m]
                                : pool.filter((x) => x !== m);
                              setCfg({ ...cfg, spoof: { ...cfg.spoof, rotate_pool: nextPool } });
                            }}
                          />
                          {m}
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div>
                  <div className="mb-1.5 text-xs text-[var(--text-secondary)]">
                    {t("snispoofProxy.payloadPoolLabel")} (<span className="font-mono">payload_pool</span>)
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {payloadModes.map((m) => {
                      const pool = cfg.spoof.payload_pool || [];
                      const checked = pool.includes(m);
                      return (
                        <label
                          key={m}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 font-mono text-[11px]"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              const nextPool = e.target.checked
                                ? [...pool, m]
                                : pool.filter((x) => x !== m);
                              setCfg({ ...cfg, spoof: { ...cfg.spoof, payload_pool: nextPool } });
                            }}
                          />
                          {m}
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs text-[var(--text-secondary)]">{t("snispoofProxy.baseTtlLabel")}</label>
                    <input
                      type="number"
                      min={1}
                      max={64}
                      value={cfg.spoof.ttl}
                      onChange={(e) =>
                        setCfg({ ...cfg, spoof: { ...cfg.spoof, ttl: Number(e.target.value) } })
                      }
                      className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-[var(--text-secondary)]">TTL Min / Max</label>
                    <div className="flex gap-2">
                      <input
                        type="number"
                        value={cfg.spoof.ttl_min}
                        onChange={(e) =>
                          setCfg({ ...cfg, spoof: { ...cfg.spoof, ttl_min: Number(e.target.value) } })
                        }
                        className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                      />
                      <input
                        type="number"
                        value={cfg.spoof.ttl_max}
                        onChange={(e) =>
                          setCfg({ ...cfg, spoof: { ...cfg.spoof, ttl_max: Number(e.target.value) } })
                        }
                        className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-[var(--text-secondary)]">Timeout (ms)</label>
                    <input
                      type="number"
                      min={500}
                      value={cfg.timeout_ms}
                      onChange={(e) => setCfg({ ...cfg, timeout_ms: Number(e.target.value) })}
                      className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-[var(--text-secondary)]">Inject Delay Min / Max (ms)</label>
                    <div className="flex gap-2">
                      <input
                        type="number"
                        value={cfg.spoof.inject_delay_min_ms}
                        onChange={(e) =>
                          setCfg({
                            ...cfg,
                            spoof: { ...cfg.spoof, inject_delay_min_ms: Number(e.target.value) },
                          })
                        }
                        className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                      />
                      <input
                        type="number"
                        value={cfg.spoof.inject_delay_max_ms}
                        onChange={(e) =>
                          setCfg({
                            ...cfg,
                            spoof: { ...cfg.spoof, inject_delay_max_ms: Number(e.target.value) },
                          })
                        }
                        className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-[var(--text-secondary)]">Payload Mode</label>
                    <select
                      dir="ltr"
                      value={cfg.spoof.payload_mode}
                      onChange={(e) =>
                        setCfg({ ...cfg, spoof: { ...cfg.spoof, payload_mode: e.target.value } })
                      }
                      className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                    >
                      <option value="clienthello">clienthello</option>
                      <option value="hex">hex</option>
                      <option value="http">http</option>
                    </select>
                  </div>
                  <div className="flex items-end pb-1">
                    <label className="inline-flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                      <input
                        type="checkbox"
                        checked={cfg.dns.enabled}
                        onChange={(e) =>
                          setCfg({ ...cfg, dns: { ...cfg.dns, enabled: e.target.checked } })
                        }
                      />
                      {t("snispoofProxy.autoDnsLabel")}
                    </label>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs text-[var(--text-secondary)]">{t("snispoofProxy.hexPayloadLabel")}</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={cfg.spoof.hex_payload}
                      onChange={(e) =>
                        setCfg({ ...cfg, spoof: { ...cfg.spoof, hex_payload: e.target.value } })
                      }
                      className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-[var(--text-secondary)]">Probe Target SNI</label>
                    <input
                      type="text"
                      dir="ltr"
                      value={cfg.spoof.probe_target_sni}
                      onChange={(e) =>
                        setCfg({ ...cfg, spoof: { ...cfg.spoof, probe_target_sni: e.target.value } })
                      }
                      className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-[var(--text-secondary)]">Linux NFQUEUE Num</label>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={cfg.spoof.queue_num ?? 222}
                      onChange={(e) =>
                        setCfg({ ...cfg, spoof: { ...cfg.spoof, queue_num: Number(e.target.value) } })
                      }
                      className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-xs text-[var(--text-secondary)]">
                    {t("snispoofProxy.destinationsLabel")} (<span className="font-mono">destinations</span> JSON)
                  </label>
                  <textarea
                    dir="ltr"
                    rows={3}
                    value={destText}
                    onChange={(e) => setDestText(e.target.value)}
                    className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2.5 font-mono text-xs"
                  />
                </div>
              </div>
            </details>

            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => void handleSaveConfig(false)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-4 py-2 text-xs font-semibold hover:border-[var(--border-strong)]"
              >
                <Save className="h-3.5 w-3.5" />
                {t("snispoofProxy.btnSaveOnly")}
              </button>
              <button
                type="button"
                onClick={() => void handleSaveConfig(true)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                {t("snispoofProxy.btnSaveApply")}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: PROBE LAB */}
      {subTab === "probe" && (
        <div className="space-y-4">
          <div className="glass-elevated space-y-4 rounded-2xl p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-bold text-[var(--text-primary)]">{t("snispoofProxy.probeTitle")}</h2>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={Boolean(status?.probe_running)}
                  onClick={() => {
                    setProbeRows([]);
                    setProbeMsg(t("snispoofProxy.probeRunning"));
                    void api
                      .runSNISpoofProxyProbe({
                        target_ip: prIP.trim(),
                        target_port: prPort || 443,
                        sni_target: prTargetSNI.trim(),
                        sni_decoy: prDecoySNI.trim(),
                        suite: prSuite,
                        repeat: prRepeat || 1,
                        payload_mode: prPayload,
                      })
                      .catch((e: Error) => pushToast(e.message, "error"));
                  }}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-45"
                >
                  {status?.probe_running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  {t("snispoofProxy.probeStartBtn")}
                </button>
                <button
                  type="button"
                  disabled={!status?.probe_running}
                  onClick={() => void api.cancelSNISpoofProxyProbe().catch(() => {})}
                  className="rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-45"
                >
                  {t("snispoofProxy.btnCancel")}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">Target IP</label>
                <input
                  type="text"
                  dir="ltr"
                  value={prIP}
                  onChange={(e) => setPrIP(e.target.value)}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">Target Port</label>
                <input
                  type="number"
                  value={prPort}
                  onChange={(e) => setPrPort(Number(e.target.value))}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">Suite</label>
                <select
                  dir="ltr"
                  value={prSuite}
                  onChange={(e) => setPrSuite(e.target.value)}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                >
                  <option value="default">{t("snispoofProxy.probeSuiteDefault")}</option>
                  <option value="ipopt-d222">ipopt-d222</option>
                  <option value="ablation">ablation</option>
                  <option value="settle">settle (0..140ms)</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">{t("snispoofProxy.probeTargetSniLabel")}</label>
                <input
                  type="text"
                  dir="ltr"
                  value={prTargetSNI}
                  onChange={(e) => setPrTargetSNI(e.target.value)}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">{t("snispoofProxy.probeDecoySniLabel")}</label>
                <input
                  type="text"
                  dir="ltr"
                  value={prDecoySNI}
                  onChange={(e) => setPrDecoySNI(e.target.value)}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">Repeat / Payload</label>
                <div className="flex gap-2">
                  <input
                    type="number"
                    min={1}
                    max={5}
                    value={prRepeat}
                    onChange={(e) => setPrRepeat(Number(e.target.value))}
                    className="w-20 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                  />
                  <select
                    dir="ltr"
                    value={prPayload}
                    onChange={(e) => setPrPayload(e.target.value)}
                    className="flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                  >
                    <option value="clienthello">clienthello</option>
                    <option value="hex">hex</option>
                  </select>
                </div>
              </div>
            </div>

            <div className="text-xs text-[var(--text-secondary)]">{probeMsg || t("snispoofProxy.probeReady")}</div>
          </div>

          <div className="glass-elevated overflow-x-auto rounded-2xl p-4">
            <table className="w-full text-start text-xs">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                  <th className="py-2 pe-3">{t("snispoofProxy.colStrategy")}</th>
                  <th className="py-2 pe-3">OK</th>
                  <th className="py-2 pe-3">SID</th>
                  <th className="py-2 pe-3">STTL</th>
                  <th className="py-2 pe-3">RST</th>
                  <th className="py-2 pe-3">ICMP</th>
                  <th className="py-2 pe-3">{t("snispoofProxy.colLatency")}</th>
                  <th className="py-2 pe-3">{t("snispoofProxy.colDetails")}</th>
                  <th className="py-2">{t("snispoofProxy.colActions")}</th>
                </tr>
              </thead>
              <tbody>
                {probeRows.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="py-4 text-center text-[var(--text-muted)]">
                      {t("snispoofProxy.probeEmpty")}
                    </td>
                  </tr>
                ) : (
                  probeRows.map((r, idx) => {
                    const ok = r.HandshakeOK && r.HostnameOK && !r.DPIReset;
                    const base = r.Strategy.replace(/#\d+$/, "");
                    const isCtrl =
                      base.startsWith("ctrl-") ||
                      base === "direct" ||
                      base.startsWith("t4-") ||
                      base === "frag-only";
                    return (
                      <tr key={`${r.Strategy}-${idx}`} className="border-b border-[var(--border-subtle)]/50">
                        <td className="py-2 pr-3 font-mono">{r.Strategy}</td>
                        <td className="py-2 pr-3">
                          <span
                            className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                              ok ? "bg-emerald-500/15 text-emerald-400" : "bg-rose-500/15 text-rose-400"
                            }`}
                          >
                            {ok ? "OK" : "FAIL"}
                          </span>
                        </td>
                        <td className="py-2 pr-3 font-mono">{r.SIDMatch || "-"}</td>
                        <td className="py-2 pr-3 font-mono">{r.ServerHelloTTL || "-"}</td>
                        <td className="py-2 pr-3 font-mono">{r.DPIReset ? `ttl=${r.RSTTTL}` : "-"}</td>
                        <td className="py-2 pr-3 font-mono">{r.ICMPInfo || "-"}</td>
                        <td className="py-2 pr-3 font-mono">{r.LatencyMs}ms</td>
                        <td className="max-w-[200px] truncate py-2 pr-3 font-mono" title={r.PeerCN || r.Err || ""}>
                          {r.PeerCN || r.Err || ""}
                        </td>
                        <td className="py-2">
                          {ok && !isCtrl && cfg && (
                            <button
                              type="button"
                              onClick={() =>
                                void handleSaveConfig(true, {
                                  ...cfg,
                                  spoof: { ...cfg.spoof, drop_mode: base },
                                })
                              }
                              className="rounded-lg bg-cyan-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-cyan-500"
                            >
                              {t("snispoofProxy.btnApply")}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: STAGE-2 SNI SCANNER */}
      {subTab === "scan" && (
        <div className="space-y-4">
          <div className="glass-elevated space-y-4 rounded-2xl p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-[var(--text-primary)]">{t("snispoofProxy.scanTitle")}</h2>
                <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                  {t("snispoofProxy.scanDesc")}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={Boolean(status?.scan_running)}
                  onClick={() => {
                    setScanRows([]);
                    setScanPassed([]);
                    setScanMsg(t("snispoofProxy.scanPreparing"));
                    const candidates = scCandidates
                      .trim()
                      .split(/[\n,]+/)
                      .map((s) => s.trim())
                      .filter(Boolean);
                    void api
                      .runSNISpoofProxyScan({
                        target_ip: scIP.trim(),
                        target_port: 443,
                        resolve_each: scResolveEach,
                        socks5: scSocks5.trim(),
                        drop_mode: scDrop.trim(),
                        payload_mode: scPayload,
                        down_bytes: scDownBytes || 2000000,
                        up_bytes: scUpBytes || 500000,
                        timeout_ms: scTimeout || 14000,
                        candidates,
                      })
                      .catch((e: Error) => pushToast(e.message, "error"));
                  }}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-45"
                >
                  {status?.scan_running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
                  {t("snispoofProxy.scanStartBtn")}
                </button>
                <button
                  type="button"
                  disabled={!status?.scan_running}
                  onClick={() => void api.cancelSNISpoofProxyScan().catch(() => {})}
                  className="rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-45"
                >
                  {t("snispoofProxy.btnCancel")}
                </button>
                <button
                  type="button"
                  disabled={scanPassed.length === 0 || !cfg}
                  onClick={() => {
                    if (!cfg) return;
                    const merged = Array.from(new Set([...cfg.spoof.sni_pool, ...scanPassed]));
                    void handleSaveConfig(true, {
                      ...cfg,
                      spoof: { ...cfg.spoof, sni_pool: merged },
                    });
                  }}
                  className="rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-45"
                >
                  {t("snispoofProxy.scanAddToPoolBtn")}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="flex items-end pb-1">
                <label className="inline-flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={scResolveEach}
                    onChange={(e) => setScResolveEach(e.target.checked)}
                  />
                  {t("snispoofProxy.scanResolveEach")}
                </label>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">{t("snispoofProxy.scanStaticIpLabel")}</label>
                <input
                  type="text"
                  dir="ltr"
                  disabled={scResolveEach}
                  value={scIP}
                  onChange={(e) => setScIP(e.target.value)}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs disabled:opacity-45"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">{t("snispoofProxy.scanSocks5Label")}</label>
                <input
                  type="text"
                  dir="ltr"
                  value={scSocks5}
                  onChange={(e) => setScSocks5(e.target.value)}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">Drop Mode</label>
                <input
                  type="text"
                  dir="ltr"
                  value={scDrop}
                  onChange={(e) => setScDrop(e.target.value)}
                  className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">{t("snispoofProxy.scanBytesLabel")}</label>
                <div className="flex gap-2">
                  <input
                    type="number"
                    value={scDownBytes}
                    onChange={(e) => setScDownBytes(Number(e.target.value))}
                    className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                  />
                  <input
                    type="number"
                    value={scUpBytes}
                    onChange={(e) => setScUpBytes(Number(e.target.value))}
                    className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-secondary)]">Timeout (ms) / Payload</label>
                <div className="flex gap-2">
                  <input
                    type="number"
                    value={scTimeout}
                    onChange={(e) => setScTimeout(Number(e.target.value))}
                    className="w-28 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                  />
                  <select
                    dir="ltr"
                    value={scPayload}
                    onChange={(e) => setScPayload(e.target.value)}
                    className="flex-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 font-mono text-xs"
                  >
                    <option value="clienthello">clienthello</option>
                    <option value="hex">hex</option>
                    <option value="http">http</option>
                  </select>
                </div>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs text-[var(--text-secondary)]">
                {t("snispoofProxy.scanCandidatesLabel")}
              </label>
              <textarea
                dir="ltr"
                rows={3}
                placeholder={"www.speedtest.net\nchess.com\nspeed.cloudflare.com=162.159.140.220"}
                value={scCandidates}
                onChange={(e) => setScCandidates(e.target.value)}
                className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-2.5 font-mono text-xs"
              />
            </div>
            <div className="text-xs text-[var(--text-secondary)]">{scanMsg || t("snispoofProxy.scanReady")}</div>
          </div>

          <div className="glass-elevated overflow-x-auto rounded-2xl p-4">
            <table className="w-full text-start text-xs">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                  <th className="py-2 pe-3">{t("snispoofProxy.colDomain")}</th>
                  <th className="py-2 pe-3">TARGET_IP</th>
                  <th className="py-2 pe-3">{t("snispoofProxy.colResult")}</th>
                  <th className="py-2 pe-3">HTTP</th>
                  <th className="py-2 pe-3">{t("snispoofProxy.colReceived")}</th>
                  <th className="py-2 pe-3">TTFB</th>
                  <th className="py-2 pe-3">Eff Mbps</th>
                  <th className="py-2 pe-3">Stream Mbps</th>
                  <th className="py-2 pe-3">Up Mbps</th>
                  <th className="py-2 pe-3">{t("snispoofProxy.colDetails")}</th>
                  <th className="py-2">{t("snispoofProxy.colActions")}</th>
                </tr>
              </thead>
              <tbody>
                {scanRows.length === 0 ? (
                  <tr>
                    <td colSpan={11} className="py-4 text-center text-[var(--text-muted)]">
                      {t("snispoofProxy.scanEmpty")}
                    </td>
                  </tr>
                ) : (
                  scanRows.map((ev, idx) => {
                    const r = ev.result;
                    const badgeCls =
                      r.Verdict === "STAGE2_PASS"
                        ? "bg-emerald-500/15 text-emerald-400"
                        : r.Verdict === "STAGE1_FAIL"
                          ? "bg-rose-500/15 text-rose-400"
                          : "bg-amber-500/15 text-amber-400";
                    return (
                      <tr key={`${r.SNI}-${idx}`} className="border-b border-[var(--border-subtle)]/50">
                        <td className="py-2 pr-3 font-mono">{r.SNI}</td>
                        <td className="py-2 pr-3 font-mono">{r.TargetIP || "-"}</td>
                        <td className="py-2 pr-3">
                          <span className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${badgeCls}`}>
                            {r.Verdict}
                          </span>
                        </td>
                        <td className="py-2 pr-3 font-mono">{r.HTTPCode || "-"}</td>
                        <td className="py-2 pr-3 font-mono">{fmtBytes(r.BytesRead || 0)}</td>
                        <td className="py-2 pr-3 font-mono">{r.TTFBMs}ms</td>
                        <td className="py-2 pr-3 font-mono">{(r.EffMbps || 0).toFixed(2)}</td>
                        <td className="py-2 pr-3 font-mono">{(r.StreamMbps || 0).toFixed(2)}</td>
                        <td className="py-2 pr-3 font-mono">{r.UpOK ? (r.UpMbps || 0).toFixed(2) : "-"}</td>
                        <td className="max-w-[160px] truncate py-2 pr-3 font-mono" title={r.Err || `${r.TotalMs}ms`}>
                          {shortScanDetail(r)}
                        </td>
                        <td className="py-2">
                          {r.Verdict === "STAGE2_PASS" && r.TargetIP && cfg && (
                            <button
                              type="button"
                              onClick={() =>
                                void handleSaveConfig(true, {
                                  ...cfg,
                                  target: `${r.TargetIP}:443`,
                                  fallback: `${r.TargetIP}:443`,
                                  spoof: { ...cfg.spoof, sni_pool: [r.SNI] },
                                })
                              }
                              className="rounded-lg bg-cyan-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-cyan-500"
                            >
                              {t("snispoofProxy.scanApplyBtn")}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 5: LIVE LOGS & XRAY SETUP */}
      {subTab === "logs" && (
        <div className="space-y-4">
          <div className="glass-elevated space-y-3 rounded-2xl p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-bold text-[var(--text-primary)]">
                <Terminal className="h-4 w-4 text-cyan-400" />
                {t("snispoofProxy.logsTitle")}
              </h2>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  dir="ltr"
                  value={logLevel}
                  onChange={(e) => setLogLevel(e.target.value)}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1.5 font-mono text-xs"
                >
                  <option value="ALL">ALL</option>
                  <option value="DEBUG">DEBUG</option>
                  <option value="INFO">INFO</option>
                  <option value="WARN">WARN</option>
                  <option value="ERROR">ERROR</option>
                </select>
                <input
                  type="text"
                  placeholder={t("snispoofProxy.logsSearchPlaceholder")}
                  value={logSearch}
                  onChange={(e) => setLogSearch(e.target.value)}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs"
                />
                <button
                  type="button"
                  onClick={() => setLogPaused((v) => !v)}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs"
                >
                  {logPaused ? t("snispoofProxy.logsResume") : t("snispoofProxy.logsPause")}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    void api
                      .clearSNISpoofProxyLogs()
                      .then(() => setLogs([]))
                      .catch(() => {})
                  }
                  className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {t("snispoofProxy.logsClear")}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const text = logs
                      .map((l) => {
                        const kv = l.attrs
                          ? Object.entries(l.attrs)
                              .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`)
                              .join(" ")
                          : "";
                        return `${l.time} [${l.level}] ${l.msg}${kv ? "  " + kv : ""}`;
                      })
                      .join("\n");
                    const blob = new Blob([text], { type: "text/plain" });
                    const a = document.createElement("a");
                    a.href = URL.createObjectURL(blob);
                    a.download = "sni-spoof.log";
                    a.click();
                  }}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs"
                >
                  {t("snispoofProxy.logsExport")}
                </button>
              </div>
            </div>

            <div
              ref={logBoxRef}
              dir="ltr"
              className="h-72 overflow-y-auto rounded-xl border border-[var(--border-subtle)] bg-black/40 p-3 font-mono text-[11px] leading-relaxed"
            >
              {filteredLogs.length === 0 ? (
                <div className="text-[var(--text-muted)]">{t("snispoofProxy.logsEmpty")}</div>
              ) : (
                filteredLogs.map((l, idx) => {
                  const kv = l.attrs
                    ? Object.entries(l.attrs)
                        .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`)
                        .join(" ")
                    : "";
                  const color =
                    l.level === "ERROR"
                      ? "text-rose-400"
                      : l.level === "WARN"
                        ? "text-amber-400"
                        : l.level === "DEBUG"
                          ? "text-slate-400"
                          : "text-emerald-300";
                  return (
                    <div key={`${l.seq}-${idx}`} className={color}>
                      {l.time} [{l.level}] {l.msg}
                      {kv ? `  ${kv}` : ""}
                    </div>
                  );
                })
              )}
            </div>
          </div>

          <div className="glass-elevated space-y-3 rounded-2xl p-4">
            <h2 className="text-sm font-bold text-[var(--text-primary)]">{t("snispoofProxy.xrayGuideTitle")}</h2>
            <p className="text-xs text-[var(--text-secondary)]">
              {t("snispoofProxy.xrayGuideDesc")}
            </p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3">
                <div className="text-[11px] text-[var(--text-muted)]">{t("snispoofProxy.xrayGuideAddr")}</div>
                <div className="mt-1 font-mono text-sm font-bold">127.0.0.1</div>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3">
                <div className="text-[11px] text-[var(--text-muted)]">{t("snispoofProxy.xrayGuidePort")}</div>
                <div className="mt-1 font-mono text-sm font-bold">{listenPort}</div>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3">
                <div className="text-[11px] text-[var(--text-muted)]">{t("snispoofProxy.xrayGuideFrag")}</div>
                <div className="mt-1 text-sm font-bold text-amber-400">{t("snispoofProxy.xrayGuideFragOff")}</div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
