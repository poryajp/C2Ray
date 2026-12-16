import { ShieldAlert, X } from "lucide-react";
import { AnimatePresence, MotionConfig, motion } from "motion/react";
import { useCallback, useEffect, useRef, useState } from "react";
import { DNSResolverScannerModal } from "./components/DNSResolverScannerModal";
import { Sidebar } from "./components/Sidebar";
import { StatusDock } from "./components/StatusDock";
import { ToastProvider, useToast } from "./components/Toast";
import * as api from "./lib/api";
import { useI18n } from "./lib/i18n";
import { useTheme } from "./lib/theme";
import type {
  AetherScanEvent,
  AetherStatus,
  AppSettings,
  AuthStatusResponse,
  BootstrapResponse,
  ConnectionEntry,
  CoreStatus,
  DNSTunnelScanEvent,
  DNSTunnelStatus,
  DownloadProgress,
  FailoverEvent,
  FirefoxVPNPingStreamEvent,
  FirefoxVPNRelayStreamEvent,
  FirefoxVPNStatus,
  GeoStatus,
  HealthResponse,
  HysteriaStatus,
  LogEntry,
  NavSection,
  Profile,
  PsiphonStatus,
  SNISpoofProxyLogEntry,
  SNISpoofProxyProbeDoneEvent,
  SNISpoofProxyScanDoneEvent,
  SNISpoofProxyScanRowEvent,
  SNISpoofProxyStatus,
  SNISpoofScanEvent,
  Subscription,
  TUNStatusResponse,
  TestJobStatus,
  TestProgressEvent,
  TrafficSample,
} from "./lib/types";
import { useWebSocket } from "./lib/ws";
import { AuthPage } from "./pages/AuthPage";
import { ConnectionsPage } from "./pages/ConnectionsPage";
import { CorePage } from "./pages/CorePage";
import { LogsPage } from "./pages/LogsPage";
import { RoutingPage } from "./pages/RoutingPage";
import { ServersPage } from "./pages/ServersPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SNISpoofPage } from "./pages/SNISpoofPage";
import { SubscriptionsPage } from "./pages/SubscriptionsPage";

function ControlPlane() {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const [authState, setAuthState] = useState<AuthStatusResponse | null>(null);
  const [section, setSection] = useState<NavSection>("servers");
  const [collapsed, setCollapsed] = useState(false);

  const [bootstrap, setBootstrap] = useState<BootstrapResponse | null>(null);
  const [coreStatus, setCoreStatus] = useState<CoreStatus | null>(null);
  const [aetherStatus, setAetherStatus] = useState<AetherStatus | null>(null);
  const [geoStatus, setGeoStatus] = useState<GeoStatus | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [connections, setConnections] = useState<ConnectionEntry[]>([]);
  const [capturingConnections, setCapturingConnections] = useState(false);
  const [trafficHistory, setTrafficHistory] = useState<TrafficSample[]>([]);
  const [testJob, setTestJob] = useState<TestJobStatus | null>(null);
  const [singleTestingKeys, setSingleTestingKeys] = useState<Record<string, boolean>>({});
  const [liveSpeedMap, setLiveSpeedMap] = useState<Record<number, number>>({});
  const [coreProgress, setCoreProgress] = useState<DownloadProgress | null>(null);
  const [coreSpeedHistory, setCoreSpeedHistory] = useState<number[]>([]);
  const [aetherProgress, setAetherProgress] = useState<DownloadProgress | null>(null);
  const [aetherSpeedHistory, setAetherSpeedHistory] = useState<number[]>([]);
  const [aetherScanEvent, setAetherScanEvent] = useState<AetherScanEvent | null>(null);
  const [sniSpoofScanEvent, setSniSpoofScanEvent] = useState<SNISpoofScanEvent | null>(null);
  const [snispoofProxyStatus, setSnispoofProxyStatus] = useState<SNISpoofProxyStatus | null>(null);
  const [snispoofProxyLogEvent, setSnispoofProxyLogEvent] = useState<SNISpoofProxyLogEntry | null>(null);
  const [snispoofProxyProbeDone, setSnispoofProxyProbeDone] = useState<SNISpoofProxyProbeDoneEvent | null>(null);
  const [snispoofProxyScanRow, setSnispoofProxyScanRow] = useState<SNISpoofProxyScanRowEvent | null>(null);
  const [snispoofProxyScanDone, setSnispoofProxyScanDone] = useState<SNISpoofProxyScanDoneEvent | null>(null);
  const [winDivertProgress, setWinDivertProgress] = useState<DownloadProgress | null>(null);
  const [psiphonStatus, setPsiphonStatus] = useState<PsiphonStatus | null>(null);
  const [psiphonProgress, setPsiphonProgress] = useState<DownloadProgress | null>(null);
  const [psiphonSpeedHistory, setPsiphonSpeedHistory] = useState<number[]>([]);
  const [hysteriaStatus, setHysteriaStatus] = useState<HysteriaStatus | null>(null);
  const [hysteriaProgress, setHysteriaProgress] = useState<DownloadProgress | null>(null);
  const [hysteriaSpeedHistory, setHysteriaSpeedHistory] = useState<number[]>([]);
  const [dnstunnelStatus, setDNSTunnelStatus] = useState<DNSTunnelStatus | null>(null);
  const [dnstunnelScanEvent, setDNSTunnelScanEvent] = useState<DNSTunnelScanEvent | null>(null);
  const [dnsScannerOpen, setDnsScannerOpen] = useState(false);
  const [dnsScannerTab, setDnsScannerTab] = useState<"pools" | "scanner">("scanner");
  const [dnsScannerTargetID, setDnsScannerTargetID] = useState<number | undefined>(undefined);
  const [dnsPoolsVersion, setDnsPoolsVersion] = useState(0);
  const [dnstunnelProgress, setDNSTunnelProgress] = useState<Record<string, DownloadProgress | null>>({});
  const [dnstunnelSpeedHistory, setDNSTunnelSpeedHistory] = useState<Record<string, number[]>>({});
  const [firefoxvpnStatus, setFirefoxVPNStatus] = useState<FirefoxVPNStatus | null>(null);
  const [firefoxvpnProgress, setFirefoxVPNProgress] = useState<DownloadProgress | null>(null);
  const [firefoxvpnSpeedHistory, setFirefoxVPNSpeedHistory] = useState<number[]>([]);
  const [firefoxvpnPingEvent, setFirefoxVPNPingEvent] = useState<FirefoxVPNPingStreamEvent | null>(null);
  const [firefoxvpnRelayEvent, setFirefoxVPNRelayEvent] = useState<FirefoxVPNRelayStreamEvent | null>(null);
  const [geoProgress, setGeoProgress] = useState<DownloadProgress | null>(null);
  const [geoSpeedHistory, setGeoSpeedHistory] = useState<number[]>([]);
  const [tunStatus, setTunStatus] = useState<TUNStatusResponse | null>(null);
  const [togglingTUN, setTogglingTUN] = useState(false);
  const [apiOnline, setApiOnline] = useState(true);
  const [dismissedOpenProxyWarn, setDismissedOpenProxyWarn] = useState(false);
  const [dismissedHttpWarn, setDismissedHttpWarn] = useState(false);

  const { preference, systemTheme, setPreference, toggle } = useTheme();

  const checkAuth = useCallback(async () => {
    try {
      const [st, h] = await Promise.all([api.getAuthStatus(), api.getHealth()]);
      setAuthState(st);
      setHealth(h);
      setApiOnline(true);
    } catch {
      setApiOnline(false);
    }
  }, []);

  const loadWorkspace = useCallback(async () => {
    try {
      const [boot, profRes, subRes, healthRes, jobRes, logsRes, connRes, tunRes] =
        await Promise.all([
          api.getBootstrap(),
          api.listProfiles(),
          api.listSubscriptions(),
          api.getHealth(),
          api.getTestsStatus(),
          api.getLogs(),
          api.listConnections(),
          api.getTUNStatus().catch(() => null),
        ]);
      setBootstrap(boot);
      setCoreStatus(boot.core);
      if (boot.aether) setAetherStatus(boot.aether);
      if (boot.psiphon) setPsiphonStatus(boot.psiphon);
      if (boot.hysteria) setHysteriaStatus(boot.hysteria);
      if (boot.dnstunnel) setDNSTunnelStatus(boot.dnstunnel);
      if (boot.firefoxvpn) setFirefoxVPNStatus(boot.firefoxvpn);
      if (boot.snispoof_proxy) setSnispoofProxyStatus(boot.snispoof_proxy);
      if (tunRes) setTunStatus(tunRes);
      setGeoStatus(boot.geo);
      setProfiles(profRes.profiles || []);
      setSubscriptions(subRes.subscriptions || []);
      setHealth(healthRes);
      setTestJob(jobRes);
      setConnections(connRes.connections || []);
      setCapturingConnections(Boolean(connRes.capturing));
      setLogs((prev) => {
        const fetched = logsRes.logs || [];
        if (prev.length === 0) return fetched.slice(-500);
        const seen = new Set(
          prev.map((e) => `${e.timestamp}|${e.source}|${e.message}`),
        );
        const merged = [...prev];
        for (const e of fetched) {
          const k = `${e.timestamp}|${e.source}|${e.message}`;
          if (!seen.has(k)) {
            seen.add(k);
            merged.push(e);
          }
        }
        return merged.slice(-500);
      });
      setApiOnline(true);
    } catch (err) {
      if (!(err instanceof api.UnauthorizedError)) {
        setApiOnline(false);
      }
    }
  }, []);

  const refreshCore = useCallback(async () => {
    try {
      const res = await api.getCoreStatus();
      setCoreStatus(res.core);
      if (res.aether) setAetherStatus(res.aether);
      if (res.psiphon) setPsiphonStatus(res.psiphon);
      if (res.hysteria) setHysteriaStatus(res.hysteria);
      if (res.dnstunnel) setDNSTunnelStatus(res.dnstunnel);
      if (res.firefoxvpn) setFirefoxVPNStatus(res.firefoxvpn);
      setGeoStatus(res.geo);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    api.setUnauthorizedHandler(() => {
      setAuthState((prev) => ({
        configured: prev?.configured ?? true,
        authenticated: false,
      }));
    });
    void checkAuth();
    return () => api.setUnauthorizedHandler(null);
  }, [checkAuth]);

  const isAuthenticated = Boolean(authState?.authenticated);

  useEffect(() => {
    if (!isAuthenticated) return;
    void loadWorkspace();

    const timer = window.setInterval(async () => {
      try {
        const h = await api.getHealth();
        setHealth(h);
        setApiOnline(true);
      } catch {
        setApiOnline(false);
      }
    }, 10000);
    return () => window.clearInterval(timer);
  }, [isAuthenticated, loadWorkspace]);

  const clearedJobIDRef = useRef<string>("");

  const clearProfileMetricsForJob = useCallback(
    (jobID: string | undefined, mode: string | undefined, targetIDs: number[]) => {
      if (!mode || targetIDs.length === 0) return;
      if (jobID && clearedJobIDRef.current === jobID) return;
      if (jobID) clearedJobIDRef.current = jobID;
      if (mode === "speed") {
        setLiveSpeedMap((prev) => {
          const next = { ...prev };
          let changed = false;
          for (const id of targetIDs) {
            if (id in next) {
              delete next[id];
              changed = true;
            }
          }
          return changed ? next : prev;
        });
      }
      const idSet = new Set(targetIDs);
      setProfiles((prev) =>
        prev.map((p) => {
          if (!idSet.has(p.id) || !p.test_result) return p;
          const nextTR = { ...p.test_result };
          if (mode === "tcping") {
            nextTR.tcping_ms = undefined;
            nextTR.tcping_error = undefined;
          } else if (mode === "delay") {
            nextTR.delay_ms = undefined;
            nextTR.delay_error = undefined;
          } else if (mode === "speed") {
            nextTR.speed_mbps = undefined;
            nextTR.speed_error = undefined;
          }
          return { ...p, test_result: nextTR };
        }),
      );
    },
    [],
  );

  const handleTestJobStarted = useCallback(
    (status: TestJobStatus, targetIDs?: number[]) => {
      if (targetIDs && targetIDs.length > 0) {
        clearProfileMetricsForJob(status.job_id, status.mode, targetIDs);
      }
      setTestJob((prev) =>
        prev && status.job_id && prev.job_id === status.job_id ? prev : status,
      );
    },
    [clearProfileMetricsForJob],
  );

  const handleSingleTestStarted = useCallback(
    (profileId: number, mode: TestProgressEvent["mode"]) => {
      const k = `${profileId}:${mode}`;
      setSingleTestingKeys((prev) => ({ ...prev, [k]: true }));
      clearProfileMetricsForJob(undefined, mode, [profileId]);
    },
    [clearProfileMetricsForJob],
  );

  const handleSingleTestFailed = useCallback(
    (profileId: number, mode: TestProgressEvent["mode"]) => {
      const k = `${profileId}:${mode}`;
      setSingleTestingKeys((prev) => {
        if (!(k in prev)) return prev;
        const next = { ...prev };
        delete next[k];
        return next;
      });
    },
    [],
  );

  useWebSocket({
    enabled: isAuthenticated,
    onLog: useCallback((entry: LogEntry) => {
      setLogs((prev) => {
        const key = `${entry.timestamp}|${entry.source}|${entry.message}`;
        const last = prev[prev.length - 1];
        if (last && `${last.timestamp}|${last.source}|${last.message}` === key) {
          return prev;
        }
        // Prevent duplicate replay frames when WS reconnects
        if (
          prev.some(
            (e) => `${e.timestamp}|${e.source}|${e.message}` === key,
          )
        ) {
          return prev;
        }
        return [...prev.slice(-499), entry];
      });
    }, []),
    onTraffic: useCallback((sample: TrafficSample) => {
      setCoreStatus((prev) => (prev ? { ...prev, traffic: sample } : prev));
      setTrafficHistory((prev) => [...prev.slice(-59), sample]);
    }, []),
    onCoreStatus: useCallback((status: CoreStatus) => {
      setCoreStatus(status);
    }, []),
    onAetherStatus: useCallback((status: AetherStatus) => {
      setAetherStatus(status);
    }, []),
    onAetherScan: useCallback((ev: AetherScanEvent) => {
      setAetherScanEvent(ev);
    }, []),
    onSNISpoofScan: useCallback((ev: SNISpoofScanEvent) => {
      setSniSpoofScanEvent(ev);
    }, []),
    onSNISpoofProxyStatus: useCallback((st: SNISpoofProxyStatus) => {
      setSnispoofProxyStatus(st);
    }, []),
    onSNISpoofProxyLog: useCallback((entry: SNISpoofProxyLogEntry) => {
      setSnispoofProxyLogEvent(entry);
    }, []),
    onSNISpoofProxyProbeDone: useCallback((ev: SNISpoofProxyProbeDoneEvent) => {
      setSnispoofProxyProbeDone(ev);
    }, []),
    onSNISpoofProxyScanRow: useCallback((ev: SNISpoofProxyScanRowEvent) => {
      setSnispoofProxyScanRow(ev);
    }, []),
    onSNISpoofProxyScanDone: useCallback((ev: SNISpoofProxyScanDoneEvent) => {
      setSnispoofProxyScanDone(ev);
    }, []),
    onPsiphonStatus: useCallback((status: PsiphonStatus) => {
      setPsiphonStatus(status);
    }, []),
    onHysteriaStatus: useCallback((status: HysteriaStatus) => {
      setHysteriaStatus(status);
    }, []),
    onDNSTunnelStatus: useCallback((status: DNSTunnelStatus) => {
      setDNSTunnelStatus(status);
    }, []),
    onDNSTunnelScan: useCallback((ev: DNSTunnelScanEvent) => {
      setDNSTunnelScanEvent(ev);
    }, []),
    onFirefoxVPNStatus: useCallback((status: FirefoxVPNStatus) => {
      setFirefoxVPNStatus(status);
    }, []),
    onFirefoxVPNPing: useCallback((ev: FirefoxVPNPingStreamEvent) => {
      setFirefoxVPNPingEvent(ev);
    }, []),
    onFirefoxVPNRelayTest: useCallback((ev: FirefoxVPNRelayStreamEvent) => {
      setFirefoxVPNRelayEvent(ev);
    }, []),
    onTestProgress: useCallback(
      (ev: TestProgressEvent) => {
        if (!ev.single) {
          setTestJob({
            running: !ev.done,
            job_id: ev.job_id,
            mode: ev.mode,
            completed: ev.completed,
            total: ev.total,
          });
        }
        if (ev.cleared_ids && ev.cleared_ids.length > 0) {
          clearProfileMetricsForJob(ev.job_id, ev.mode, ev.cleared_ids);
        }
        if (ev.live && ev.result) {
          const res = ev.result;
          if (res.speed_mbps !== undefined) {
            setLiveSpeedMap((prev) => ({
              ...prev,
              [res.profile_id]: res.speed_mbps as number,
            }));
          }
          return;
        }
        if (ev.result) {
          const res = ev.result;
          setLiveSpeedMap((prev) => {
            if (!(res.profile_id in prev)) return prev;
            const next = { ...prev };
            delete next[res.profile_id];
            return next;
          });
          setProfiles((prev) =>
            prev.map((p) => {
              if (p.id !== res.profile_id) return p;
              const prevTR = p.test_result;
              const merged = {
                profile_id: res.profile_id,
                tested_at: res.tested_at,
                exit_ip: res.exit_ip || prevTR?.exit_ip,
                exit_country: res.exit_country || prevTR?.exit_country,
                error: res.error,
                tcping_ms:
                  res.tcping_ms !== undefined ? res.tcping_ms : prevTR?.tcping_ms,
                tcping_error:
                  res.tcping_ms !== undefined
                    ? res.tcping_error
                    : prevTR?.tcping_error,
                delay_ms:
                  res.delay_ms !== undefined ? res.delay_ms : prevTR?.delay_ms,
                delay_error:
                  res.delay_ms !== undefined
                    ? res.delay_error
                    : prevTR?.delay_error,
                speed_mbps:
                  res.speed_mbps !== undefined
                    ? res.speed_mbps
                    : prevTR?.speed_mbps,
                speed_error:
                  res.speed_mbps !== undefined
                    ? res.speed_error
                    : prevTR?.speed_error,
              };
              return { ...p, test_result: merged };
            }),
          );
          if (ev.single) {
            handleSingleTestFailed(res.profile_id, ev.mode);
          }
        }
        if (ev.done) {
          if (ev.single) {
            const pid = ev.result?.profile_id ?? ev.profile_id;
            if (pid) {
              handleSingleTestFailed(pid, ev.mode);
              setLiveSpeedMap((prev) => {
                if (!(pid in prev)) return prev;
                const next = { ...prev };
                delete next[pid];
                return next;
              });
            }
            return;
          }
          setLiveSpeedMap({});
          pushToast(
            ev.cancelled
              ? t("ws.testCancelled", {
                  completed: ev.completed,
                  total: ev.total,
                })
              : t("ws.testCompleted", {
                  mode: ev.mode,
                  completed: ev.completed,
                  total: ev.total,
                }),
            ev.cancelled ? "info" : "success",
          );
          void api
            .listProfiles()
            .then((r) => setProfiles(r.profiles || []))
            .catch(() => {});
        }
      },
      [clearProfileMetricsForJob, handleSingleTestFailed, pushToast, t],
    ),
    onDownloadProgress: useCallback((ev: DownloadProgress) => {
      if (ev.task === "core") {
        setCoreProgress(ev);
        if (ev.stage === "resolving") {
          setCoreSpeedHistory([]);
        } else if (ev.stage === "downloading" && ev.speed_bps >= 0) {
          setCoreSpeedHistory((prev) => [...prev.slice(-39), ev.speed_bps]);
        }
      } else if (ev.task === "aether") {
        setAetherProgress(ev);
        if (ev.stage === "resolving") {
          setAetherSpeedHistory([]);
        } else if (ev.stage === "downloading" && ev.speed_bps >= 0) {
          setAetherSpeedHistory((prev) => [...prev.slice(-39), ev.speed_bps]);
        }
      } else if (ev.task === "psiphon") {
        setPsiphonProgress(ev);
        if (ev.stage === "resolving") {
          setPsiphonSpeedHistory([]);
        } else if (ev.stage === "downloading" && ev.speed_bps >= 0) {
          setPsiphonSpeedHistory((prev) => [...prev.slice(-39), ev.speed_bps]);
        }
      } else if (ev.task === "hysteria") {
        setHysteriaProgress(ev);
        if (ev.stage === "resolving") {
          setHysteriaSpeedHistory([]);
        } else if (ev.stage === "downloading" && ev.speed_bps >= 0) {
          setHysteriaSpeedHistory((prev) => [...prev.slice(-39), ev.speed_bps]);
        }
      } else if (ev.task === "firefoxvpn") {
        setFirefoxVPNProgress(ev);
        if (ev.stage === "resolving") {
          setFirefoxVPNSpeedHistory([]);
        } else if (ev.stage === "downloading" && ev.speed_bps >= 0) {
          setFirefoxVPNSpeedHistory((prev) => [...prev.slice(-39), ev.speed_bps]);
        }
      } else if (ev.task === "cottendns" || ev.task === "masterdns" || ev.task === "stormdns") {
        const eng = ev.task;
        setDNSTunnelProgress((prev) => ({ ...prev, [eng]: ev }));
        if (ev.stage === "resolving") {
          setDNSTunnelSpeedHistory((prev) => ({ ...prev, [eng]: [] }));
        } else if (ev.stage === "downloading" && ev.speed_bps >= 0) {
          setDNSTunnelSpeedHistory((prev) => ({
            ...prev,
            [eng]: [...(prev[eng] || []).slice(-39), ev.speed_bps],
          }));
        }
      } else if (ev.task === "geo") {
        setGeoProgress(ev);
        if (ev.file_index === 1 && ev.downloaded_bytes === 0) {
          setGeoSpeedHistory([]);
        } else if (ev.stage === "downloading" && ev.speed_bps >= 0) {
          setGeoSpeedHistory((prev) => [...prev.slice(-39), ev.speed_bps]);
        }
      } else if (ev.task === "windivert") {
        setWinDivertProgress(ev);
      }
    }, []),
    onFailover: useCallback(
      (ev: FailoverEvent) => {
        pushToast(
          t("ws.failoverSwitched", { remark: ev.to_remark }),
          "info",
        );
        void loadWorkspace();
      },
      [loadWorkspace, pushToast, t],
    ),
    onConnection: useCallback((entry: ConnectionEntry) => {
      setConnections((prev) => {
        if (prev.length > 0 && prev[0].id === entry.id) return prev;
        return [entry, ...prev.filter((c) => c.id !== entry.id).slice(0, 199)];
      });
    }, []),
  });

  const openDNSScanner = useCallback(
    (opts?: { tab?: "pools" | "scanner"; targetProfileId?: number }) => {
      setDnsScannerTab(opts?.tab ?? "scanner");
      setDnsScannerTargetID(opts?.targetProfileId);
      setDnsScannerOpen(true);
    },
    [],
  );

  function updateAppSettings(next: AppSettings) {
    setBootstrap((prev) => (prev ? { ...prev, settings: next } : prev));
  }

  const handleToggleTUN = useCallback(
    async (enabled: boolean) => {
      setTogglingTUN(true);
      try {
        const res = await api.toggleTUN(enabled);
        setTunStatus(res);
        setBootstrap((prev) =>
          prev
            ? { ...prev, settings: { ...prev.settings, tun: res.settings } }
            : prev,
        );
        void refreshCore();
        pushToast(
          enabled ? t("settings.toastTunEnabled") : t("settings.toastTunDisabled"),
          "success",
        );
      } catch (err) {
        pushToast((err as Error).message, "error");
      } finally {
        setTogglingTUN(false);
      }
    },
    [pushToast, refreshCore, t],
  );

  async function handleLogout() {
    await api.logout();
    setLogs([]);
    setConnections([]);
    setAuthState({ configured: true, authenticated: false });
  }

  return (
    <div className="relative min-h-dvh w-full overflow-x-hidden">
      <div
        aria-hidden="true"
        className="surface-grid pointer-events-none fixed inset-0 opacity-45"
      />
      <div
        aria-hidden="true"
        className="aurora-orb pointer-events-none fixed -top-36 -left-24 h-[420px] w-[420px] rounded-full bg-cyan-500/14 blur-3xl"
      />
      <div
        aria-hidden="true"
        className="aurora-orb aurora-orb-delayed pointer-events-none fixed -right-28 bottom-0 h-[440px] w-[440px] rounded-full bg-indigo-500/14 blur-3xl"
      />

      {!authState ? (
        <div className="relative z-10 flex min-h-dvh items-center justify-center text-sm text-[var(--text-secondary)]">
          {t("common.connectingToApp")}
        </div>
      ) : !authState.authenticated ? (
        <AuthPage
          configured={authState.configured}
          setupTokenRequired={authState.setup_token_required}
          initialLockoutSec={authState.lockout_sec}
          arch={health?.version?.arch}
          onAuthenticated={() =>
            setAuthState({ configured: true, authenticated: true })
          }
        />
      ) : (
        <div className="relative z-10 mx-auto flex min-h-dvh max-w-[1440px] gap-4 p-3 pb-24 md:h-dvh md:overflow-hidden md:p-5 md:pb-5">
          <Sidebar
            active={section}
            onSelect={setSection}
            collapsed={collapsed}
            onToggleCollapse={() => setCollapsed((v) => !v)}
            onToggleTheme={toggle}
            onLogout={() => void handleLogout()}
            hideLogout={Boolean(authState.loopback_bypass)}
            apiOnline={apiOnline}
            coreRunning={Boolean(coreStatus?.running)}
            coreStatus={coreStatus}
            aetherStatus={aetherStatus}
            psiphonStatus={psiphonStatus}
            hysteriaStatus={hysteriaStatus}
            dnstunnelStatus={dnstunnelStatus}
            firefoxvpnStatus={firefoxvpnStatus}
            snispoofProxyStatus={snispoofProxyStatus}
            hostOS={bootstrap?.version.os ?? health?.version?.os}
            arch={bootstrap?.version.arch ?? health?.version?.arch}
          />

          <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-4">
            {bootstrap?.client_is_public &&
              Boolean(
                bootstrap.settings?.inbounds?.allow_lan &&
                  !bootstrap.settings?.inbounds?.socks_auth,
              ) &&
              !dismissedOpenProxyWarn && (
                <div
                  role="alert"
                  className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-xs text-[var(--text-primary)]"
                >
                  <div className="flex min-w-0 items-start gap-2.5">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
                    <div className="min-w-0">
                      <p className="font-semibold text-rose-800 dark:text-rose-300">
                        {t("security.openProxyTitle")}
                      </p>
                      <p className="mt-0.5 text-[var(--text-secondary)]">
                        {t("security.openProxyDesc")}
                      </p>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setSection("settings")}
                      className="rounded-xl border border-rose-500/40 bg-rose-500/15 px-3 py-1 font-semibold text-rose-800 transition-colors hover:bg-rose-500/25 dark:text-rose-200"
                    >
                      {t("security.openSettings")}
                    </button>
                    <button
                      type="button"
                      onClick={() => setDismissedOpenProxyWarn(true)}
                      aria-label={t("security.dismiss")}
                      className="rounded-lg p-1 text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)]"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              )}

            {bootstrap?.client_is_public &&
              typeof window !== "undefined" &&
              window.location.protocol === "http:" &&
              !dismissedHttpWarn && (
                <div
                  role="status"
                  className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-[var(--text-primary)]"
                >
                  <div className="flex min-w-0 items-start gap-2.5">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-700 dark:text-amber-400" />
                    <div className="min-w-0">
                      <p className="font-semibold text-amber-800 dark:text-amber-300">
                        {t("security.httpWarningTitle")}
                      </p>
                      <p className="mt-0.5 text-[var(--text-secondary)]">
                        {t("security.httpWarningDesc")}
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setDismissedHttpWarn(true)}
                    aria-label={t("security.dismiss")}
                    className="shrink-0 rounded-lg p-1 text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)]"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}

            <main
              className={
                section === "servers"
                  ? "custom-scroll min-h-0 flex-1 overflow-y-auto md:flex md:flex-col md:overflow-hidden"
                  : "custom-scroll main-scroll-pane min-h-0 flex-1 overflow-y-auto pr-1"
              }
            >
              <AnimatePresence mode="wait">
                <motion.div
                  key={section}
                  className={
                    section === "servers"
                      ? "md:flex md:min-h-0 md:flex-1 md:flex-col"
                      : undefined
                  }
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.18, ease: "easeOut" }}
                >
                  {section === "servers" && (
                    <ServersPage
                      profiles={profiles}
                      subscriptions={subscriptions}
                      coreStatus={coreStatus}
                      hostOS={bootstrap?.version.os ?? health?.version?.os}
                      aetherStatus={aetherStatus}
                      psiphonStatus={psiphonStatus}
                      hysteriaStatus={hysteriaStatus}
                      dnstunnelStatus={dnstunnelStatus}
                      aetherScanEvent={aetherScanEvent}
                      sniSpoofScanEvent={sniSpoofScanEvent}
                      firefoxvpnStatus={firefoxvpnStatus}
                      firefoxvpnPingEvent={firefoxvpnPingEvent}
                      firefoxvpnRelayEvent={firefoxvpnRelayEvent}
                      testJob={testJob}
                      singleTestingKeys={singleTestingKeys}
                      liveSpeedMap={liveSpeedMap}
                      dnsPoolsVersion={dnsPoolsVersion}
                      onOpenDNSScanner={openDNSScanner}
                      onReload={loadWorkspace}
                      onRefreshCore={refreshCore}
                      onTestJobStarted={handleTestJobStarted}
                      onSingleTestStarted={handleSingleTestStarted}
                      onSingleTestFailed={handleSingleTestFailed}
                    />
                  )}
                  {section === "subscriptions" && (
                    <SubscriptionsPage
                      subscriptions={subscriptions}
                      onReload={loadWorkspace}
                    />
                  )}
                  {section === "routing" && (
                    <RoutingPage
                      settings={bootstrap?.settings ?? null}
                      onSettingsUpdated={updateAppSettings}
                    />
                  )}
                  {section === "core" && (
                    <CorePage
                      coreStatus={coreStatus}
                      aetherStatus={aetherStatus}
                      psiphonStatus={psiphonStatus}
                      hysteriaStatus={hysteriaStatus}
                      dnstunnelStatus={dnstunnelStatus}
                      firefoxvpnStatus={firefoxvpnStatus}
                      geoStatus={geoStatus}
                      geoSource={
                        bootstrap?.settings.geo.source ??
                        "chocolate4u/Iran-v2ray-rules"
                      }
                      trafficHistory={trafficHistory}
                      coreProgress={coreProgress}
                      coreSpeedHistory={coreSpeedHistory}
                      aetherProgress={aetherProgress}
                      aetherSpeedHistory={aetherSpeedHistory}
                      psiphonProgress={psiphonProgress}
                      psiphonSpeedHistory={psiphonSpeedHistory}
                      hysteriaProgress={hysteriaProgress}
                      hysteriaSpeedHistory={hysteriaSpeedHistory}
                      dnstunnelProgress={dnstunnelProgress}
                      dnstunnelSpeedHistory={dnstunnelSpeedHistory}
                      firefoxvpnProgress={firefoxvpnProgress}
                      firefoxvpnSpeedHistory={firefoxvpnSpeedHistory}
                      geoProgress={geoProgress}
                      geoSpeedHistory={geoSpeedHistory}
                      onRefreshStatus={refreshCore}
                      onFirefoxVPNStatusChange={setFirefoxVPNStatus}
                      onOpenDNSScanner={openDNSScanner}
                    />
                  )}
                  {section === "snispoof" &&
                    (bootstrap?.version.os ?? health?.version?.os) !== "darwin" && (
                      <SNISpoofPage
                        status={snispoofProxyStatus}
                        profiles={profiles}
                        socksPort={bootstrap?.settings.inbounds.socks_port ?? 1088}
                        winDivertProgress={winDivertProgress}
                        probeDoneEvent={snispoofProxyProbeDone}
                        scanRowEvent={snispoofProxyScanRow}
                        scanDoneEvent={snispoofProxyScanDone}
                        logEvent={snispoofProxyLogEvent}
                        onStatusChange={setSnispoofProxyStatus}
                        onReloadWorkspace={loadWorkspace}
                      />
                    )}
                  {section === "connections" && (
                    <ConnectionsPage
                      connections={connections}
                      capturing={capturingConnections}
                      coreRunning={Boolean(coreStatus?.running)}
                      onToggleCapture={async (enabled) => {
                        const res = await api.toggleConnections(enabled);
                        setCapturingConnections(res.capturing);
                        pushToast(
                          res.warning
                            ? `Capture ${res.capturing ? "enabled" : "disabled"} (${res.warning})`
                            : res.capturing
                              ? "Live connection capture enabled (RAM-only)"
                              : "Live connection capture disabled",
                          res.warning ? "info" : "success",
                        );
                      }}
                      onClear={async () => {
                        await api.clearConnections();
                        setConnections([]);
                      }}
                      onReload={async () => {
                        const res = await api.listConnections();
                        setConnections(res.connections || []);
                        setCapturingConnections(Boolean(res.capturing));
                      }}
                    />
                  )}
                  {section === "logs" && (
                    <LogsPage
                      logs={logs}
                      settings={bootstrap?.settings ?? null}
                      onSettingsSaved={updateAppSettings}
                      onClearLocal={() => setLogs([])}
                      onReloadLogs={async () => {
                        const res = await api.getLogs();
                        setLogs(res.logs || []);
                      }}
                    />
                  )}
                  {section === "settings" && (
                    <SettingsPage
                      bootstrap={bootstrap}
                      profiles={profiles}
                      tunStatus={tunStatus}
                      onTunStatusChange={setTunStatus}
                      themePreference={preference}
                      systemTheme={systemTheme}
                      onSetTheme={setPreference}
                      onSettingsSaved={updateAppSettings}
                      onReloadWorkspace={loadWorkspace}
                    />
                  )}
                </motion.div>
              </AnimatePresence>
            </main>

            <StatusDock
              bootstrap={bootstrap}
              profiles={profiles}
              coreStatus={coreStatus}
              aetherStatus={aetherStatus}
              psiphonStatus={psiphonStatus}
              hysteriaStatus={hysteriaStatus}
              dnstunnelStatus={dnstunnelStatus}
              firefoxvpnStatus={firefoxvpnStatus}
              tunStatus={tunStatus}
              togglingTUN={togglingTUN}
              onToggleTUN={handleToggleTUN}
              onOpenSettings={() => setSection("settings")}
              health={health}
            />
          </div>
        </div>
      )}

      <DNSResolverScannerModal
        open={dnsScannerOpen}
        onClose={() => {
          setDnsScannerOpen(false);
          setDnsPoolsVersion((v) => v + 1);
        }}
        profiles={profiles}
        scanEvent={dnstunnelScanEvent}
        initialTab={dnsScannerTab}
        initialTargetProfileId={dnsScannerTargetID}
        onReload={loadWorkspace}
      />
    </div>
  );
}

export function App() {
  return (
    <MotionConfig reducedMotion="user">
      <ToastProvider>
        <ControlPlane />
      </ToastProvider>
    </MotionConfig>
  );
}

export default App;
