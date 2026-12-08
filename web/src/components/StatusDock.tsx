import { ArrowDown, ArrowUp, Clock, Network, Radio, Shield } from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useId, useRef, useState, type CSSProperties } from "react";
import { CORE_THEME, getProfileCoreId, type CoreId } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type {
  AetherStatus,
  BootstrapResponse,
  CoreStatus,
  DNSTunnelStatus,
  FirefoxVPNStatus,
  HealthResponse,
  HysteriaStatus,
  Profile,
  PsiphonStatus,
  TUNStatusResponse,
} from "../lib/types";
import { CoreIcon } from "./CoreIcons";
import { CountryFlag, FlagText } from "./FlagText";

interface StatusDockProps {
  bootstrap: BootstrapResponse | null;
  profiles?: Profile[];
  coreStatus: CoreStatus | null;
  aetherStatus?: AetherStatus | null;
  psiphonStatus?: PsiphonStatus | null;
  hysteriaStatus?: HysteriaStatus | null;
  dnstunnelStatus?: DNSTunnelStatus | null;
  firefoxvpnStatus?: FirefoxVPNStatus | null;
  tunStatus?: TUNStatusResponse | null;
  togglingTUN?: boolean;
  onToggleTUN?: (enabled: boolean) => Promise<void>;
  onOpenSettings?: () => void;
  health: HealthResponse | null;
}

export function formatBytesPerSec(bps: number): string {
  if (!bps || bps <= 0) return "0 B/s";
  const units = ["B/s", "KB/s", "MB/s", "GB/s"];
  let idx = 0;
  let val = bps;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

function formatUptime(seconds?: number): string {
  if (seconds === undefined || seconds < 0) return "--";
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function StatusDock({
  bootstrap,
  profiles,
  coreStatus,
  aetherStatus,
  psiphonStatus,
  hysteriaStatus,
  dnstunnelStatus,
  firefoxvpnStatus,
  tunStatus,
  togglingTUN = false,
  onToggleTUN,
  onOpenSettings,
  health,
}: StatusDockProps) {
  const { t } = useI18n();
  const inbounds = bootstrap?.settings.inbounds;
  const traffic = coreStatus?.traffic;
  const [liveUptime, setLiveUptime] = useState<number | undefined>(
    health?.uptime_sec,
  );
  const [tooltipOpen, setTooltipOpen] = useState(false);
  const popoverRef = useRef<HTMLDivElement>(null);
  const rawId = useId();
  const tooltipId = `traffic-totals-${rawId.replace(/[^a-zA-Z0-9_-]/g, "")}`;
  const anchorName = `--anchor-${tooltipId}`;

  useEffect(() => {
    setLiveUptime(health?.uptime_sec);
    if (health?.uptime_sec === undefined) return;
    const baseSec = health.uptime_sec;
    const syncedAt = Date.now();
    const id = window.setInterval(() => {
      const elapsed = Math.floor((Date.now() - syncedAt) / 1000);
      setLiveUptime(baseSec + elapsed);
    }, 1000);
    return () => window.clearInterval(id);
  }, [health?.uptime_sec, health?.started_at]);

  useEffect(() => {
    const el = popoverRef.current;
    if (!el) return;
    const onToggle = (ev: Event) => {
      const toggleEv = ev as ToggleEvent;
      setTooltipOpen(toggleEv.newState === "open");
    };
    el.addEventListener("toggle", onToggle);
    return () => el.removeEventListener("toggle", onToggle);
  }, []);

  const activeProfile = profiles?.find((p) => p.is_active);
  const isConnected = Boolean(
    coreStatus?.running ||
      (hysteriaStatus?.running && hysteriaStatus.mode === "standalone") ||
      (psiphonStatus?.running && psiphonStatus.mode === "standalone") ||
      (firefoxvpnStatus?.running && !firefoxvpnStatus.daemon_only),
  );

  let activeCoreId: CoreId = activeProfile ? getProfileCoreId(activeProfile) : "xray";
  let exitCountry: string | undefined;
  let activeRemark = coreStatus?.active_remark || activeProfile?.remark || "";

  if (firefoxvpnStatus?.running && !firefoxvpnStatus.daemon_only) {
    activeCoreId = "firefoxvpn";
    exitCountry = firefoxvpnStatus.country_code || undefined;
    activeRemark = firefoxvpnStatus.active_remark || activeRemark;
  } else if (aetherStatus?.running) {
    activeCoreId = "aether";
    exitCountry = aetherStatus.exit_country || undefined;
    activeRemark = aetherStatus.active_remark || activeRemark;
  } else if (psiphonStatus?.running) {
    activeCoreId = "psiphon";
    exitCountry = psiphonStatus.egress_region || undefined;
    activeRemark = psiphonStatus.active_remark || activeRemark;
  } else if (dnstunnelStatus?.running) {
    activeCoreId = "dnstunnel";
  } else if (hysteriaStatus?.running) {
    activeCoreId = "hysteria";
    activeRemark = hysteriaStatus.active_remark || activeRemark;
  }

  const isSleeping = Boolean(
    activeCoreId === "firefoxvpn" &&
      firefoxvpnStatus?.running &&
      !firefoxvpnStatus.daemon_only &&
      firefoxvpnStatus.sleeping,
  );

  const tunSupported = Boolean(tunStatus?.capabilities.supported);
  const tunEnabled = Boolean(tunStatus?.settings.enabled);

  const activeTitleParts: string[] = [activeCoreId.toUpperCase()];
  if (exitCountry) activeTitleParts.push(exitCountry);
  if (isSleeping) activeTitleParts.push(t("firefoxvpn.phaseSleeping"));
  if (activeRemark) activeTitleParts.push(activeRemark);

  return (
    <motion.footer
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35 }}
      className="glass-surface flex flex-wrap items-center justify-between gap-2.5 rounded-2xl px-4 py-2.5 text-xs"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span
          title={activeTitleParts.join(" · ")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 font-medium ring-1 ${
            isConnected
              ? isSleeping
                ? "bg-amber-500/12 text-amber-800 ring-amber-500/30 dark:text-amber-300"
                : "bg-emerald-500/10 text-[var(--status-success)] ring-emerald-500/25"
              : "bg-[var(--bg-muted)] text-[var(--text-secondary)] ring-[var(--border-subtle)]"
          }`}
        >
          <span
            className={`h-1.5 w-1.5 shrink-0 rounded-full ${
              isConnected
                ? isSleeping
                  ? "bg-amber-500"
                  : "bg-emerald-500"
                : "bg-slate-400"
            }`}
            aria-hidden="true"
          />
          <CoreIcon
            name={activeCoreId}
            className={`h-3.5 w-3.5 shrink-0 ${
              isConnected ? CORE_THEME[activeCoreId].iconColor : ""
            }`}
          />
          <span className="max-w-[220px] truncate">
            {isConnected ? (
              activeRemark ? (
                <FlagText text={activeRemark} />
              ) : (
                t("dock.connected")
              )
            ) : coreStatus?.installed ? (
              t("dock.xrayIdle", { version: coreStatus.version })
            ) : (
              t("dock.xrayNotInstalled")
            )}
          </span>
          {isConnected && exitCountry && (
            <CountryFlag code={exitCountry} className="h-3 w-4 shrink-0" />
          )}
          {isSleeping && (
            <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-bold uppercase">
              {t("firefoxvpn.phaseSleeping")}
            </span>
          )}
        </span>

        <span className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/10 px-2.5 py-1 font-medium text-[var(--brand-primary)] ring-1 ring-cyan-500/20">
          <Network className="h-3.5 w-3.5" />
          <span className="tabular-nums">
            SOCKS5 :{inbounds?.socks_port ?? 1088}
          </span>
          {inbounds?.socks_udp && (
            <span className="rounded bg-cyan-500/20 px-1 text-[10px] font-bold">
              UDP
            </span>
          )}
        </span>

        <span className="hidden items-center gap-1.5 rounded-lg bg-indigo-500/10 px-2.5 py-1 font-medium text-[var(--brand-secondary)] ring-1 ring-indigo-500/20 sm:inline-flex">
          <Radio className="h-3 w-3" />
          <span className="tabular-nums">
            HTTP :{inbounds?.http_port ?? 1089}
          </span>
        </span>

        {tunSupported ? (
          <label
            title={t("settings.tunTitle")}
            className={`inline-flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-1 font-medium ring-1 transition-colors ${
              tunEnabled
                ? "bg-emerald-500/12 text-[var(--status-success)] ring-emerald-500/30"
                : "bg-[var(--bg-muted)] text-[var(--text-secondary)] ring-[var(--border-subtle)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
            } ${togglingTUN ? "opacity-60" : ""}`}
          >
            <span className="relative flex h-2 w-2 shrink-0">
              {tunEnabled && (
                <span className="beacon-ring absolute inline-flex h-full w-full rounded-full bg-emerald-400" />
              )}
              <span
                className={`relative inline-flex h-2 w-2 rounded-full ${
                  tunEnabled ? "bg-emerald-500" : "bg-slate-400"
                }`}
              />
            </span>
            <Shield className="h-3.5 w-3.5 shrink-0" />
            <span>{t("dock.tunMode")}</span>
            <input
              type="checkbox"
              aria-label={t("settings.tunTitle")}
              disabled={togglingTUN}
              checked={tunEnabled}
              onChange={(e) => void onToggleTUN?.(e.target.checked)}
              {...({ switch: "" } as Record<string, string>)}
            />
          </label>
        ) : (
          <button
            type="button"
            onClick={onOpenSettings}
            title={tunStatus?.capabilities.reason || t("dock.tunSetupHint")}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--bg-muted)] px-2.5 py-1 font-medium text-[var(--text-secondary)] ring-1 ring-[var(--border-subtle)] transition-colors hover:text-[var(--text-primary)] hover:ring-[var(--border-strong)]"
          >
            <Shield className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" />
            <span>{t("dock.tunMode")}</span>
            <span className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--text-muted)]">
              {t("dock.tunSetup")}
            </span>
          </button>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-3 text-[var(--text-secondary)]">
        <button
          type="button"
          style={{ anchorName } as CSSProperties}
          aria-expanded={tooltipOpen}
          className="c2ray-traffic-trigger c2ray-no-lift inline-flex cursor-pointer items-center gap-3 rounded-lg px-2 py-1 transition-colors hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--brand-primary)]"
          {...({
            interestfor: tooltipId,
            popovertarget: tooltipId,
            popovertargetaction: "show",
          } as Record<string, string>)}
        >
          <span className="inline-flex items-center gap-1 tabular-nums font-medium">
            <ArrowUp className="h-3.5 w-3.5 text-cyan-500" />
            {formatBytesPerSec(traffic?.uplink_bps ?? 0)}
          </span>
          <span className="inline-flex items-center gap-1 tabular-nums font-medium">
            <ArrowDown className="h-3.5 w-3.5 text-emerald-500" />
            {formatBytesPerSec(traffic?.downlink_bps ?? 0)}
          </span>
        </button>

        <div
          ref={popoverRef}
          id={tooltipId}
          role="tooltip"
          style={{ positionAnchor: anchorName } as CSSProperties}
          className="c2ray-traffic-tooltip"
          {...({ popover: "hint" } as Record<string, string>)}
        >
          <div className="c2ray-traffic-tooltip-card glass-elevated min-w-[210px] rounded-2xl p-3 text-xs shadow-xl ring-1 ring-[var(--border-strong)]">
            <div className="mb-2 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              <span>{t("dock.totalUsage")}</span>
              <span className="rounded bg-[var(--bg-muted)] px-1.5 py-0.5 text-[9px] text-[var(--text-secondary)]">
                {t("dock.session")}
              </span>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-4">
                <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                  <ArrowUp className="h-3.5 w-3.5 text-cyan-500" />
                  {t("dock.uploaded")}
                </span>
                <span className="tabular-nums font-semibold text-[var(--text-primary)]">
                  {formatBytes(traffic?.total_uplink ?? 0)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-4">
                <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                  <ArrowDown className="h-3.5 w-3.5 text-emerald-500" />
                  {t("dock.downloaded")}
                </span>
                <span className="tabular-nums font-semibold text-[var(--text-primary)]">
                  {formatBytes(traffic?.total_downlink ?? 0)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-4 border-t border-[var(--border-subtle)] pt-1.5">
                <span className="font-medium text-[var(--text-secondary)]">{t("dock.total")}</span>
                <span className="tabular-nums font-bold text-[var(--brand-primary)]">
                  {formatBytes((traffic?.total_uplink ?? 0) + (traffic?.total_downlink ?? 0))}
                </span>
              </div>
            </div>
          </div>
        </div>

        <span className="inline-flex items-center gap-1 tabular-nums text-[var(--text-muted)]">
          <Clock className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
          {formatUptime(liveUptime)}
        </span>
      </div>
    </motion.footer>
  );
}
