import { ArrowDown, ArrowUp, Clock, Cpu, Network, Radio, ShieldCheck } from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useId, useRef, useState, type CSSProperties } from "react";
import { useI18n } from "../lib/i18n";
import type { AetherStatus, BootstrapResponse, CoreStatus, HealthResponse } from "../lib/types";
import { CountryFlag, FlagText } from "./FlagText";

interface StatusDockProps {
  bootstrap: BootstrapResponse | null;
  coreStatus: CoreStatus | null;
  aetherStatus?: AetherStatus | null;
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

export function StatusDock({ bootstrap, coreStatus, aetherStatus, health }: StatusDockProps) {
  const { t } = useI18n();
  const inbounds = bootstrap?.settings.inbounds;
  const ver = bootstrap?.version;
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

  return (
    <motion.footer
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35 }}
      className="glass-surface flex flex-wrap items-center justify-between gap-2.5 rounded-2xl px-4 py-2.5 text-xs"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 font-medium ring-1 ${
            coreStatus?.running
              ? "bg-emerald-500/10 text-[var(--status-success)] ring-emerald-500/25"
              : "bg-[var(--bg-muted)] text-[var(--text-secondary)] ring-[var(--border-subtle)]"
          }`}
        >
          <Cpu className="h-3.5 w-3.5" />
          <span>
            {coreStatus?.running ? (
              coreStatus.active_remark ? (
                <FlagText text={coreStatus.active_remark} />
              ) : (
                t("dock.connected")
              )
            ) : coreStatus?.installed ? (
              t("dock.xrayIdle", { version: coreStatus.version })
            ) : (
              t("dock.xrayNotInstalled")
            )}
          </span>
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

        {aetherStatus?.running && (
          <span
            title={
              aetherStatus.endpoint
                ? `Aether (${aetherStatus.protocol || "masque"}) · ${aetherStatus.endpoint}${aetherStatus.inner_endpoint ? ` → ${aetherStatus.inner_endpoint}` : ""}`
                : `Aether companion SOCKS5 on 127.0.0.1:${aetherStatus.listen_port}`
            }
            className="inline-flex items-center gap-1.5 rounded-lg bg-violet-500/12 px-2.5 py-1 font-medium text-violet-400 ring-1 ring-violet-500/25"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span className="tabular-nums">
              Aether :{aetherStatus.listen_port || 1819}
            </span>
            {aetherStatus.stage && (
              <span className="rounded bg-violet-500/20 px-1 text-[10px] font-bold uppercase">
                {aetherStatus.stage}
              </span>
            )}
            {aetherStatus.exit_country && (
              <CountryFlag code={aetherStatus.exit_country} />
            )}
          </span>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-3 text-[var(--text-secondary)]">
        <button
          type="button"
          style={{ anchorName } as CSSProperties}
          aria-expanded={tooltipOpen}
          className="c2ray-traffic-trigger inline-flex cursor-pointer items-center gap-3 rounded-lg px-2 py-1 transition-colors hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--brand-primary)]"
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

        <span className="hidden tabular-nums text-[var(--text-muted)] lg:inline">
          {ver ? `${ver.os}/${ver.arch}` : ""}
        </span>
        <span className="inline-flex items-center gap-1 tabular-nums text-[var(--text-muted)]">
          <Clock className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
          {formatUptime(liveUptime)}
        </span>
      </div>
    </motion.footer>
  );
}
