import { Copy, Pause, Play, RefreshCw, Search, Terminal, Trash2 } from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { CoreIcon } from "../components/CoreIcons";
import { useToast } from "../components/Toast";
import * as api from "../lib/api";
import { CORE_THEME, getLogSourceCoreId, type CoreId } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type { LogEntry } from "../lib/types";

interface LogsPageProps {
  logs: LogEntry[];
  onClearLocal: () => void;
  onReloadLogs?: () => Promise<void>;
}

export function LogsPage({ logs, onClearLocal, onReloadLogs }: LogsPageProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const [levelFilter, setLevelFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [paused, setPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [snapshot, setSnapshot] = useState<LogEntry[]>([]);
  const scrollRef = useRef<HTMLDivElement>(null);

  const visibleSource = paused ? snapshot : logs;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return visibleSource.filter((entry) => {
      if (levelFilter !== "all" && entry.level !== levelFilter) return false;
      if (sourceFilter !== "all" && entry.source !== sourceFilter) return false;
      if (q && !entry.message.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [visibleSource, levelFilter, sourceFilter, search]);

  useEffect(() => {
    if (autoScroll && !paused && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [filtered, autoScroll, paused]);

  function togglePause() {
    if (!paused) {
      setSnapshot(logs);
      setPaused(true);
    } else {
      setPaused(false);
    }
  }

  async function handleCopy() {
    const text = filtered
      .map((l) => `[${l.timestamp}] [${l.source}/${l.level}] ${l.message}`)
      .join("\n");
    await navigator.clipboard.writeText(text);
    pushToast(t("logs.toastCopied"), "success");
  }

  async function handleClear() {
    try {
      await api.clearLogs();
      onClearLocal();
      setSnapshot([]);
      pushToast(t("logs.toastCleared"), "info");
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      className="glass-elevated flex h-[calc(100dvh-148px)] min-h-[420px] flex-col rounded-3xl p-5"
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Terminal className="h-5 w-5 text-[var(--brand-primary)]" />
          <h1 className="text-lg font-bold text-[var(--text-primary)]">
            {t("logs.title")}
          </h1>
          <span className="tabular-nums rounded-full bg-[var(--bg-muted)] px-2.5 py-0.5 text-xs font-medium text-[var(--text-secondary)]">
            {t("logs.linesCount", { count: filtered.length })}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("logs.searchPlaceholder")}
              className="c2ray-input py-1.5 pl-8 text-xs"
            />
          </div>

          <select
            aria-label={t("logs.allSources")}
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="c2ray-input w-auto py-1.5 text-xs"
          >
            <option value="all">{t("logs.allSources")}</option>
            <option value="xray">xray</option>
            <option value="aether">aether</option>
            <option value="psiphon">psiphon</option>
            <option value="hysteria">hysteria</option>
            <option value="dnstunnel">dnstunnel</option>
            <option value="firefoxvpn">firefoxvpn</option>
            <option value="c2ray">c2ray</option>
          </select>

          <select
            aria-label={t("logs.allLevels")}
            value={levelFilter}
            onChange={(e) => setLevelFilter(e.target.value)}
            className="c2ray-input w-auto py-1.5 text-xs"
          >
            <option value="all">{t("logs.allLevels")}</option>
            <option value="error">{t("logs.levelError")}</option>
            <option value="warn">{t("logs.levelWarn")}</option>
            <option value="info">{t("logs.levelInfo")}</option>
            <option value="debug">{t("logs.levelDebug")}</option>
          </select>

          <button
            type="button"
            onClick={togglePause}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)]"
          >
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {paused ? t("common.resume") : t("common.pause")}
          </button>

          <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
            />
            {t("logs.autoScroll")}
          </label>

          <button
            type="button"
            onClick={() => void onReloadLogs?.()}
            className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t("common.refresh")}
          </button>

          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            <Copy className="h-3.5 w-3.5" />
            {t("common.copy")}
          </button>

          <button
            type="button"
            onClick={() => void handleClear()}
            className="inline-flex items-center gap-1 rounded-xl border border-red-500/25 bg-red-500/10 px-2.5 py-1.5 text-xs text-[var(--status-danger)]"
          >
            <Trash2 className="h-3.5 w-3.5" />
            {t("common.clear")}
          </button>
        </div>
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => setSourceFilter("all")}
          className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition-colors ${
            sourceFilter === "all"
              ? "bg-cyan-500/18 text-[var(--brand-primary)] ring-1 ring-cyan-400/35"
              : "border border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          }`}
        >
          {t("logs.allSources")}
        </button>
        {(["xray", "aether", "psiphon", "hysteria", "dnstunnel", "firefoxvpn"] as CoreId[]).map(
          (src) => {
            const theme = CORE_THEME[src];
            const active = sourceFilter === src;
            return (
              <button
                key={src}
                type="button"
                onClick={() => setSourceFilter(active ? "all" : src)}
                className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-semibold transition-colors ${
                  active
                    ? theme.badgeSolid
                    : "border border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                <CoreIcon name={src} className={`h-3 w-3 ${theme.iconColor}`} />
                <span>{src}</span>
              </button>
            );
          },
        )}
        <button
          type="button"
          onClick={() => setSourceFilter(sourceFilter === "c2ray" ? "all" : "c2ray")}
          className={`rounded-lg px-2 py-1 text-[11px] font-semibold transition-colors ${
            sourceFilter === "c2ray"
              ? "bg-slate-500/20 text-[var(--text-primary)] ring-1 ring-slate-400/40"
              : "border border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          }`}
        >
          c2ray
        </button>
      </div>

      <div
        ref={scrollRef}
        className="custom-scroll flex-1 overflow-y-auto rounded-2xl border border-[var(--border-subtle)] bg-slate-950/90 p-4 font-mono text-xs text-slate-200"
      >
        {filtered.length === 0 ? (
          <div className="flex h-full items-center justify-center text-slate-500">
            {t("logs.empty")}
          </div>
        ) : (
          <div className="space-y-1">
            {filtered.map((entry, idx) => {
              const lvlColor =
                entry.level === "error"
                  ? "text-red-400"
                  : entry.level === "warn"
                    ? "text-amber-400"
                    : entry.level === "debug"
                      ? "text-slate-400"
                      : "text-cyan-400";
              const srcCoreId = getLogSourceCoreId(entry.source);
              return (
                <div key={`${entry.timestamp}-${idx}`} className="flex gap-2 break-all leading-relaxed">
                  <span className="shrink-0 text-slate-500">
                    {entry.timestamp.slice(11, 19)}
                  </span>
                  <span
                    className={`inline-flex shrink-0 items-center gap-1 rounded px-1.5 text-[10px] font-semibold ${
                      srcCoreId
                        ? CORE_THEME[srcCoreId].logBadge
                        : "bg-slate-800 text-slate-300"
                    }`}
                  >
                    {srcCoreId && <CoreIcon name={srcCoreId} className="h-2.5 w-2.5" />}
                    {entry.source}
                  </span>
                  <span className={`w-11 shrink-0 uppercase ${lvlColor}`}>
                    {entry.level}
                  </span>
                  <span className="flex-1 text-slate-200">{entry.message}</span>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </motion.div>
  );
}
