import {
  Pause,
  Play,
  Radar,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useMemo, useState } from "react";
import { useToast } from "../components/Toast";
import { CORE_THEME } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type { ConnectionEntry } from "../lib/types";

interface ConnectionsPageProps {
  connections: ConnectionEntry[];
  capturing: boolean;
  coreRunning: boolean;
  onToggleCapture: (enabled: boolean) => Promise<void>;
  onClear: () => Promise<void>;
  onReload: () => Promise<void>;
}

type OutboundFilter = "all" | "proxy" | "direct" | "block" | "pinned";

function formatConnTime(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function outboundBadgeClass(tag: string): string {
  const t = tag.toLowerCase();
  if (t === "direct") {
    return "bg-emerald-500/15 text-[var(--status-success)] ring-1 ring-emerald-500/25";
  }
  if (t === "block") {
    return "bg-red-500/15 text-[var(--status-danger)] ring-1 ring-red-500/25";
  }
  if (t.includes("aether")) return CORE_THEME.aether.badge;
  if (t.includes("psiphon")) return CORE_THEME.psiphon.badge;
  if (t.includes("hysteria")) return CORE_THEME.hysteria.badge;
  if (t.includes("dnstunnel") || t.includes("dns-tunnel")) return CORE_THEME.dnstunnel.badge;
  if (t.includes("firefoxvpn")) return CORE_THEME.firefoxvpn.badge;
  if (t.startsWith("pinned-")) {
    return "bg-indigo-500/15 text-[var(--brand-secondary)] ring-1 ring-indigo-500/25";
  }
  return CORE_THEME.xray.badge;
}

export function ConnectionsPage({
  connections,
  capturing,
  coreRunning,
  onToggleCapture,
  onClear,
  onReload,
}: ConnectionsPageProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const [search, setSearch] = useState("");
  const [outboundFilter, setOutboundFilter] = useState<OutboundFilter>("all");
  const [paused, setPaused] = useState(false);
  const [frozenList, setFrozenList] = useState<ConnectionEntry[]>([]);
  const [toggling, setToggling] = useState(false);

  const sourceList = useMemo(
    () =>
      (paused ? frozenList : connections).filter(
        (c) =>
          c.inbound.toLowerCase() !== "api-in" &&
          c.outbound.toLowerCase() !== "api",
      ),
    [paused, frozenList, connections],
  );

  const counts = useMemo(() => {
    let proxy = 0;
    let direct = 0;
    let block = 0;
    let pinned = 0;
    for (const c of sourceList) {
      const o = c.outbound.toLowerCase();
      if (o === "direct") direct++;
      else if (o === "block") block++;
      else if (o.startsWith("pinned-")) pinned++;
      else proxy++;
    }
    return { all: sourceList.length, proxy, direct, block, pinned };
  }, [sourceList]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return sourceList.filter((c) => {
      const o = c.outbound.toLowerCase();
      if (outboundFilter === "direct" && o !== "direct") return false;
      if (outboundFilter === "block" && o !== "block") return false;
      if (outboundFilter === "pinned" && !o.startsWith("pinned-")) return false;
      if (
        outboundFilter === "proxy" &&
        (o === "direct" || o === "block" || o.startsWith("pinned-"))
      ) {
        return false;
      }
      if (q) {
        const hay = `${c.destination} ${c.source} ${c.inbound} ${c.outbound} ${c.network}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [sourceList, outboundFilter, search]);

  async function handleToggle(next: boolean) {
    setToggling(true);
    try {
      await onToggleCapture(next);
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setToggling(false);
    }
  }

  function handlePauseToggle() {
    if (!paused) {
      setFrozenList(connections);
      setPaused(true);
    } else {
      setPaused(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
            {t("conn.title")}
          </h1>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            {t("conn.subtitle")}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/25 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-[var(--status-success)]">
            <ShieldCheck className="h-3.5 w-3.5" />
            {t("conn.ramBadge")}
          </span>

          <label className="inline-flex cursor-pointer items-center gap-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3.5 py-1.5 text-xs font-semibold text-[var(--text-primary)]">
            <span className="relative flex h-2 w-2">
              {capturing && coreRunning && (
                <span className="beacon-ring absolute inline-flex h-full w-full rounded-full bg-emerald-400" />
              )}
              <span
                className={`relative inline-flex h-2 w-2 rounded-full ${
                  capturing && coreRunning
                    ? "bg-emerald-500"
                    : capturing
                      ? "bg-amber-500"
                      : "bg-slate-400"
                }`}
              />
            </span>
            <span>{capturing ? t("conn.captureActive") : t("conn.captureOff")}</span>
            <input
              type="checkbox"
              aria-label={t("conn.captureActive")}
              disabled={toggling}
              checked={capturing}
              onChange={(e) => void handleToggle(e.target.checked)}
              {...({ switch: "" } as Record<string, string>)}
            />
          </label>
        </div>
      </div>

      {/* Filter & Controls Toolbar */}
      <div className="glass-surface flex flex-wrap items-center justify-between gap-2.5 rounded-2xl p-3">
        <div className="flex flex-1 flex-wrap items-center gap-2">
          <div className="relative min-w-[200px] flex-1 max-w-sm">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("conn.searchPlaceholder")}
              className="c2ray-input py-1.5 pl-9 text-xs"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1">
            {(
              [
                ["all", t("conn.filterAll", { count: counts.all })],
                ["proxy", t("conn.filterProxy", { count: counts.proxy })],
                ["direct", t("conn.filterDirect", { count: counts.direct })],
                ["block", t("conn.filterBlock", { count: counts.block })],
                ...(counts.pinned > 0
                  ? [["pinned", t("conn.filterPinned", { count: counts.pinned })]]
                  : []),
              ] as Array<[OutboundFilter, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setOutboundFilter(key)}
                className={`rounded-xl px-2.5 py-1.5 text-xs font-semibold transition-colors ${
                  outboundFilter === key
                    ? "bg-cyan-500/18 text-[var(--brand-primary)] ring-1 ring-cyan-400/35"
                    : "border border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={handlePauseToggle}
            className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold ${
              paused
                ? "border-amber-500/35 bg-amber-500/15 text-[var(--status-warning)]"
                : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {paused ? t("common.resume") : t("common.pause")}
          </button>
          <button
            type="button"
            onClick={() => void onReload()}
            className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t("common.refresh")}
          </button>
          <button
            type="button"
            onClick={() => {
              setFrozenList([]);
              void onClear();
            }}
            className="inline-flex items-center gap-1 rounded-xl border border-red-500/20 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-[var(--status-danger)] hover:bg-red-500/20"
          >
            <Trash2 className="h-3.5 w-3.5" />
            {t("common.clear")}
          </button>
        </div>
      </div>

      {/* Connections Table */}
      <div className="glass-elevated overflow-hidden rounded-3xl">
        {filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center p-12 text-center">
            <Radar
              className={`h-10 w-10 text-[var(--brand-primary)] ${
                capturing && coreRunning ? "animate-pulse" : "opacity-60"
              }`}
            />
            <h2 className="mt-3 text-base font-semibold text-[var(--text-primary)]">
              {!capturing
                ? t("conn.emptyDisabledTitle")
                : !coreRunning
                  ? t("conn.emptyStoppedTitle")
                  : t("conn.emptyWaitingTitle")}
            </h2>
            <p className="mt-1 max-w-md text-xs text-[var(--text-secondary)]">
              {!capturing
                ? t("conn.emptyDisabledDesc")
                : t("conn.emptyWaitingDesc")}
            </p>
            {!capturing && (
              <button
                type="button"
                disabled={toggling}
                onClick={() => void handleToggle(true)}
                className="mt-4 inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 py-2 text-xs font-semibold text-white shadow-md shadow-cyan-500/15 disabled:opacity-50"
              >
                <Radar className="h-3.5 w-3.5" />
                {t("conn.enableCapture")}
              </button>
            )}
          </div>
        ) : (
          <div className="table-wrapper custom-scroll">
            <table className="c2ray-table">
              <thead>
                <tr>
                  <th>{t("conn.colTime")}</th>
                  <th>{t("conn.colInbound")}</th>
                  <th>{t("conn.colProto")}</th>
                  <th>{t("conn.colDestination")}</th>
                  <th>{t("conn.colSource")}</th>
                  <th className="text-right">{t("conn.colOutbound")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((conn) => (
                  <tr
                    key={conn.id}
                    className="server-row transition-colors hover:bg-[var(--bg-muted)]"
                  >
                    <td
                      data-label="Time"
                      className="tabular-nums font-mono text-xs text-[var(--text-muted)]"
                    >
                      {formatConnTime(conn.timestamp)}
                    </td>
                    <td data-label="Inbound">
                      <span className="rounded-md bg-[var(--bg-muted)] px-2 py-0.5 font-mono text-[11px] font-medium text-[var(--text-secondary)]">
                        {conn.inbound}
                      </span>
                    </td>
                    <td data-label="Proto">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                          conn.network === "udp"
                            ? "bg-amber-500/15 text-[var(--status-warning)]"
                            : "bg-sky-500/15 text-[var(--brand-primary)]"
                        }`}
                      >
                        {conn.network}
                      </span>
                    </td>
                    <th
                      scope="row"
                      className="max-w-[340px] truncate font-mono text-xs font-semibold text-[var(--text-primary)]"
                      title={conn.destination}
                    >
                      {conn.destination}
                    </th>
                    <td
                      data-label="Source"
                      className="tabular-nums font-mono text-xs text-[var(--text-secondary)]"
                    >
                      {conn.source}
                    </td>
                    <td data-label="Outbound" className="text-right">
                      <span
                        className={`inline-flex rounded-md px-2 py-0.5 font-mono text-[11px] font-bold uppercase ${outboundBadgeClass(conn.outbound)}`}
                      >
                        {conn.outbound}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
