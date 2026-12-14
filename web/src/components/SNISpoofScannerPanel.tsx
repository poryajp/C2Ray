import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Globe,
  Play,
  Radar,
  SlidersHorizontal,
  Square,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type { SNISpoofScanEvent, SNISpoofTargetResult } from "../lib/types";
import { useToast } from "./Toast";

export const DEFAULT_SNI_TARGETS = [
  "hcaptcha.com",
  "www.sciencedirect.com",
  "auth.vercel.com",
  "chess.com",
  "unpkg.com",
  "static.cloudflareinsights.com",
  "www.speedtest.net",
].join("\n");

const ALL_CLOUDFLARE_PORTS = "443,2053,2083,2087,2096,8443";

interface SNISpoofScannerPanelProps {
  open: boolean;
  currentAddress: string;
  currentDecoySNI: string;
  scanEvent?: SNISpoofScanEvent | null;
  onApply: (ip: string, domain: string) => void;
  onScanningChange?: (scanning: boolean) => void;
}

function parsePorts(raw: string): number[] {
  const seen = new Set<number>();
  const out: number[] = [];
  for (const part of raw.split(",")) {
    const n = Number(part.trim());
    if (Number.isInteger(n) && n >= 1 && n <= 65535 && !seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  return out.length > 0 ? out : [443];
}

function latencyBadgeClass(ms: number | undefined): string {
  if (!ms || ms <= 0) {
    return "bg-[var(--bg-muted)] text-[var(--text-muted)]";
  }
  if (ms < 150) {
    return "bg-emerald-500/15 text-[var(--status-success)]";
  }
  if (ms < 350) {
    return "bg-amber-500/15 text-amber-700 dark:text-amber-300";
  }
  return "bg-red-500/15 text-[var(--status-danger)]";
}

export function SNISpoofScannerPanel({
  open,
  currentAddress,
  currentDecoySNI,
  scanEvent,
  onApply,
  onScanningChange,
}: SNISpoofScannerPanelProps) {
  const { t } = useI18n();
  const { pushToast } = useToast();

  const [targetsText, setTargetsText] = useState(DEFAULT_SNI_TARGETS);
  const [portsText, setPortsText] = useState("443");
  const [enableIpCheck, setEnableIpCheck] = useState(true);
  const [showOptions, setShowOptions] = useState(false);
  const [showUnavailable, setShowUnavailable] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [results, setResults] = useState<SNISpoofTargetResult[]>([]);
  const [userPublicIp, setUserPublicIp] = useState("");
  const [spoofLikelyOpen, setSpoofLikelyOpen] = useState(false);
  const [stage, setStage] = useState("");
  const [completedTargets, setCompletedTargets] = useState(0);
  const [totalTargets, setTotalTargets] = useState(0);
  const [scanDone, setScanDone] = useState(false);

  const prevOpenRef = useRef(false);

  useEffect(() => {
    onScanningChange?.(scanning);
  }, [scanning, onScanningChange]);

  // Sync live WebSocket scan events
  useEffect(() => {
    if (!scanEvent) return;
    setScanning(Boolean(scanEvent.running));
    if (scanEvent.stage) setStage(scanEvent.stage);
    if (scanEvent.user_public_ip !== undefined) {
      setUserPublicIp(scanEvent.user_public_ip || "");
    }
    setCompletedTargets(scanEvent.completed_targets || 0);
    setTotalTargets(scanEvent.total_targets || 0);
    setSpoofLikelyOpen(Boolean(scanEvent.spoof_likely_open));
    if (Array.isArray(scanEvent.results)) {
      setResults(scanEvent.results);
    }
    if (scanEvent.done || scanEvent.cancelled) {
      setScanDone(Boolean(scanEvent.done));
      setScanning(false);
    }
  }, [scanEvent]);

  const startScan = useCallback(async () => {
    if (scanning) return;
    setScanning(true);
    setScanDone(false);
    setResults([]);
    setCompletedTargets(0);
    setTotalTargets(0);
    setSpoofLikelyOpen(false);
    setStage("detecting_ip");

    try {
      const res = await api.scanSNISpoof({
        raw_targets: targetsText,
        ports: parsePorts(portsText),
        enable_ip_check: enableIpCheck,
      });
      const ev = res.result;
      setResults(ev.results || []);
      setUserPublicIp(ev.user_public_ip || "");
      setSpoofLikelyOpen(Boolean(ev.spoof_likely_open));
      setCompletedTargets(ev.completed_targets || 0);
      setTotalTargets(ev.total_targets || 0);
      setStage(ev.stage || "done");
      setScanDone(Boolean(ev.done));
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setScanning(false);
    }
  }, [scanning, targetsText, portsText, enableIpCheck, pushToast]);

  const stopScan = useCallback(async () => {
    try {
      await api.cancelSNISpoofScan();
    } catch {
      // ignore cancel errors
    }
  }, []);

  // Auto-run scan the first time the panel is opened with no results yet
  useEffect(() => {
    const justOpened = open && !prevOpenRef.current;
    prevOpenRef.current = open;
    if (justOpened && results.length === 0 && !scanning) {
      void startScan();
    }
  }, [open, results.length, scanning, startScan]);

  const workingResults = useMemo(
    () => results.filter((r) => r.status === "ok"),
    [results],
  );
  const unavailableResults = useMemo(
    () => results.filter((r) => r.status !== "ok"),
    [results],
  );

  if (!open) return null;

  const progressPct =
    totalTargets > 0
      ? Math.min(100, Math.round((completedTargets / totalTargets) * 100))
      : 0;

  return (
    <div className="space-y-3 rounded-2xl border border-cyan-500/30 bg-[var(--bg-surface)]/85 p-3.5">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Radar
            className={`h-4 w-4 text-[var(--brand-primary)] ${
              scanning ? "animate-spin" : ""
            }`}
          />
          <div>
            <div className="text-xs font-semibold text-[var(--text-primary)]">
              {t("editor.sniScannerTitle")}
            </div>
            <p className="text-[11px] text-[var(--text-muted)]">
              {t("editor.sniScannerDesc")}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setShowOptions((v) => !v)}
            className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium transition-colors ${
              showOptions
                ? "border-cyan-500/45 bg-cyan-500/12 text-[var(--brand-primary)]"
                : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <SlidersHorizontal className="h-3 w-3" />
            <span>{t("editor.sniScannerOptions")}</span>
          </button>

          {scanning ? (
            <button
              type="button"
              onClick={() => void stopScan()}
              className="inline-flex items-center gap-1 rounded-lg bg-red-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--status-danger)] ring-1 ring-red-500/30 hover:bg-red-500/25"
            >
              <Square className="h-3 w-3" />
              <span>{t("editor.sniScannerStop")}</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void startScan()}
              className="inline-flex items-center gap-1 rounded-lg bg-gradient-to-r from-cyan-500 to-sky-500 px-2.5 py-1 text-[11px] font-semibold text-white shadow-sm hover:brightness-110"
            >
              <Play className="h-3 w-3" />
              <span>
                {results.length > 0
                  ? t("editor.sniScannerRescan")
                  : t("editor.sniScannerStart")}
              </span>
            </button>
          )}
        </div>
      </div>

      {/* Collapsible Targets & Port Options */}
      {showOptions && (
        <div className="space-y-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-[var(--text-secondary)]">
              {t("editor.sniScannerTargetsLabel")}
            </span>
            <button
              type="button"
              onClick={() => setTargetsText(DEFAULT_SNI_TARGETS)}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[10px] font-medium text-[var(--brand-primary)]"
            >
              {t("editor.sniScannerResetDefaults")}
            </button>
          </div>
          <textarea
            rows={4}
            value={targetsText}
            onChange={(e) => setTargetsText(e.target.value)}
            placeholder="hcaptcha.com&#10;chess.com"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            className="c2ray-input c2ray-textarea-auto font-mono text-[11px]"
          />

          <div className="grid gap-2.5 sm:grid-cols-2">
            <div>
              <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-[var(--text-secondary)]">
                <span>{t("editor.sniScannerPortsLabel")}</span>
                <div className="flex gap-1">
                  <button
                    type="button"
                    onClick={() => setPortsText("443")}
                    className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)] hover:text-[var(--brand-primary)]"
                  >
                    443
                  </button>
                  <button
                    type="button"
                    onClick={() => setPortsText(ALL_CLOUDFLARE_PORTS)}
                    className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10px] text-[var(--brand-primary)]"
                  >
                    {t("editor.sniScannerAllPorts")}
                  </button>
                </div>
              </div>
              <input
                type="text"
                value={portsText}
                onChange={(e) => setPortsText(e.target.value)}
                placeholder="443"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                className="c2ray-input font-mono text-xs"
              />
            </div>

            <div className="flex items-end">
              <label className="flex w-full cursor-pointer items-center justify-between rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-xs text-[var(--text-primary)]">
                <span>{t("editor.sniScannerIpCheckLabel")}</span>
                <input
                  type="checkbox"
                  checked={enableIpCheck}
                  onChange={(e) => setEnableIpCheck(e.target.checked)}
                />
              </label>
            </div>
          </div>
        </div>
      )}

      {/* Progress & Public IP strip */}
      {(scanning || totalTargets > 0) && (
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)]">
            <span className="font-medium">
              {scanning
                ? stage === "detecting_ip"
                  ? t("editor.sniScannerDetectingIp")
                  : t("editor.sniScannerProgress", {
                      done: completedTargets,
                      total: totalTargets,
                    })
                : t("editor.sniScannerComplete", {
                    ok: workingResults.length,
                    total: results.length,
                  })}
            </span>
            {userPublicIp && (
              <span className="inline-flex items-center gap-1 font-mono text-[10px] text-[var(--text-muted)]">
                <Globe className="h-3 w-3 text-[var(--brand-primary)]" />
                {t("editor.sniScannerYourIp", { ip: userPublicIp })}
              </span>
            )}
          </div>
          {scanning && (
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-muted)]">
              <div
                className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-sky-500 transition-all duration-200"
                style={{ width: `${totalTargets > 0 ? progressPct : 18}%` }}
              />
            </div>
          )}
        </div>
      )}

      {/* Verdict Banner */}
      {!scanning && scanDone && (
        <div
          className={`flex items-center gap-2 rounded-xl border px-3 py-2 text-[11px] font-medium ${
            spoofLikelyOpen
              ? "border-emerald-500/35 bg-emerald-500/12 text-[var(--status-success)]"
              : workingResults.length > 0
                ? "border-amber-500/35 bg-amber-500/12 text-amber-800 dark:text-amber-300"
                : "border-red-500/30 bg-red-500/10 text-[var(--status-danger)]"
          }`}
        >
          {spoofLikelyOpen ? (
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          ) : (
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          )}
          <span>
            {spoofLikelyOpen
              ? t("editor.sniScannerVerdictOpen")
              : workingResults.length > 0
                ? t("editor.sniScannerVerdictUnverified")
                : t("editor.sniScannerVerdictNone")}
          </span>
        </div>
      )}

      {/* Current Applied Strip */}
      {(currentAddress.trim() || currentDecoySNI.trim()) && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg bg-[var(--bg-muted)]/60 px-2.5 py-1.5 font-mono text-[10px] text-[var(--text-muted)]">
          <span>
            Addr:{" "}
            <strong className="text-[var(--text-primary)]">
              {currentAddress.trim() || "-"}
            </strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            SNI:{" "}
            <strong className="text-[var(--text-primary)]">
              {currentDecoySNI.trim() || "-"}
            </strong>
          </span>
        </div>
      )}

      {/* Working Results List (sorted by lowest latency) */}
      {workingResults.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-[11px] font-semibold text-[var(--text-secondary)]">
            {t("editor.sniScannerClickToApply")}
          </div>
          <div className="custom-scroll max-h-56 space-y-1.5 overflow-y-auto pr-1">
            {workingResults.map((r) => {
              const isApplied =
                currentAddress.trim() === r.ip &&
                currentDecoySNI.trim().toLowerCase() === r.target.toLowerCase();
              return (
                <button
                  key={`${r.target}-${r.ip}`}
                  type="button"
                  onClick={() => onApply(r.ip, r.target)}
                  className={`flex w-full items-center justify-between gap-2 rounded-xl border px-3 py-2 text-left transition-colors ${
                    isApplied
                      ? "border-emerald-500/50 bg-emerald-500/12"
                      : "border-[var(--border-subtle)] bg-[var(--bg-muted)]/70 hover:border-cyan-500/45 hover:bg-cyan-500/8"
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate font-mono text-xs font-semibold text-[var(--text-primary)]">
                        {r.target}
                      </span>
                      <span className="font-mono text-[11px] text-[var(--text-muted)]">
                        → {r.ip}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      {r.port_results
                        ?.filter((p) => p.open)
                        .map((p) => (
                          <span
                            key={p.port}
                            className="rounded bg-emerald-500/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[var(--status-success)]"
                          >
                            {p.port}
                          </span>
                        ))}
                      {r.ip_check && (
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                            r.ip_check.matched
                              ? "bg-emerald-500/15 text-[var(--status-success)]"
                              : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                          }`}
                        >
                          {r.ip_check.matched
                            ? "IP ✔"
                            : r.ip_check.detected_ip
                              ? `IP ✖ (${r.ip_check.detected_ip})`
                              : "IP ✖"}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <span
                      className={`rounded-full px-2 py-0.5 font-mono text-[11px] font-bold tabular-nums ${latencyBadgeClass(
                        r.latency_ms,
                      )}`}
                    >
                      {r.latency_ms && r.latency_ms > 0
                        ? `${r.latency_ms} ms`
                        : "OK"}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[10px] font-semibold ${
                        isApplied
                          ? "bg-emerald-500/20 text-[var(--status-success)]"
                          : "bg-cyan-500/15 text-[var(--brand-primary)]"
                      }`}
                    >
                      {isApplied ? (
                        <>
                          <Check className="h-3 w-3" />
                          {t("editor.sniScannerAppliedBadge")}
                        </>
                      ) : (
                        t("editor.sniScannerUseBtn")
                      )}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Unavailable / Filtered / Failed Targets */}
      {unavailableResults.length > 0 && (
        <div className="border-t border-[var(--border-subtle)] pt-2">
          <button
            type="button"
            onClick={() => setShowUnavailable((v) => !v)}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          >
            {showUnavailable ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
            <span>
              {t("editor.sniScannerToggleUnavailable", {
                count: unavailableResults.length,
              })}
            </span>
          </button>

          {showUnavailable && (
            <div className="custom-scroll mt-2 max-h-36 space-y-1 overflow-y-auto pr-1">
              {unavailableResults.map((r, idx) => (
                <div
                  key={`${r.target}-${r.ip || idx}`}
                  className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)]/40 px-2.5 py-1.5 font-mono text-[10px]"
                >
                  <div className="min-w-0 truncate text-[var(--text-secondary)]">
                    <span className="font-semibold">{r.target}</span>
                    {r.ip && (
                      <span className="text-[var(--text-muted)]"> → {r.ip}</span>
                    )}
                    {r.error && (
                      <span className="text-[var(--text-muted)]"> ({r.error})</span>
                    )}
                  </div>
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 uppercase font-semibold ${
                      r.status === "filtered"
                        ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                        : "bg-red-500/12 text-[var(--status-danger)]"
                    }`}
                  >
                    {r.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
