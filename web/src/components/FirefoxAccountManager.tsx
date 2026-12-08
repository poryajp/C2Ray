import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Download,
  KeyRound,
  LogIn,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type {
  FirefoxVPNAccount,
  FirefoxVPNBackupInspectResult,
  FirefoxVPNSignInView,
} from "../lib/types";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

interface FirefoxAccountManagerProps {
  installed: boolean;
  compact?: boolean;
  onAccountsChanged?: () => void;
}

type AddTab = "direct" | "backup" | "browser";

function formatGB(bytes?: number): string {
  if (!bytes || bytes <= 0) return "0 GB";
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function readFileBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = typeof reader.result === "string" ? reader.result : "";
      const comma = res.indexOf(",");
      resolve(comma >= 0 ? res.slice(comma + 1) : res);
    };
    reader.onerror = () => reject(reader.error || new Error("failed to read file"));
    reader.readAsDataURL(file);
  });
}

export function FirefoxAccountManager({
  installed,
  compact = false,
  onAccountsChanged,
}: FirefoxAccountManagerProps) {
  const { t } = useI18n();
  const { pushToast } = useToast();

  const [accounts, setAccounts] = useState<FirefoxVPNAccount[]>([]);
  const [thresholdPct, setThresholdPct] = useState<number>(95);
  const [savingThreshold, setSavingThreshold] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loadErr, setLoadErr] = useState("");
  const [busyId, setBusyId] = useState<string>("");
  const [confirmDeleteId, setConfirmDeleteId] = useState<string>("");
  const [exporting, setExporting] = useState(false);

  // Add/Sign-in modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [addTab, setAddTab] = useState<AddTab>("direct");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [sessionToken, setSessionToken] = useState("");
  const [submittingAuth, setSubmittingAuth] = useState(false);
  const [signInView, setSignInView] = useState<FirefoxVPNSignInView | null>(null);
  const [stepCode, setStepCode] = useState("");
  const pollTimerRef = useRef<number | undefined>(undefined);

  // Backup import state
  const [backupB64, setBackupB64] = useState("");
  const [backupFileName, setBackupFileName] = useState("");
  const [backupInspect, setBackupInspect] = useState<FirefoxVPNBackupInspectResult | null>(null);
  const [inspectingBackup, setInspectingBackup] = useState(false);
  const [importingBackup, setImportingBackup] = useState(false);

  const loadAccounts = useCallback(async () => {
    if (!installed) {
      setAccounts([]);
      return;
    }
    setLoading(true);
    setLoadErr("");
    try {
      const res = await api.listFirefoxVPNAccounts();
      const sorted = [...(res.accounts || [])].sort((a, b) => a.position - b.position);
      setAccounts(sorted);
      if (typeof res.switch_threshold_percent === "number" && res.switch_threshold_percent > 0) {
        setThresholdPct(res.switch_threshold_percent);
      }
    } catch (err) {
      setLoadErr(err instanceof Error ? err.message : t("common.actionFailed"));
    } finally {
      setLoading(false);
    }
  }, [installed]);

  useEffect(() => {
    void loadAccounts();
  }, [loadAccounts]);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== undefined) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = undefined;
    }
  }, []);

  useEffect(() => {
    return () => stopPolling();
  }, [stopPolling]);

  const sortedAccounts = useMemo(
    () => [...accounts].sort((a, b) => a.position - b.position),
    [accounts],
  );

  const callbacksRef = useRef({ loadAccounts, onAccountsChanged, pushToast, t });
  callbacksRef.current = { loadAccounts, onAccountsChanged, pushToast, t };

  // Poll multi-step sign-in state reliably (independent of parent 1s WS re-renders)
  const signInId = signInView?.id;
  const signInStep = signInView?.step;

  useEffect(() => {
    stopPolling();
    if (!modalOpen || !signInId || !signInStep) return;

    if (signInStep === "done") {
      callbacksRef.current.pushToast(
        callbacksRef.current.t("firefoxvpn.signInSuccess", {
          email: signInView?.email || "",
        }),
        "success",
      );
      setSignInView(null);
      setModalOpen(false);
      setEmail("");
      setPassword("");
      setSessionToken("");
      setStepCode("");
      void callbacksRef.current.loadAccounts();
      callbacksRef.current.onAccountsChanged?.();
      return;
    }

    if (signInStep === "failed" || signInStep === "cancelled") {
      return;
    }

    let cancelled = false;
    const isWorking = signInStep === "starting" || signInStep === "working";
    const pollIntervalMs = isWorking ? 750 : 2000;
    const firstDelayMs = isWorking ? 350 : 2000;

    const scheduleNext = (delay: number) => {
      pollTimerRef.current = window.setTimeout(async () => {
        if (cancelled) return;
        try {
          const next = await api.getFirefoxVPNSignIn(signInId);
          if (cancelled) return;
          setSignInView((prev) => {
            if (
              prev &&
              prev.id === next.id &&
              prev.step === next.step &&
              prev.updated === next.updated &&
              prev.captcha === next.captcha &&
              prev.error === next.error &&
              prev.message === next.message
            ) {
              return prev;
            }
            return next;
          });
        } catch {
          // Ignore transient poll errors
        } finally {
          if (!cancelled) {
            scheduleNext(pollIntervalMs);
          }
        }
      }, delay);
    };

    scheduleNext(firstDelayMs);

    return () => {
      cancelled = true;
      stopPolling();
    };
  }, [modalOpen, signInId, signInStep, stopPolling]);

  async function handleSaveThreshold() {
    setSavingThreshold(true);
    try {
      const val = Math.max(1, Math.min(100, Math.round(thresholdPct)));
      const res = await api.setFirefoxVPNAccountThreshold(val);
      setThresholdPct(res.switch_threshold_percent);
      pushToast(t("firefoxvpn.thresholdSaved"), "success");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setSavingThreshold(false);
    }
  }

  async function handleMove(index: number, delta: -1 | 1) {
    const target = index + delta;
    if (target < 0 || target >= sortedAccounts.length) return;
    const next = [...sortedAccounts];
    const [moved] = next.splice(index, 1);
    next.splice(target, 0, moved);
    setAccounts(next.map((a, i) => ({ ...a, position: i })));
    try {
      await api.reorderFirefoxVPNAccounts(next.map((a) => a.id));
      await loadAccounts();
      onAccountsChanged?.();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
      void loadAccounts();
    }
  }

  async function handleActivate(acc: FirefoxVPNAccount) {
    setBusyId(acc.id);
    try {
      await api.activateFirefoxVPNAccount(acc.id);
      await loadAccounts();
      onAccountsChanged?.();
      pushToast(t("firefoxvpn.accountActivated", { email: acc.email }), "success");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setBusyId("");
    }
  }

  async function handleToggleEnabled(acc: FirefoxVPNAccount) {
    setBusyId(acc.id);
    try {
      await api.setFirefoxVPNAccountEnabled(acc.id, !acc.enabled);
      await loadAccounts();
      onAccountsChanged?.();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setBusyId("");
    }
  }

  async function handleRefreshAccount(acc: FirefoxVPNAccount) {
    setBusyId(acc.id);
    try {
      await api.refreshFirefoxVPNAccount(acc.id);
      await loadAccounts();
      onAccountsChanged?.();
      pushToast(t("firefoxvpn.accountRefreshed", { email: acc.email }), "success");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setBusyId("");
    }
  }

  async function handleDelete(acc: FirefoxVPNAccount) {
    setBusyId(acc.id);
    try {
      await api.deleteFirefoxVPNAccount(acc.id);
      setConfirmDeleteId("");
      await loadAccounts();
      onAccountsChanged?.();
      pushToast(t("firefoxvpn.accountDeleted", { email: acc.email }), "info");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setBusyId("");
    }
  }

  async function handleReauth(acc: FirefoxVPNAccount) {
    setAddTab("direct");
    setEmail(acc.email);
    setPassword("");
    setStepCode("");
    setSignInView(null);
    setModalOpen(true);
    setSubmittingAuth(true);
    try {
      const view = await api.startFirefoxVPNSignIn({ account_id: acc.id });
      setSignInView(view);
    } catch (err) {
      // Fallback to password entry if stored password isn't available or expired
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "info");
    } finally {
      setSubmittingAuth(false);
    }
  }

  async function handleExportBackup() {
    setExporting(true);
    try {
      await api.exportFirefoxVPNBackup();
      pushToast(t("firefoxvpn.backupExported"), "success");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setExporting(false);
    }
  }

  async function handleDirectSignIn(e: FormEvent) {
    e.preventDefault();
    setSubmittingAuth(true);
    setStepCode("");
    try {
      const view = await api.startFirefoxVPNSignIn({
        email: email.trim(),
        password,
      });
      setSignInView(view);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setSubmittingAuth(false);
    }
  }

  async function handleBrowserSignIn(e: FormEvent) {
    e.preventDefault();
    setSubmittingAuth(true);
    setStepCode("");
    try {
      const view = await api.startFirefoxVPNBrowserSignIn({
        email: email.trim(),
        session_token: sessionToken.trim(),
      });
      setSignInView(view);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setSubmittingAuth(false);
    }
  }

  async function handleAnswerStep(e: FormEvent) {
    e.preventDefault();
    if (!signInView) return;
    setSubmittingAuth(true);
    try {
      const next = await api.answerFirefoxVPNSignIn(signInView.id, stepCode.trim());
      setSignInView(next);
      setStepCode("");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setSubmittingAuth(false);
    }
  }

  async function handleConfirmEmailLink() {
    if (!signInView) return;
    setSubmittingAuth(true);
    try {
      const next = await api.answerFirefoxVPNSignIn(signInView.id, "");
      setSignInView(next);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setSubmittingAuth(false);
    }
  }

  async function handleCancelFlow() {
    stopPolling();
    const id = signInView?.id;
    setSignInView(null);
    setStepCode("");
    if (id) {
      await api.cancelFirefoxVPNSignIn(id).catch(() => {});
    }
  }

  function handleCloseModal() {
    if (
      signInView &&
      signInView.step !== "done" &&
      signInView.step !== "failed" &&
      signInView.step !== "cancelled"
    ) {
      void api.cancelFirefoxVPNSignIn(signInView.id).catch(() => {});
    }
    stopPolling();
    setSignInView(null);
    setStepCode("");
    setBackupInspect(null);
    setBackupB64("");
    setBackupFileName("");
    setModalOpen(false);
  }

  async function handleSelectBackupFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setInspectingBackup(true);
    setBackupInspect(null);
    setBackupFileName(file.name);
    try {
      const b64 = await readFileBase64(file);
      setBackupB64(b64);
      const preview = await api.inspectFirefoxVPNBackup(b64);
      setBackupInspect(preview);
    } catch (err) {
      setBackupB64("");
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setInspectingBackup(false);
    }
  }

  async function handleImportBackup() {
    if (!backupB64) return;
    setImportingBackup(true);
    try {
      const res = await api.importFirefoxVPNBackup(backupB64);
      pushToast(
        t("firefoxvpn.backupImported", {
          added: res.added,
          updated: res.updated,
        }),
        "success",
      );
      setBackupInspect(null);
      setBackupB64("");
      setBackupFileName("");
      setModalOpen(false);
      await loadAccounts();
      onAccountsChanged?.();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : t("common.actionFailed"), "error");
    } finally {
      setImportingBackup(false);
    }
  }

  function statusBadgeClass(acc: FirefoxVPNAccount): string {
    if (!acc.enabled) {
      return "bg-zinc-500/15 text-[var(--text-muted)]";
    }
    if (acc.active && acc.status === "ready") {
      return "bg-emerald-500/15 text-[var(--status-success)]";
    }
    if (acc.status === "ready") {
      return "bg-cyan-500/15 text-[var(--brand-primary)]";
    }
    if (acc.status === "quota_exceeded" || acc.status === "reauth_needed") {
      return "bg-amber-500/18 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300";
    }
    return "bg-red-500/15 text-[var(--status-danger)]";
  }

  function statusLabel(acc: FirefoxVPNAccount): string {
    if (!acc.enabled) return t("firefoxvpn.statusDisabled");
    if (acc.active && acc.status === "ready") return t("firefoxvpn.statusActive");
    switch (acc.status) {
      case "ready":
        return t("firefoxvpn.statusReady");
      case "quota_exceeded":
        return t("firefoxvpn.statusQuotaExceeded");
      case "reauth_needed":
        return t("firefoxvpn.statusReauthNeeded");
      case "cooldown":
        return t("firefoxvpn.statusCooldown");
      default:
        return acc.status || t("firefoxvpn.statusError");
    }
  }

  const needsInteractiveInput =
    signInView &&
    (signInView.step === "need_email_code" ||
      signInView.step === "need_totp" ||
      signInView.step === "need_unblock_code" ||
      signInView.step === "need_captcha");

  const isPollingStep =
    signInView &&
    (signInView.step === "starting" ||
      signInView.step === "working" ||
      signInView.step === "need_email_link");

  if (!installed) {
    return (
      <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4 text-xs text-[var(--text-secondary)]">
        {t("firefoxvpn.installRequiredForAccounts")}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-[var(--text-primary)]">
            {t("firefoxvpn.accountsTitle")}
          </h3>
          {!compact && (
            <p className="text-xs text-[var(--text-secondary)]">
              {t("firefoxvpn.accountsDesc")}
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setSignInView(null);
              setAddTab("direct");
              setModalOpen(true);
            }}
            className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-orange-500 to-amber-500 px-3 py-1.5 text-xs font-semibold text-white shadow-sm hover:opacity-95"
          >
            <Plus className="h-3.5 w-3.5" />
            {t("firefoxvpn.addAccount")}
          </button>
          <button
            type="button"
            disabled={exporting || sortedAccounts.length === 0}
            onClick={() => void handleExportBackup()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:border-orange-500/40 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-orange-600 dark:text-orange-400" />
            {t("firefoxvpn.exportBackup")}
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadAccounts()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:border-cyan-500/40 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("common.refresh")}
          </button>
        </div>
      </div>

      {/* Auto-switch threshold bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium text-[var(--text-secondary)]">
            {t("firefoxvpn.switchThreshold")}
          </span>
          <input
            type="range"
            min={50}
            max={100}
            step={1}
            value={thresholdPct}
            onChange={(e) => setThresholdPct(Number(e.target.value))}
            className="w-28 accent-orange-500"
          />
          <input
            type="number"
            min={1}
            max={100}
            value={thresholdPct}
            onChange={(e) => setThresholdPct(Number(e.target.value) || 95)}
            className="c2ray-input w-16 py-1 text-center tabular-nums"
          />
          <span className="text-[var(--text-muted)]">%</span>
        </div>
        <button
          type="button"
          disabled={savingThreshold}
          onClick={() => void handleSaveThreshold()}
          className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[11px] font-semibold text-[var(--text-primary)] hover:border-orange-500/40 disabled:opacity-50"
        >
          {savingThreshold ? t("common.saving") : t("common.save")}
        </button>
      </div>

      {/* Daemon error if account manager could not connect */}
      {loadErr && (
        <div className="flex items-start gap-2 rounded-2xl border border-red-500/35 bg-red-500/12 px-3.5 py-2.5 text-xs text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <span className="min-w-0 break-all">{loadErr}</span>
        </div>
      )}

      {/* Accounts list */}
      {sortedAccounts.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-[var(--border-strong)] bg-[var(--bg-muted)]/50 px-4 py-6 text-center text-xs text-[var(--text-secondary)]">
          {t("firefoxvpn.noAccounts")}
        </div>
      ) : (
        <div className="space-y-2">
          {sortedAccounts.map((acc, idx) => {
            const unlimited = Boolean(acc.usage?.unlimited);
            const pct = unlimited ? 0 : Math.min(100, Math.max(0, acc.used_percent || 0));
            const barColor =
              pct >= thresholdPct
                ? "bg-red-500"
                : pct >= 80
                  ? "bg-amber-500"
                  : "bg-emerald-500";
            const busy = busyId === acc.id;

            return (
              <div
                key={acc.id}
                className={`rounded-2xl border p-3.5 text-xs transition-colors ${
                  acc.active
                    ? "border-orange-500/45 bg-orange-500/5"
                    : "border-[var(--border-subtle)] bg-[var(--bg-muted)]"
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded-md bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] font-bold tabular-nums text-[var(--text-muted)]">
                        #{idx + 1}
                      </span>
                      <span className="truncate font-semibold text-[var(--text-primary)]">
                        <bdi dir="ltr">{acc.email || acc.name || acc.id}</bdi>
                      </span>
                      <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${statusBadgeClass(acc)}`}>
                        {statusLabel(acc)}
                      </span>
                      {acc.device_registered && (
                        <span className="rounded-full bg-indigo-500/15 px-2 py-0.5 text-[10px] font-medium text-indigo-700 dark:bg-indigo-500/12 dark:text-indigo-400">
                          {t("firefoxvpn.deviceRegistered")}
                        </span>
                      )}
                    </div>

                    {/* Quota bar */}
                    <div className="flex flex-wrap items-center gap-2 pt-0.5 text-[11px] text-[var(--text-secondary)]">
                      {unlimited ? (
                        <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          {t("firefoxvpn.unlimitedQuota")}
                        </span>
                      ) : acc.usage && acc.usage.limit_bytes > 0 ? (
                        <>
                          <div className="h-1.5 w-28 overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                            <div
                              className={`h-full rounded-full ${barColor}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <span className="tabular-nums">
                            {formatGB(acc.usage.remaining_bytes)} / {formatGB(acc.usage.limit_bytes)} ({pct.toFixed(0)}%)
                          </span>
                          {acc.usage.reset_at && (
                            <span className="text-[10px] text-[var(--text-muted)]">
                              {t("firefoxvpn.resetsOn", {
                                date: new Date(acc.usage.reset_at).toLocaleDateString(),
                              })}
                            </span>
                          )}
                        </>
                      ) : (
                        <span className="text-[var(--text-muted)]">
                          {t("firefoxvpn.quotaUnknown")}
                        </span>
                      )}
                    </div>

                    {acc.reason && (
                      <div className="flex items-start gap-1 text-[11px] text-amber-800 dark:text-amber-400">
                        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>{acc.reason}</span>
                      </div>
                    )}
                  </div>

                  {/* Row Actions */}
                  <div className="flex flex-wrap items-center gap-1">
                    <button
                      type="button"
                      disabled={idx === 0 || busy}
                      onClick={() => void handleMove(idx, -1)}
                      title={t("firefoxvpn.moveUp")}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-40"
                    >
                      <ArrowUp className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      disabled={idx === sortedAccounts.length - 1 || busy}
                      onClick={() => void handleMove(idx, 1)}
                      title={t("firefoxvpn.moveDown")}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-40"
                    >
                      <ArrowDown className="h-3 w-3" />
                    </button>

                    {!acc.active && acc.enabled && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleActivate(acc)}
                        className="rounded-lg border border-orange-500/40 bg-orange-500/12 px-2 py-1 text-[11px] font-semibold text-orange-700 hover:bg-orange-500/20 disabled:opacity-50 dark:border-orange-500/35 dark:bg-orange-500/10 dark:text-orange-400"
                      >
                        {t("firefoxvpn.useNow")}
                      </button>
                    )}

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleRefreshAccount(acc)}
                      title={t("firefoxvpn.refreshQuota")}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-40"
                    >
                      <RefreshCw className={`h-3 w-3 ${busy ? "animate-spin" : ""}`} />
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleReauth(acc)}
                      title={t("firefoxvpn.reauth")}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-40"
                    >
                      <KeyRound className="h-3 w-3" />
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleToggleEnabled(acc)}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-40"
                    >
                      {acc.enabled ? t("common.disable") : t("common.enable")}
                    </button>

                    {confirmDeleteId === acc.id ? (
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleDelete(acc)}
                          className="rounded-lg bg-red-500/20 px-2 py-1 text-[11px] font-bold text-red-700 hover:bg-red-500/30 dark:text-red-400"
                        >
                          {t("common.confirm")}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId("")}
                          className="rounded-lg border border-[var(--border-subtle)] px-1.5 py-1 text-[11px] text-[var(--text-muted)]"
                        >
                          {t("common.cancel")}
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => setConfirmDeleteId(acc.id)}
                        title={t("common.delete")}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-1.5 text-[var(--text-muted)] hover:text-[var(--status-danger)] disabled:opacity-40"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Add / Sign-In / Backup Import Modal */}
      <Modal
        open={modalOpen}
        onClose={handleCloseModal}
        title={t("firefoxvpn.addAccountModalTitle")}
        subtitle={t("firefoxvpn.addAccountModalSub")}
        maxWidthClass="max-w-lg"
      >
        <div className="space-y-4">
          {!signInView && (
            <div className="grid grid-cols-3 gap-1.5 rounded-2xl bg-[var(--bg-muted)] p-1 text-xs">
              {(["direct", "backup", "browser"] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setAddTab(tab)}
                  className={`rounded-xl px-2.5 py-1.5 font-semibold transition-colors ${
                    addTab === tab
                      ? "bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-xs"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {tab === "direct"
                    ? t("firefoxvpn.tabDirectSignIn")
                    : tab === "backup"
                      ? t("firefoxvpn.tabBackupImport")
                      : t("firefoxvpn.tabBrowserToken")}
                </button>
              ))}
            </div>
          )}

          {/* Active multi-step flow view */}
          {signInView ? (
            <div className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-4 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[var(--text-primary)]">
                  <bdi dir="ltr">{signInView.email}</bdi>
                </span>
                <span className="rounded-full bg-orange-500/15 px-2 py-0.5 text-[10px] font-bold uppercase text-orange-700 dark:text-orange-400">
                  {signInView.step}
                </span>
              </div>

              <p className="text-[var(--text-secondary)]">
                {signInView.message || t("firefoxvpn.signInProcessing")}
              </p>

              {signInView.error && (
                <div className="rounded-xl border border-red-500/35 bg-red-500/12 p-2.5 text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
                  {signInView.error}
                </div>
              )}

              {signInView.step === "need_captcha" && signInView.captcha && (
                <div className="space-y-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-center">
                  <p className="text-[11px] font-medium text-[var(--text-secondary)]">
                    {t("firefoxvpn.captchaHint")}
                  </p>
                  <img
                    src={signInView.captcha}
                    alt="Verification challenge"
                    className="mx-auto max-h-36 rounded-lg border border-[var(--border-subtle)] bg-white p-1"
                  />
                </div>
              )}

              {needsInteractiveInput && (
                <form onSubmit={handleAnswerStep} className="space-y-2.5">
                  <input
                    type="text"
                    required
                    autoFocus
                    value={stepCode}
                    onChange={(e) => setStepCode(e.target.value)}
                    placeholder={
                      signInView.step === "need_totp"
                        ? t("firefoxvpn.placeholderTotp")
                        : signInView.step === "need_captcha"
                          ? t("firefoxvpn.placeholderCaptcha")
                          : signInView.step === "need_unblock_code"
                            ? t("firefoxvpn.placeholderUnblock")
                            : t("firefoxvpn.placeholderEmailCode")
                    }
                    className="c2ray-input font-mono"
                  />
                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => void handleCancelFlow()}
                      className="rounded-xl border border-[var(--border-strong)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)]"
                    >
                      {t("common.cancel")}
                    </button>
                    <button
                      type="submit"
                      disabled={submittingAuth || !stepCode.trim()}
                      className="rounded-xl bg-gradient-to-r from-orange-500 to-amber-500 px-4 py-1.5 text-xs font-semibold text-white disabled:opacity-50"
                    >
                      {submittingAuth ? t("common.verifying") : t("firefoxvpn.submitCode")}
                    </button>
                  </div>
                </form>
              )}

              {isPollingStep && (
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <span className="inline-flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
                    <RefreshCw className="h-3.5 w-3.5 animate-spin text-orange-600 dark:text-orange-400" />
                    {signInView.step === "need_email_link"
                      ? t("firefoxvpn.waitingEmailLink")
                      : t("firefoxvpn.waitingSignIn")}
                  </span>
                  <div className="flex items-center gap-2">
                    {signInView.step === "need_email_link" && (
                      <button
                        type="button"
                        disabled={submittingAuth}
                        onClick={() => void handleConfirmEmailLink()}
                        className="rounded-xl bg-gradient-to-r from-orange-500 to-amber-500 px-3 py-1 text-[11px] font-semibold text-white disabled:opacity-50"
                      >
                        {t("firefoxvpn.emailLinkConfirmBtn")}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleCancelFlow()}
                      className="rounded-xl border border-[var(--border-strong)] px-3 py-1 text-[11px] font-medium text-[var(--text-secondary)]"
                    >
                      {t("common.cancel")}
                    </button>
                  </div>
                </div>
              )}

              {(signInView.step === "failed" || signInView.step === "cancelled") && (
                <div className="space-y-2.5">
                  {(signInView.error_code === "blocked" ||
                    signInView.error_code === "token_blocked") && (
                    <div className="rounded-xl border border-amber-500/40 bg-amber-500/15 p-2.5 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
                      {t("firefoxvpn.blockedBackupTip")}
                    </div>
                  )}
                  <div className="flex flex-wrap justify-end gap-2">
                    {(signInView.error_code === "blocked" ||
                      signInView.error_code === "token_blocked") && (
                      <button
                        type="button"
                        onClick={() => {
                          setSignInView(null);
                          setAddTab("backup");
                        }}
                        className="rounded-xl border border-orange-500/40 bg-orange-500/12 px-3 py-1.5 text-xs font-semibold text-orange-700 hover:bg-orange-500/20 dark:border-orange-500/35 dark:bg-orange-500/10 dark:text-orange-400"
                      >
                        {t("firefoxvpn.tabBackupImport")}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setSignInView(null)}
                      className="rounded-xl border border-[var(--border-strong)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)]"
                    >
                      {t("firefoxvpn.tryAgain")}
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : addTab === "direct" ? (
            <form onSubmit={handleDirectSignIn} className="space-y-3 text-xs">
              <label className="block">
                <span className="font-medium text-[var(--text-secondary)]">
                  {t("firefoxvpn.emailLabel")}
                </span>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="user@example.com"
                  className="c2ray-input mt-1"
                />
              </label>
              <label className="block">
                <span className="font-medium text-[var(--text-secondary)]">
                  {t("firefoxvpn.passwordLabel")}
                </span>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="c2ray-input mt-1"
                />
              </label>
              <p className="text-[11px] text-[var(--text-muted)]">
                {t("firefoxvpn.directSignInHint")}
              </p>
              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={handleCloseModal}
                  className="rounded-xl border border-[var(--border-strong)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)]"
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="submit"
                  disabled={submittingAuth}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-orange-500 to-amber-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
                >
                  <LogIn className="h-3.5 w-3.5" />
                  {submittingAuth ? t("firefoxvpn.signingIn") : t("firefoxvpn.signIn")}
                </button>
              </div>
            </form>
          ) : addTab === "backup" ? (
            <div className="space-y-3 text-xs">
              <p className="text-[var(--text-secondary)]">
                {t("firefoxvpn.backupImportHint")}
              </p>
              <label className="flex cursor-pointer items-center justify-center gap-2 rounded-2xl border border-dashed border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-5 font-semibold text-[var(--text-primary)] hover:border-orange-500/50">
                <Upload className="h-4 w-4 text-orange-600 dark:text-orange-400" />
                <span>
                  {inspectingBackup
                    ? t("firefoxvpn.inspectingBackup")
                    : backupFileName || t("firefoxvpn.chooseBackupZip")}
                </span>
                <input
                  type="file"
                  accept=".zip,application/zip"
                  onChange={handleSelectBackupFile}
                  className="sr-only"
                />
              </label>

              {backupInspect && (
                <div className="space-y-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3">
                  <div className="font-semibold text-[var(--text-primary)]">
                    {t("firefoxvpn.backupAccountsFound", {
                      count: backupInspect.accounts?.length ?? 0,
                    })}
                  </div>
                  <div className="max-h-40 space-y-1 overflow-y-auto">
                    {(backupInspect.accounts || []).map((item) => (
                      <div
                        key={item.email}
                        className="flex items-center justify-between rounded-xl bg-[var(--bg-elevated)] px-2.5 py-1.5 text-[11px]"
                      >
                        <bdi dir="ltr" className="font-medium text-[var(--text-primary)]">
                          {item.email}
                        </bdi>
                        <div className="flex items-center gap-1.5">
                          {item.has_password && (
                            <span className="rounded bg-indigo-500/15 px-1.5 py-0.5 text-[10px] text-indigo-700 dark:text-indigo-400">
                              {t("firefoxvpn.hasPassword")}
                            </span>
                          )}
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                              item.exists
                                ? "bg-amber-500/18 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300"
                                : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                            }`}
                          >
                            {item.exists ? t("firefoxvpn.willUpdate") : t("firefoxvpn.willAdd")}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={handleCloseModal}
                  className="rounded-xl border border-[var(--border-strong)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)]"
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="button"
                  disabled={!backupB64 || !backupInspect || importingBackup}
                  onClick={() => void handleImportBackup()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-orange-500 to-amber-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
                >
                  <Upload className="h-3.5 w-3.5" />
                  {importingBackup ? t("common.importing") : t("firefoxvpn.confirmImport")}
                </button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleBrowserSignIn} className="space-y-3 text-xs">
              <label className="block">
                <span className="font-medium text-[var(--text-secondary)]">
                  {t("firefoxvpn.emailLabel")}
                </span>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="user@example.com"
                  className="c2ray-input mt-1"
                />
              </label>
              <label className="block">
                <span className="font-medium text-[var(--text-secondary)]">
                  {t("firefoxvpn.sessionTokenLabel")}
                </span>
                <input
                  type="password"
                  required
                  value={sessionToken}
                  onChange={(e) => setSessionToken(e.target.value)}
                  placeholder={t("firefoxvpn.sessionTokenPlaceholder")}
                  className="c2ray-input mt-1 font-mono"
                />
              </label>
              <p className="text-[11px] text-[var(--text-muted)]">
                {t("firefoxvpn.browserTokenHint")}
              </p>
              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={handleCloseModal}
                  className="rounded-xl border border-[var(--border-strong)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)]"
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="submit"
                  disabled={submittingAuth}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-orange-500 to-amber-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  {submittingAuth ? t("firefoxvpn.signingIn") : t("firefoxvpn.signInWithToken")}
                </button>
              </div>
            </form>
          )}
        </div>
      </Modal>
    </div>
  );
}
