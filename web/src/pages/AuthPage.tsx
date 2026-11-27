import { Eye, EyeOff, Globe, Lock, ShieldCheck } from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useId, useState, type FormEvent } from "react";
import { BrandLogo } from "../components/BrandLogo";
import * as api from "../lib/api";
import { LOCALE_OPTIONS, useI18n, type Locale } from "../lib/i18n";

interface AuthPageProps {
  configured: boolean;
  setupTokenRequired?: boolean;
  initialLockoutSec?: number;
  arch?: string;
  onAuthenticated: () => void;
}

function formatCountdown(totalSec: number): string {
  const s = Math.max(0, Math.floor(totalSec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) {
    return `${h}h ${String(m).padStart(2, "0")}m ${String(rem).padStart(2, "0")}s`;
  }
  if (m > 0) {
    return `${m}m ${String(rem).padStart(2, "0")}s`;
  }
  return `${rem}s`;
}

export function AuthPage({
  configured,
  setupTokenRequired,
  initialLockoutSec = 0,
  arch,
  onAuthenticated,
}: AuthPageProps) {
  const { locale, setLocale, t } = useI18n();
  const [password, setPassword] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [lockoutSec, setLockoutSec] = useState(initialLockoutSec);
  const inputId = useId();
  const setupTokenId = useId();
  const hintId = useId();
  const errorId = useId();

  useEffect(() => {
    setLockoutSec(initialLockoutSec);
  }, [initialLockoutSec]);

  useEffect(() => {
    if (lockoutSec <= 0) return;
    const id = window.setInterval(() => {
      setLockoutSec((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(id);
  }, [lockoutSec > 0]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (lockoutSec > 0) return;
    setErrorMsg("");
    if (!configured && setupTokenRequired && !setupToken.trim()) {
      setErrorMsg(t("auth.errEnterSetupToken"));
      return;
    }
    if (password.length < (configured ? 1 : 6)) {
      setErrorMsg(
        configured
          ? t("auth.errEnterPassword")
          : t("auth.errMinLength"),
      );
      return;
    }

    setSubmitting(true);
    try {
      if (configured) {
        await api.login(password);
      } else {
        await api.setupPassword(password, setupToken.trim() || undefined);
      }
      onAuthenticated();
    } catch (err) {
      if (err instanceof api.RateLimitError) {
        setLockoutSec(err.retryAfterSec);
        setErrorMsg("");
      } else {
        setErrorMsg((err as Error).message || t("auth.errFailed"));
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative flex min-h-dvh w-full items-center justify-center p-4">
      <motion.div
        initial={{ opacity: 0, y: 18, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
        className="glass-elevated relative z-10 w-full max-w-md rounded-3xl p-7 shadow-2xl"
      >
        <div className="mb-6 flex items-center justify-between gap-2">
          <BrandLogo arch={arch} />
          <div className="flex items-center gap-2">
            <label className="relative inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-cyan-500/35 hover:text-[var(--text-primary)]">
              <Globe className="h-3.5 w-3.5 shrink-0 text-[var(--brand-primary)]" />
              <span className="sr-only">{t("auth.language")}</span>
              <select
                aria-label={t("auth.language")}
                value={locale}
                onChange={(e) => setLocale(e.target.value as Locale)}
                className="cursor-pointer bg-transparent pr-1 text-xs font-semibold text-[var(--text-primary)] focus:outline-none"
              >
                {LOCALE_OPTIONS.map((opt) => (
                  <option
                    key={opt.id}
                    value={opt.id}
                    className="bg-[var(--bg-elevated)] text-[var(--text-primary)]"
                  >
                    {opt.nativeLabel}
                  </option>
                ))}
              </select>
            </label>
            <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-cyan-500/12 text-[var(--brand-primary)] ring-1 ring-cyan-500/25">
              {configured ? (
                <Lock className="h-4 w-4" />
              ) : (
                <ShieldCheck className="h-4 w-4" />
              )}
            </span>
          </div>
        </div>

        <h1 className="text-xl font-bold tracking-tight text-[var(--text-primary)]">
          {configured ? t("auth.unlockTitle") : t("auth.setupTitle")}
        </h1>
        <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
          {configured ? t("auth.unlockSubtitle") : t("auth.setupSubtitle")}
        </p>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          {!configured && setupTokenRequired && (
            <div>
              <label
                htmlFor={setupTokenId}
                className="block text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]"
              >
                {t("auth.setupTokenLabel")}
              </label>
              <p className="mt-1 text-xs text-[var(--text-muted)]">
                {t("auth.setupTokenHint")}
              </p>
              <div className="mt-2">
                <input
                  id={setupTokenId}
                  name="setup_token"
                  type="text"
                  required
                  autoComplete="off"
                  spellCheck={false}
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  placeholder={t("auth.setupTokenPlaceholder")}
                  className="c2ray-input font-mono text-xs"
                />
              </div>
            </div>
          )}

          <div>
            <label
              htmlFor={inputId}
              className="block text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]"
            >
              {configured ? t("auth.passwordLabel") : t("auth.newPasswordLabel")}
            </label>
            {!configured && (
              <p id={hintId} className="mt-1 text-xs text-[var(--text-muted)]">
                {t("auth.passwordHint")}
              </p>
            )}
            <div className="relative mt-2">
              <input
                id={inputId}
                name="password"
                type={showPassword ? "text" : "password"}
                required
                minLength={configured ? 1 : 6}
                autoComplete={configured ? "current-password" : "new-password"}
                enterKeyHint="done"
                aria-describedby={!configured ? hintId : undefined}
                aria-invalid={errorMsg || lockoutSec > 0 ? "true" : "false"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={
                  configured
                    ? t("auth.passwordPlaceholder")
                    : t("auth.newPasswordPlaceholder")
                }
                className="c2ray-input pr-11"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={
                  showPassword ? t("auth.hidePassword") : t("auth.showPassword")
                }
                className="absolute inset-y-0 right-1.5 my-auto flex h-8 w-8 items-center justify-center rounded-lg text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
              >
                {showPassword ? (
                  <EyeOff className="h-4 w-4" />
                ) : (
                  <Eye className="h-4 w-4" />
                )}
              </button>
            </div>
            {lockoutSec > 0 ? (
              <p
                id={errorId}
                role="alert"
                className="mt-2 tabular-nums text-xs font-medium text-[var(--status-danger)]"
              >
                {t("auth.lockedCountdown", { time: formatCountdown(lockoutSec) })}
              </p>
            ) : (
              errorMsg && (
                <p
                  id={errorId}
                  role="alert"
                  className="mt-2 text-xs font-medium text-[var(--status-danger)]"
                >
                  {errorMsg}
                </p>
              )
            )}
          </div>

          <motion.button
            type="submit"
            disabled={submitting || lockoutSec > 0}
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.99 }}
            className="w-full rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 transition-opacity hover:opacity-95 disabled:opacity-60"
          >
            {submitting
              ? t("auth.verifying")
              : configured
                ? t("auth.unlockBtn")
                : t("auth.createBtn")}
          </motion.button>
        </form>
      </motion.div>
    </div>
  );
}
