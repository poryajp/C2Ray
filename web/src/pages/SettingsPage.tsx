import {
  Activity,
  ArrowRight,
  Copy,
  Download,
  FolderOpen,
  Globe2,
  KeyRound,
  Layers,
  Monitor,
  Moon,
  Network,
  Plus,
  Save,
  Shield,
  ShieldAlert,
  Sun,
  TerminalSquare,
  Trash2,
  Upload,
  Zap,
  Globe,
} from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { CoreIcon } from "../components/CoreIcons";
import { FlagText } from "../components/FlagText";
import { useToast } from "../components/Toast";
import * as api from "../lib/api";
import { CORE_THEME } from "../lib/coreTheme";
import { LOCALE_OPTIONS, useI18n, type Locale } from "../lib/i18n";
import type { ResolvedTheme, ThemePreference } from "../lib/theme";
import type {
  APIToken,
  AppSettings,
  BootstrapResponse,
  ExtraInbound,
  Profile,
  TUNStatusResponse,
} from "../lib/types";

interface SettingsPageProps {
  bootstrap: BootstrapResponse | null;
  profiles: Profile[];
  tunStatus?: TUNStatusResponse | null;
  onTunStatusChange?: (status: TUNStatusResponse) => void;
  themePreference: ThemePreference;
  systemTheme: ResolvedTheme;
  onSetTheme: (pref: ThemePreference) => void;
  onSettingsSaved: (s: AppSettings) => void;
  onReloadWorkspace: () => Promise<void>;
}

export function SettingsPage({
  bootstrap,
  profiles,
  tunStatus: externalTunStatus,
  onTunStatusChange,
  themePreference,
  systemTheme,
  onSetTheme,
  onSettingsSaved,
  onReloadWorkspace,
}: SettingsPageProps) {
  const { pushToast } = useToast();
  const { locale, setLocale, t } = useI18n();
  const [draft, setDraft] = useState<AppSettings | null>(
    bootstrap?.settings ?? null,
  );
  const [saving, setSaving] = useState(false);

  const [curPassword, setCurPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [changingPass, setChangingPass] = useState(false);

  // TUN state
  const [tunStatus, setTunStatus] = useState<TUNStatusResponse | null>(
    externalTunStatus ?? null,
  );
  const [togglingTUN, setTogglingTUN] = useState(false);
  const [installingWintun, setInstallingWintun] = useState(false);
  const [elevating, setElevating] = useState(false);

  // API Tokens
  const [tokens, setTokens] = useState<APIToken[]>([]);
  const [tokenName, setTokenName] = useState("");
  const [revealedToken, setRevealedToken] = useState("");

  // Extra Inbounds & Port-to-Node Mapping
  const [extraInbounds, setExtraInbounds] = useState<ExtraInbound[]>([]);
  const [inbRemark, setInbRemark] = useState("");
  const [inbProtocol, setInbProtocol] = useState<"socks" | "http" | "dokodemo-door">("socks");
  const [inbListen, setInbListen] = useState("0.0.0.0");
  const [inbPort, setInbPort] = useState(1090);
  const [inbUDP, setInbUDP] = useState(true);
  const [inbSniffing, setInbSniffing] = useState(true);
  const [inbTProxy, setInbTProxy] = useState<"tproxy" | "redirect">("tproxy");
  const [inbUser, setInbUser] = useState("");
  const [inbPass, setInbPass] = useState("");
  const [inbTargetProfileID, setInbTargetProfileID] = useState("");
  const [addingInbound, setAddingInbound] = useState(false);

  // DNS Static Hosts add-row inputs
  const [newHostDomain, setNewHostDomain] = useState("");
  const [newHostTarget, setNewHostTarget] = useState("");

  useEffect(() => {
    if (bootstrap?.settings && !draft) {
      setDraft(bootstrap.settings);
    }
  }, [bootstrap, draft]);

  useEffect(() => {
    if (!externalTunStatus) return;
    setTunStatus(externalTunStatus);
    setDraft((prev) => (prev ? { ...prev, tun: externalTunStatus.settings } : prev));
  }, [externalTunStatus]);

  useEffect(() => {
    void api
      .getTUNStatus()
      .then((res) => {
        setTunStatus(res);
        onTunStatusChange?.(res);
      })
      .catch(() => {});
    void api
      .listTokens()
      .then((res) => setTokens(res.tokens || []))
      .catch(() => {});
    void api
      .listExtraInbounds()
      .then((res) => setExtraInbounds(res.inbounds || []))
      .catch(() => {});
  }, []);

  const themeOptions: Array<{
    id: ThemePreference;
    label: string;
    hint: string;
    icon: typeof Monitor;
  }> = [
    {
      id: "system",
      label: t("settings.themeSystem"),
      hint: t("settings.themeSystemHint", { theme: systemTheme }),
      icon: Monitor,
    },
    {
      id: "light",
      label: t("settings.themeLight"),
      hint: t("settings.themeLightHint"),
      icon: Sun,
    },
    {
      id: "dark",
      label: t("settings.themeDark"),
      hint: t("settings.themeDarkHint"),
      icon: Moon,
    },
  ];

  async function handleSaveSettings(e: FormEvent) {
    e.preventDefault();
    if (!draft) return;
    setSaving(true);
    try {
      const res = await api.updateSettings(draft);
      setDraft(res.settings);
      onSettingsSaved(res.settings);
      pushToast(
        res.warning
          ? t("settings.toastSavedWarning", { warning: res.warning })
          : t("settings.toastSaved"),
        res.warning ? "info" : "success",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setSaving(false);
    }
  }

  async function handlePasswordChange(e: FormEvent) {
    e.preventDefault();
    setChangingPass(true);
    try {
      await api.changePassword(curPassword, newPassword);
      setCurPassword("");
      setNewPassword("");
      pushToast(t("settings.toastPasswordUpdated"), "success");
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setChangingPass(false);
    }
  }

  async function handleToggleTUN(enabled: boolean) {
    setTogglingTUN(true);
    try {
      const res = await api.toggleTUN(enabled);
      setTunStatus(res);
      onTunStatusChange?.(res);
      if (draft) {
        const next = { ...draft, tun: res.settings };
        setDraft(next);
        onSettingsSaved(next);
      }
      pushToast(
        enabled ? t("settings.toastTunEnabled") : t("settings.toastTunDisabled"),
        "success",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setTogglingTUN(false);
    }
  }

  async function handleInstallWintun() {
    setInstallingWintun(true);
    try {
      const res = await api.installWintun({ use_proxy: Boolean(bootstrap?.core?.running) });
      setTunStatus(res);
      onTunStatusChange?.(res);
      pushToast(t("settings.toastWintunInstalled"), "success");
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setInstallingWintun(false);
    }
  }

  async function handleElevateAdmin() {
    setElevating(true);
    try {
      const res = await api.elevateTUN();
      if (res.already_elevated) {
        const fresh = await api.getTUNStatus();
        setTunStatus(fresh);
        onTunStatusChange?.(fresh);
        pushToast(t("settings.toastElevatedReady"), "success");
        return;
      }
      if (res.restarting) {
        pushToast(t("settings.toastElevating"), "info");
        for (let i = 0; i < 20; i++) {
          await new Promise((resolve) => setTimeout(resolve, 800));
          try {
            const fresh = await api.getTUNStatus();
            if (fresh.capabilities.admin_privileges) {
              setTunStatus(fresh);
              onTunStatusChange?.(fresh);
              pushToast(t("settings.toastElevatedReady"), "success");
              return;
            }
          } catch {
            // Transient network error while old process hands off port to elevated instance.
          }
        }
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setElevating(false);
    }
  }

  async function handleBackupRestore(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as unknown;
      const res = await api.restoreBackup(parsed);
      pushToast(
        t("settings.toastRestored", {
          profiles: res.restored.profiles,
          subs: res.restored.subscriptions,
        }),
        "success",
      );
      await onReloadWorkspace();
      const fresh = await api.getSettings();
      setDraft(fresh.settings);
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleCreateToken(e: FormEvent) {
    e.preventDefault();
    if (!tokenName.trim()) return;
    try {
      const res = await api.createToken(tokenName.trim());
      setRevealedToken(res.token);
      setTokenName("");
      const listRes = await api.listTokens();
      setTokens(listRes.tokens || []);
      pushToast(t("settings.toastTokenCreated"), "success");
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleCreateExtraInbound(e: FormEvent) {
    e.preventDefault();
    if (inbPort < 1 || inbPort > 65535) return;
    setAddingInbound(true);
    try {
      const res = await api.createExtraInbound({
        remark: inbRemark.trim() || `${inbProtocol.toUpperCase()} :${inbPort}`,
        enabled: true,
        protocol: inbProtocol,
        listen: inbListen.trim() || "0.0.0.0",
        port: Number(inbPort),
        udp: inbProtocol === "socks" ? inbUDP : false,
        sniffing: inbSniffing,
        tproxy: inbProtocol === "dokodemo-door" ? inbTProxy : "",
        username: inbProtocol !== "dokodemo-door" ? inbUser.trim() : "",
        password: inbProtocol !== "dokodemo-door" ? inbPass.trim() : "",
        target_profile_id: inbTargetProfileID ? Number(inbTargetProfileID) : null,
      });
      setExtraInbounds((prev) => [...prev, res.inbound]);
      setInbRemark("");
      setInbPort((p) => Math.min(65535, p + 1));
      setInbUser("");
      setInbPass("");
      setInbTargetProfileID("");
      pushToast(
        res.warning
          ? t("settings.toastInboundAddedWarning", { warning: res.warning })
          : t("settings.toastInboundAdded"),
        res.warning ? "info" : "success",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setAddingInbound(false);
    }
  }

  async function handleToggleExtraInbound(inb: ExtraInbound) {
    try {
      const res = await api.updateExtraInbound(inb.id, {
        ...inb,
        enabled: !inb.enabled,
      });
      setExtraInbounds((prev) =>
        prev.map((x) => (x.id === inb.id ? res.inbound : x)),
      );
      pushToast(
        res.warning
          ? t("settings.toastInboundUpdatedWarning", { warning: res.warning })
          : res.inbound.enabled
            ? t("settings.toastInboundEnabled", { port: inb.port })
            : t("settings.toastInboundDisabled", { port: inb.port }),
        "info",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  function handleAddDNSHost() {
    if (!draft) return;
    const dom = newHostDomain.trim();
    const tgt = newHostTarget.trim();
    if (!dom || !tgt) return;
    setDraft({
      ...draft,
      dns: {
        ...draft.dns,
        hosts: { ...(draft.dns.hosts || {}), [dom]: tgt },
      },
    });
    setNewHostDomain("");
    setNewHostTarget("");
  }

  function handleRemoveDNSHost(domainKey: string) {
    if (!draft) return;
    const nextHosts = { ...(draft.dns.hosts || {}) };
    delete nextHosts[domainKey];
    setDraft({
      ...draft,
      dns: { ...draft.dns, hosts: nextHosts },
    });
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
            {t("settings.title")}
          </h1>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            {t("settings.subtitle")}
          </p>
        </div>
        {bootstrap?.data_dir && (
          <div className="inline-flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs text-[var(--text-secondary)]">
            <FolderOpen className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
            <span>{t("settings.dataDir")}</span>
            <code className="font-mono text-[var(--text-primary)]">
              {bootstrap.data_dir}
            </code>
          </div>
        )}
      </div>

      {/* Appearance + Password row */}
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="glass-elevated rounded-3xl p-6">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              {t("settings.appearanceTitle")}
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              {t("settings.appearanceSubtitle")}
            </p>
          </div>

          <div className="space-y-4">
            <div>
              <div className="mb-2 text-xs font-medium text-[var(--text-secondary)]">
                {t("settings.themeLabel")}
              </div>
              <div
                role="radiogroup"
                aria-label={t("settings.themeLabel")}
                className="grid gap-3 sm:grid-cols-3"
              >
                {themeOptions.map((opt) => {
                  const Icon = opt.icon;
                  const selected = themePreference === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      onClick={() => onSetTheme(opt.id)}
                      className={`relative flex items-center gap-3 rounded-2xl border p-3 text-left transition-colors ${
                        selected
                          ? "border-cyan-500/45 text-[var(--text-primary)]"
                          : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:border-[var(--border-strong)]"
                      }`}
                    >
                      {selected && (
                        <motion.span
                          layoutId="settings-theme-pill"
                          transition={{ type: "spring", stiffness: 400, damping: 30 }}
                          className="absolute inset-0 rounded-2xl bg-gradient-to-br from-cyan-500/15 to-indigo-500/10 ring-1 ring-cyan-400/35"
                        />
                      )}
                      <div className="relative z-10 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-[var(--bg-surface)] ring-1 ring-[var(--border-subtle)]">
                        <Icon
                          className={`h-4 w-4 ${
                            selected ? "text-[var(--brand-primary)]" : ""
                          }`}
                        />
                      </div>
                      <div className="relative z-10 min-w-0">
                        <div className="text-xs font-semibold">{opt.label}</div>
                        <div className="truncate text-[11px] text-[var(--text-muted)]">
                          {opt.hint}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div>
              <div className="mb-2 flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)]">
                  <Globe className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
                  {t("settings.languageLabel")}
                </span>
                <span className="text-[11px] text-[var(--text-muted)]">
                  {t("settings.languageHint")}
                </span>
              </div>
              <div
                role="radiogroup"
                aria-label={t("settings.languageLabel")}
                className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4"
              >
                {LOCALE_OPTIONS.map((opt) => {
                  const selected = locale === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      onClick={() => setLocale(opt.id as Locale)}
                      className={`relative flex items-center justify-between gap-2 rounded-2xl border px-3 py-2.5 text-left transition-colors ${
                        selected
                          ? "border-cyan-500/45 text-[var(--text-primary)]"
                          : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:border-[var(--border-strong)]"
                      }`}
                    >
                      {selected && (
                        <motion.span
                          layoutId="settings-locale-pill"
                          transition={{ type: "spring", stiffness: 400, damping: 30 }}
                          className="absolute inset-0 rounded-2xl bg-gradient-to-br from-cyan-500/15 to-indigo-500/10 ring-1 ring-cyan-400/35"
                        />
                      )}
                      <div className="relative z-10 min-w-0">
                        <div className="text-xs font-semibold">{opt.nativeLabel}</div>
                        <div className="truncate text-[11px] text-[var(--text-muted)]">
                          {opt.label}
                        </div>
                      </div>
                      <span className="relative z-10 rounded-md bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[var(--text-muted)]">
                        {opt.id}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </section>

        <section className="glass-elevated rounded-3xl p-6">
          <div className="mb-4 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-[var(--brand-primary)]" />
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              {t("settings.passwordTitle")}
            </h2>
          </div>

          <form onSubmit={handlePasswordChange} className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("settings.currentPassword")}
                <input
                  type="password"
                  required
                  autoComplete="current-password"
                  value={curPassword}
                  onChange={(e) => setCurPassword(e.target.value)}
                  className="c2ray-input mt-1"
                />
              </label>
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("settings.newPassword")}
                <input
                  type="password"
                  required
                  minLength={6}
                  autoComplete="new-password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="c2ray-input mt-1"
                />
              </label>
            </div>
            <button
              type="submit"
              disabled={changingPass}
              className="rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
            >
              {changingPass ? t("settings.updatingPassword") : t("settings.updatePassword")}
            </button>
          </form>
        </section>
      </div>

      {/* Native TUN Mode + Backup/API Tokens */}
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="glass-surface space-y-3 rounded-3xl p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[var(--brand-primary)]" />
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                {t("settings.tunTitle")}
              </h3>
            </div>
            <input
              type="checkbox"
              aria-label={t("settings.tunTitle")}
              disabled={!tunStatus?.capabilities.supported || togglingTUN}
              checked={Boolean(tunStatus?.settings.enabled)}
              onChange={(e) => void handleToggleTUN(e.target.checked)}
              {...({ switch: "" } as Record<string, string>)}
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="rounded-md bg-[var(--bg-muted)] px-2 py-0.5 text-[var(--text-secondary)]">
              OS: {tunStatus?.capabilities.os ?? "..."}
            </span>
            {tunStatus?.capabilities.os === "windows" ? (
              <>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus.capabilities.admin_privileges
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  Administrator
                </span>
                {tunStatus.capabilities.can_elevate && (
                  <button
                    type="button"
                    disabled={elevating}
                    onClick={() => void handleElevateAdmin()}
                    className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2 py-0.5 font-semibold text-[var(--status-warning)] ring-1 ring-amber-500/30 hover:bg-amber-500/25 disabled:opacity-60"
                  >
                    <ShieldAlert className="h-3 w-3" />
                    {elevating
                      ? t("settings.tunRestartingAdmin")
                      : t("settings.tunRestartAdmin")}
                  </button>
                )}
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus.capabilities.driver_ready
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  wintun.dll
                </span>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus.capabilities.xray_version_ok
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  Xray v26.10+
                </span>
                {tunStatus.capabilities.can_install_driver && (
                  <button
                    type="button"
                    disabled={installingWintun}
                    onClick={() => void handleInstallWintun()}
                    className="inline-flex items-center gap-1 rounded-md bg-cyan-500/15 px-2 py-0.5 font-semibold text-[var(--brand-primary)] ring-1 ring-cyan-500/30 hover:bg-cyan-500/25 disabled:opacity-60"
                  >
                    <Download className="h-3 w-3" />
                    {installingWintun
                      ? t("settings.tunInstallingWintun")
                      : t("settings.tunInstallWintun")}
                  </button>
                )}
              </>
            ) : tunStatus?.capabilities.os === "darwin" ? (
              <>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus.capabilities.admin_privileges
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  Root (sudo)
                </span>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus.capabilities.driver_ready
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  utun
                </span>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus.capabilities.tools_ready
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  networksetup
                </span>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus.capabilities.xray_version_ok
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  Xray v26.10+
                </span>
              </>
            ) : (
              <>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus?.capabilities.tun_device
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  /dev/net/tun
                </span>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus?.capabilities.net_admin
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  CAP_NET_ADMIN
                </span>
                <span
                  className={`rounded-md px-2 py-0.5 ${
                    tunStatus?.capabilities.ip_command
                      ? "bg-emerald-500/15 text-[var(--status-success)]"
                      : "bg-red-500/12 text-[var(--status-danger)]"
                  }`}
                >
                  iproute2
                </span>
              </>
            )}
          </div>

          {!tunStatus?.capabilities.supported && tunStatus?.capabilities.reason && (
            <p className="rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs text-[var(--text-muted)]">
              <bdi dir="ltr">{tunStatus.capabilities.reason}.</bdi>{" "}
              {tunStatus.capabilities.os === "windows"
                ? t("settings.tunHintWindows")
                : tunStatus.capabilities.os === "darwin"
                  ? t("settings.tunHintDarwin")
                  : t("settings.tunNotSupported")}
            </p>
          )}

          {draft && (
            <div className="space-y-3 pt-1">
              <div className="grid gap-3 sm:grid-cols-3">
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.tunInterface")}
                  <input
                    type="text"
                    value={draft.tun.interface_name}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        tun: { ...draft.tun, interface_name: e.target.value },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.tunCidr")}
                  <input
                    type="text"
                    value={draft.tun.address}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        tun: { ...draft.tun, address: e.target.value },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {tunStatus?.capabilities.os === "linux" || !tunStatus?.capabilities.os
                    ? t("settings.tunMtuMark")
                    : t("settings.tunMtu")}
                  <div className="mt-1 flex gap-1.5">
                    <input
                      type="number"
                      value={draft.tun.mtu}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          tun: { ...draft.tun, mtu: Number(e.target.value) },
                        })
                      }
                      className="c2ray-input text-xs"
                    />
                    {(tunStatus?.capabilities.os === "linux" || !tunStatus?.capabilities.os) && (
                      <input
                        type="number"
                        value={draft.tun.so_mark}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            tun: { ...draft.tun, so_mark: Number(e.target.value) },
                          })
                        }
                        className="c2ray-input text-xs"
                      />
                    )}
                  </div>
                </label>
              </div>
              <div className="flex flex-wrap gap-4 pt-0.5 text-xs text-[var(--text-secondary)]">
                <label className="inline-flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    checked={Boolean(draft.tun.enable_ipv6)}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        tun: { ...draft.tun, enable_ipv6: e.target.checked },
                      })
                    }
                  />
                  <span>{t("settings.tunEnableIpv6")}</span>
                </label>
                {tunStatus?.capabilities.os === "windows" && (
                  <label className="inline-flex cursor-pointer items-center gap-2">
                    <input
                      type="checkbox"
                      checked={draft.tun.wfp_block_leak ?? true}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          tun: { ...draft.tun, wfp_block_leak: e.target.checked },
                        })
                      }
                    />
                    <span>{t("settings.tunWfpBlockLeak")}</span>
                  </label>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Backup & Restore + API Tokens */}
        <section className="glass-surface space-y-4 rounded-3xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                {t("settings.backupTitle")}
              </h3>
              <p className="text-xs text-[var(--text-muted)]">
                {t("settings.backupSubtitle")}
              </p>
            </div>
            <div className="flex gap-2">
              <a
                href="/api/v1/backup/export"
                download="c2ray-backup.json"
                className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)]"
              >
                <Download className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
                {t("settings.export")}
              </a>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-cyan-500/12 px-3 py-1.5 text-xs font-semibold text-[var(--brand-primary)] ring-1 ring-cyan-500/25">
                <Upload className="h-3.5 w-3.5" />
                {t("settings.restore")}
                <input
                  type="file"
                  accept="application/json,.json"
                  onChange={handleBackupRestore}
                  className="sr-only"
                />
              </label>
            </div>
          </div>

          <div className="border-t border-[var(--border-subtle)] pt-3">
            <div className="mb-2 flex items-center gap-2">
              <TerminalSquare className="h-4 w-4 text-[var(--brand-secondary)]" />
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                {t("settings.tokensTitle")}
              </h3>
            </div>

            <form onSubmit={handleCreateToken} className="flex gap-2">
              <input
                type="text"
                required
                placeholder={t("settings.tokenPlaceholder")}
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
                className="c2ray-input flex-1 py-1.5 text-xs"
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3 py-1.5 text-xs font-semibold text-white"
              >
                <Plus className="h-3.5 w-3.5" />
                {t("common.create")}
              </button>
            </form>

            {revealedToken && (
              <div className="mt-2.5 flex items-center justify-between gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs">
                <code className="truncate font-mono text-[var(--status-success)]">
                  {revealedToken}
                </code>
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(revealedToken);
                    pushToast(t("settings.toastTokenCopied"), "success");
                  }}
                  className="inline-flex shrink-0 items-center gap-1 font-semibold text-[var(--text-primary)]"
                >
                  <Copy className="h-3.5 w-3.5" />
                  {t("common.copy")}
                </button>
              </div>
            )}

            {tokens.length > 0 && (
              <div className="mt-2.5 space-y-1.5">
                {tokens.map((tok) => (
                  <div
                    key={tok.id}
                    className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-1.5 text-xs"
                  >
                    <div>
                      <span className="font-semibold text-[var(--text-primary)]">
                        {tok.name}
                      </span>{" "}
                      <code className="ml-1 font-mono text-[11px] text-[var(--text-muted)]">
                        {tok.prefix}...
                      </code>
                    </div>
                    <button
                      type="button"
                      onClick={async () => {
                        await api.deleteToken(tok.id);
                        setTokens((prev) => prev.filter((x) => x.id !== tok.id));
                      }}
                      aria-label={`Revoke ${tok.name}`}
                      className="text-[var(--status-danger)] hover:opacity-80"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Extra Inbounds & Port-to-Node Mapping (SOCKS5 / HTTP / TProxy) */}
      <section className="glass-surface space-y-4 rounded-3xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-[var(--brand-secondary)]" />
            <div>
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                {t("settings.extraInboundsTitle")}
              </h3>
              <p className="text-xs text-[var(--text-muted)]">
                {t("settings.extraInboundsDesc")}
              </p>
            </div>
          </div>
          <span className="rounded-lg bg-[var(--bg-muted)] px-2.5 py-1 text-[11px] font-semibold text-[var(--text-secondary)]">
            {t("settings.extraListenersCount", { count: extraInbounds.length })}
          </span>
        </div>

        {extraInbounds.length > 0 && (
          <div className="space-y-2">
            {extraInbounds.map((inb) => {
              const pinned = inb.target_profile_id
                ? profiles.find((p) => p.id === inb.target_profile_id)
                : null;
              return (
                <div
                  key={inb.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-4 py-2.5 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2.5">
                    <input
                      type="checkbox"
                      aria-label={`Enable ${inb.remark}`}
                      checked={inb.enabled}
                      onChange={() => void handleToggleExtraInbound(inb)}
                      {...({ switch: "" } as Record<string, string>)}
                    />
                    <span className="rounded-md bg-cyan-500/15 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-[var(--brand-primary)]">
                      {inb.protocol}
                    </span>
                    <span className="font-mono font-semibold text-[var(--text-primary)]">
                      {inb.listen}:{inb.port}
                    </span>
                    <span className="text-[var(--text-secondary)]">
                      {inb.remark}
                    </span>
                    {inb.protocol === "socks" && inb.udp && (
                      <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-bold text-[var(--status-success)]">
                        UDP
                      </span>
                    )}
                    {inb.protocol === "dokodemo-door" && inb.tproxy && (
                      <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--status-warning)]">
                        {inb.tproxy}
                      </span>
                    )}
                    <span className="inline-flex items-center gap-1 rounded-lg bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] text-[var(--text-secondary)] ring-1 ring-[var(--border-subtle)]">
                      <ArrowRight className="h-3 w-3 text-[var(--brand-secondary)]" />
                      {pinned ? (
                        <span className="font-semibold text-[var(--text-primary)]">
                          <FlagText text={pinned.remark} />
                        </span>
                      ) : inb.target_profile_id ? (
                        <span>{t("settings.serverNumber", { id: inb.target_profile_id })}</span>
                      ) : (
                        <span>{t("settings.activeServerRouting")}</span>
                      )}
                    </span>
                  </div>

                  <button
                    type="button"
                    aria-label={`Delete inbound ${inb.remark}`}
                    onClick={async () => {
                      await api.deleteExtraInbound(inb.id);
                      setExtraInbounds((prev) =>
                        prev.filter((x) => x.id !== inb.id),
                      );
                      pushToast(t("settings.toastInboundDeleted", { port: inb.port }), "info");
                    }}
                    className="rounded-lg border border-red-500/20 bg-red-500/10 p-1.5 text-[var(--status-danger)] hover:bg-red-500/20"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              );
            })}
          </div>
        )}

        <form
          onSubmit={handleCreateExtraInbound}
          className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 p-3.5"
        >
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
            <label className="block text-xs text-[var(--text-secondary)]">
              {t("settings.protocol")}
              <select
                value={inbProtocol}
                onChange={(e) =>
                  setInbProtocol(
                    e.target.value as "socks" | "http" | "dokodemo-door",
                  )
                }
                className="c2ray-input mt-1 py-1.5 text-xs"
              >
                <option value="socks">SOCKS5</option>
                <option value="http">HTTP Proxy</option>
                <option value="dokodemo-door">Dokodemo-door (TProxy)</option>
              </select>
            </label>
            <label className="block text-xs text-[var(--text-secondary)]">
              {t("settings.listenIp")}
              <input
                type="text"
                value={inbListen}
                onChange={(e) => setInbListen(e.target.value)}
                placeholder="0.0.0.0"
                className="c2ray-input mt-1 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block text-xs text-[var(--text-secondary)]">
              {t("settings.port")}
              <input
                type="number"
                required
                min={1}
                max={65535}
                value={inbPort}
                onChange={(e) => setInbPort(Number(e.target.value))}
                className="c2ray-input mt-1 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block text-xs text-[var(--text-secondary)]">
              {t("settings.remark")}
              <input
                type="text"
                value={inbRemark}
                onChange={(e) => setInbRemark(e.target.value)}
                placeholder="e.g. Germany Dedicated"
                className="c2ray-input mt-1 py-1.5 text-xs"
              />
            </label>
            <label className="block text-xs text-[var(--text-secondary)]">
              {t("settings.pinnedServer")}
              <select
                value={inbTargetProfileID}
                onChange={(e) => setInbTargetProfileID(e.target.value)}
                className="c2ray-input mt-1 py-1.5 text-xs"
              >
                <option value="">{t("settings.defaultActiveRouting")}</option>
                {profiles
                  .filter((p) => !p.is_custom)
                  .map((p) => (
                    <option key={p.id} value={String(p.id)}>
                      {t("settings.pinOption", { remark: p.remark, protocol: p.protocol })}
                    </option>
                  ))}
              </select>
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2.5 pt-0.5">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              {inbProtocol === "socks" && (
                <label className="inline-flex cursor-pointer items-center gap-2 text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={inbUDP}
                    onChange={(e) => setInbUDP(e.target.checked)}
                  />
                  <span>UDP</span>
                </label>
              )}
              <label className="inline-flex cursor-pointer items-center gap-2 text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={inbSniffing}
                  onChange={(e) => setInbSniffing(e.target.checked)}
                />
                <span>{t("settings.sniffing")}</span>
              </label>
              {inbProtocol === "dokodemo-door" ? (
                <select
                  aria-label="Transparent proxy mode"
                  value={inbTProxy}
                  onChange={(e) =>
                    setInbTProxy(e.target.value as "tproxy" | "redirect")
                  }
                  className="c2ray-input w-auto py-1 text-xs"
                >
                  <option value="tproxy">sockopt.tproxy: tproxy (TCP+UDP)</option>
                  <option value="redirect">sockopt.tproxy: redirect (TCP)</option>
                </select>
              ) : (
                <>
                  <input
                    type="text"
                    value={inbUser}
                    onChange={(e) => setInbUser(e.target.value)}
                    placeholder={t("settings.optionalUser")}
                    className="c2ray-input w-28 py-1 text-xs"
                  />
                  <input
                    type="password"
                    value={inbPass}
                    onChange={(e) => setInbPass(e.target.value)}
                    placeholder={t("settings.optionalPass")}
                    className="c2ray-input w-28 py-1 text-xs"
                  />
                </>
              )}
            </div>

            <button
              type="submit"
              disabled={addingInbound}
              className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-white disabled:opacity-60"
            >
              <Plus className="h-3.5 w-3.5" />
              {addingInbound ? t("settings.adding") : t("settings.addInbound")}
            </button>
          </div>
        </form>
      </section>

      {draft && (
        <form onSubmit={handleSaveSettings} className="space-y-5">
          <div className="grid gap-5 lg:grid-cols-2">
            {/* Inbounds */}
            <section className="glass-surface space-y-3 rounded-3xl p-5">
              <div className="flex items-center gap-2">
                <Network className="h-4 w-4 text-[var(--brand-primary)]" />
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  {t("settings.inboundsTitle")}
                </h3>
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("settings.socks5Port")}
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={draft.inbounds.socks_port}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        inbounds: {
                          ...draft.inbounds,
                          socks_port: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("settings.httpPort")}
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={draft.inbounds.http_port}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        inbounds: {
                          ...draft.inbounds,
                          http_port: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  <span className="inline-flex items-center gap-1.5">
                    <CoreIcon name="aether" className={`h-3.5 w-3.5 ${CORE_THEME.aether.iconColor}`} />
                    <span>{t("settings.aetherInternalPort")}</span>
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65530}
                    value={draft.core.aether_listen_port ?? 1819}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        core: {
                          ...draft.core,
                          aether_listen_port: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  <span className="inline-flex items-center gap-1.5">
                    <CoreIcon name="psiphon" className={`h-3.5 w-3.5 ${CORE_THEME.psiphon.iconColor}`} />
                    <span>{t("settings.psiphonBridgePort")}</span>
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65530}
                    value={draft.core.psiphon_listen_port ?? 1821}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        core: {
                          ...draft.core,
                          psiphon_listen_port: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  <span className="inline-flex items-center gap-1.5">
                    <CoreIcon name="hysteria" className={`h-3.5 w-3.5 ${CORE_THEME.hysteria.iconColor}`} />
                    <span>{t("settings.hysteriaBridgePort")}</span>
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65530}
                    value={draft.core.hysteria_listen_port ?? 1829}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        core: {
                          ...draft.core,
                          hysteria_listen_port: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  <span className="inline-flex items-center gap-1.5">
                    <CoreIcon name="dnstunnel" className={`h-3.5 w-3.5 ${CORE_THEME.dnstunnel.iconColor}`} />
                    <span>{t("settings.dnsTunnelBridgePort")}</span>
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65530}
                    value={draft.core.dnstunnel_listen_port ?? 1839}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        core: {
                          ...draft.core,
                          dnstunnel_listen_port: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  <span className="inline-flex items-center gap-1.5">
                    <CoreIcon name="firefoxvpn" className={`h-3.5 w-3.5 ${CORE_THEME.firefoxvpn.iconColor}`} />
                    <span>{t("settings.firefoxvpnBridgePort")}</span>
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65530}
                    value={draft.core.firefoxvpn_listen_port ?? 1849}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        core: {
                          ...draft.core,
                          firefoxvpn_listen_port: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("settings.hysteriaDefaultCore")}
                  <select
                    value={draft.core.hysteria_default_core || "xray"}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        core: {
                          ...draft.core,
                          hysteria_default_core: e.target.value,
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  >
                    <option value="xray">{t("hy.engineXray")}</option>
                    <option value="hysteria">{t("hy.engineHysteria")}</option>
                  </select>
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("settings.coreLogLevel")}
                  <select
                    value={draft.core.log_level || "warning"}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        core: {
                          ...draft.core,
                          log_level: e.target.value,
                        },
                      })
                    }
                    className="c2ray-input mt-1"
                  >
                    <option value="debug">{t("settings.logLevelDebug")}</option>
                    <option value="info">{t("settings.logLevelInfo")}</option>
                    <option value="warning">{t("settings.logLevelWarning")}</option>
                    <option value="error">{t("settings.logLevelError")}</option>
                    <option value="none">{t("settings.logLevelNone")}</option>
                  </select>
                </label>
              </div>

              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("settings.socksUdpAdvertise")}
                <input
                  type="text"
                  value={draft.inbounds.socks_udp_address}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      inbounds: {
                        ...draft.inbounds,
                        socks_udp_address: e.target.value,
                      },
                    })
                  }
                  placeholder={t("settings.socksUdpPlaceholder")}
                  className="c2ray-input mt-1"
                />
              </label>

              <div className="grid gap-2.5 pt-1 sm:grid-cols-2">
                <label className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs">
                  <span>{t("settings.socks5Udp")}</span>
                  <input
                    type="checkbox"
                    checked={draft.inbounds.socks_udp}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        inbounds: { ...draft.inbounds, socks_udp: e.target.checked },
                      })
                    }
                    {...({ switch: "" } as Record<string, string>)}
                  />
                </label>
                <label className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs">
                  <span>{t("settings.allowLan")}</span>
                  <input
                    type="checkbox"
                    checked={draft.inbounds.allow_lan}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        inbounds: { ...draft.inbounds, allow_lan: e.target.checked },
                      })
                    }
                    {...({ switch: "" } as Record<string, string>)}
                  />
                </label>
                <label className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs">
                  <span>{t("settings.sniffing")}</span>
                  <input
                    type="checkbox"
                    checked={draft.inbounds.sniffing_enabled}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        inbounds: {
                          ...draft.inbounds,
                          sniffing_enabled: e.target.checked,
                        },
                      })
                    }
                    {...({ switch: "" } as Record<string, string>)}
                  />
                </label>
                <label className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs">
                  <span>{t("settings.socksAuth")}</span>
                  <input
                    type="checkbox"
                    checked={draft.inbounds.socks_auth}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        inbounds: { ...draft.inbounds, socks_auth: e.target.checked },
                      })
                    }
                    {...({ switch: "" } as Record<string, string>)}
                  />
                </label>
              </div>

              {draft.inbounds.socks_auth && (
                <div className="grid gap-3 sm:grid-cols-2">
                  <input
                    type="text"
                    placeholder={t("settings.socksUsername")}
                    value={draft.inbounds.socks_username}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        inbounds: { ...draft.inbounds, socks_username: e.target.value },
                      })
                    }
                    className="c2ray-input text-xs"
                  />
                  <input
                    type="password"
                    placeholder={t("settings.socksPassword")}
                    value={draft.inbounds.socks_password}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        inbounds: { ...draft.inbounds, socks_password: e.target.value },
                      })
                    }
                    className="c2ray-input text-xs"
                  />
                </div>
              )}
            </section>

            {/* Fragment, Mux & Hysteria2 */}
            <section className="glass-surface space-y-3 rounded-3xl p-5">
              <div className="flex items-center gap-2">
                <Zap className="h-4 w-4 text-[var(--status-warning)]" />
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  {t("settings.fragMuxHyTitle")}
                </h3>
              </div>

              <label className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs font-medium">
                <span>{t("settings.enableFragment")}</span>
                <input
                  type="checkbox"
                  checked={draft.fragment.enabled}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      fragment: { ...draft.fragment, enabled: e.target.checked },
                    })
                  }
                  {...({ switch: "" } as Record<string, string>)}
                />
              </label>

              <div className="grid gap-3 sm:grid-cols-3">
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.packets")}
                  <input
                    type="text"
                    value={draft.fragment.packets}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        fragment: { ...draft.fragment, packets: e.target.value },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.length")}
                  <input
                    type="text"
                    value={draft.fragment.length}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        fragment: { ...draft.fragment, length: e.target.value },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.intervalMs")}
                  <input
                    type="text"
                    value={draft.fragment.interval}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        fragment: { ...draft.fragment, interval: e.target.value },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
              </div>

              <label className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs font-medium">
                <span>{t("settings.enableMux")}</span>
                <input
                  type="checkbox"
                  checked={draft.mux.enabled}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      mux: { ...draft.mux, enabled: e.target.checked },
                    })
                  }
                  {...({ switch: "" } as Record<string, string>)}
                />
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.muxConcurrency")}
                  <input
                    type="number"
                    min={1}
                    max={128}
                    value={draft.mux.concurrency}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        mux: { ...draft.mux, concurrency: Number(e.target.value) },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.xudpConcurrency")}
                  <input
                    type="number"
                    min={1}
                    max={128}
                    value={draft.mux.xudp_concurrency}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        mux: {
                          ...draft.mux,
                          xudp_concurrency: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
              </div>

              <fieldset className="space-y-2.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 p-3">
                <legend className="px-1 text-xs font-semibold text-[var(--text-primary)]">
                  {t("settings.hyMaxBwLegend")}
                </legend>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <span className="text-[var(--text-muted)]">
                    {t("settings.hyGlobalFallback")}
                  </span>
                  <span
                    className={`rounded-md px-2 py-0.5 font-semibold ${
                      (draft.core.hysteria_up_mbps ?? 0) > 0 ||
                      (draft.core.hysteria_down_mbps ?? 0) > 0
                        ? "bg-amber-500/15 text-[var(--status-warning)]"
                        : "bg-emerald-500/15 text-[var(--status-success)]"
                    }`}
                  >
                    {(draft.core.hysteria_up_mbps ?? 0) > 0 ||
                    (draft.core.hysteria_down_mbps ?? 0) > 0
                      ? t("settings.hyModeBrutal")
                      : t("settings.hyModeBbr")}
                  </span>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="hysteria-up-mbps"
                      className="block text-xs text-[var(--text-secondary)]"
                    >
                      {t("settings.hyMaxUpload")}
                    </label>
                    <input
                      id="hysteria-up-mbps"
                      name="hysteria_up_mbps"
                      type="number"
                      inputMode="numeric"
                      min={0}
                      max={100000}
                      placeholder="0"
                      aria-describedby="hysteria-bw-help"
                      value={
                        draft.core.hysteria_up_mbps
                          ? String(draft.core.hysteria_up_mbps)
                          : ""
                      }
                      onChange={(e) => {
                        const raw = e.target.value;
                        const parsed =
                          raw === ""
                            ? 0
                            : Math.min(
                                100000,
                                Math.max(0, Math.floor(Number(raw) || 0)),
                              );
                        setDraft({
                          ...draft,
                          core: {
                            ...draft.core,
                            hysteria_up_mbps: parsed,
                          },
                        });
                      }}
                      className="c2ray-input mt-1 tabular-nums text-xs"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="hysteria-down-mbps"
                      className="block text-xs text-[var(--text-secondary)]"
                    >
                      {t("settings.hyMaxDownload")}
                    </label>
                    <input
                      id="hysteria-down-mbps"
                      name="hysteria_down_mbps"
                      type="number"
                      inputMode="numeric"
                      min={0}
                      max={100000}
                      placeholder="0"
                      aria-describedby="hysteria-bw-help"
                      value={
                        draft.core.hysteria_down_mbps
                          ? String(draft.core.hysteria_down_mbps)
                          : ""
                      }
                      onChange={(e) => {
                        const raw = e.target.value;
                        const parsed =
                          raw === ""
                            ? 0
                            : Math.min(
                                100000,
                                Math.max(0, Math.floor(Number(raw) || 0)),
                              );
                        setDraft({
                          ...draft,
                          core: {
                            ...draft.core,
                            hysteria_down_mbps: parsed,
                          },
                        });
                      }}
                      className="c2ray-input mt-1 tabular-nums text-xs"
                    />
                  </div>
                </div>
                <p
                  id="hysteria-bw-help"
                  className="text-[11px] leading-relaxed text-[var(--text-muted)]"
                >
                  {t("settings.hyBwHelp")}
                </p>
              </fieldset>
            </section>

            {/* DNS & Geo */}
            <section className="glass-surface space-y-3 rounded-3xl p-5">
              <div className="flex items-center gap-2">
                <Globe2 className="h-4 w-4 text-[var(--status-success)]" />
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  {t("settings.dnsGeoTitle")}
                </h3>
              </div>

              <label className="block text-xs text-[var(--text-secondary)]">
                {t("settings.remoteDns")}
                <input
                  type="text"
                  value={draft.dns.remote_servers.join(", ")}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      dns: {
                        ...draft.dns,
                        remote_servers: e.target.value
                          .split(",")
                          .map((s) => s.trim())
                          .filter(Boolean),
                      },
                    })
                  }
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.directDns")}
                  <input
                    type="text"
                    value={draft.dns.direct_servers.join(", ")}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        dns: {
                          ...draft.dns,
                          direct_servers: e.target.value
                            .split(",")
                            .map((s) => s.trim())
                            .filter(Boolean),
                        },
                      })
                    }
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.dnsStrategy")}
                  <select
                    value={draft.dns.query_strategy}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        dns: { ...draft.dns, query_strategy: e.target.value },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  >
                    <option value="UseIP">UseIP</option>
                    <option value="UseIPv4">UseIPv4</option>
                    <option value="UseIPv6">UseIPv6</option>
                  </select>
                </label>
              </div>

              <div className="space-y-2.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 p-3">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">
                      FakeDNS (<code className="font-mono">fakedns</code>)
                    </div>
                    <div className="text-[11px] text-[var(--text-muted)]">
                      {t("settings.fakednsDesc")}
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    aria-label="Enable FakeDNS"
                    checked={Boolean(draft.dns.fakedns)}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        dns: {
                          ...draft.dns,
                          fakedns: e.target.checked,
                          fakedns_pool:
                            draft.dns.fakedns_pool || "198.18.0.0/15",
                        },
                      })
                    }
                    {...({ switch: "" } as Record<string, string>)}
                  />
                </div>
                {draft.dns.fakedns && (
                  <label className="block text-xs text-[var(--text-secondary)]">
                    {t("settings.fakednsPool")}
                    <input
                      type="text"
                      value={draft.dns.fakedns_pool || "198.18.0.0/15"}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          dns: { ...draft.dns, fakedns_pool: e.target.value },
                        })
                      }
                      placeholder="198.18.0.0/15"
                      className="c2ray-input mt-1 py-1 font-mono text-xs"
                    />
                  </label>
                )}
              </div>

              <div className="space-y-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 p-3">
                <div className="text-xs font-semibold text-[var(--text-primary)]">
                  {t("settings.dnsStaticHosts")}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <input
                    type="text"
                    value={newHostDomain}
                    onChange={(e) => setNewHostDomain(e.target.value)}
                    placeholder="domain:example.local or geosite:category-ads-all"
                    className="c2ray-input min-w-[160px] flex-1 py-1 font-mono text-xs"
                  />
                  <input
                    type="text"
                    value={newHostTarget}
                    onChange={(e) => setNewHostTarget(e.target.value)}
                    placeholder="127.0.0.1"
                    className="c2ray-input w-32 py-1 font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={handleAddDNSHost}
                    className="inline-flex items-center gap-1 rounded-xl border border-cyan-500/35 bg-cyan-500/12 px-2.5 py-1 text-xs font-semibold text-[var(--brand-primary)] hover:bg-cyan-500/20"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {t("common.add")}
                  </button>
                </div>
                {Object.entries(draft.dns.hosts || {}).length > 0 && (
                  <div className="space-y-1 pt-1">
                    {Object.entries(draft.dns.hosts || {}).map(([dom, ip]) => (
                      <div
                        key={dom}
                        className="flex items-center justify-between gap-2 rounded-lg bg-[var(--bg-surface)] px-2.5 py-1 font-mono text-[11px]"
                      >
                        <span className="truncate text-[var(--text-primary)]">
                          {dom}{" "}
                          <span className="text-[var(--text-muted)]">→</span>{" "}
                          <span className="text-[var(--brand-primary)]">{ip}</span>
                        </span>
                        <button
                          type="button"
                          aria-label={`Remove host ${dom}`}
                          onClick={() => handleRemoveDNSHost(dom)}
                          className="text-[var(--status-danger)] hover:opacity-80"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <label className="block text-xs text-[var(--text-secondary)]">
                {t("settings.geoipUrl")}
                <input
                  type="url"
                  value={draft.geo.geoip_url}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      geo: { ...draft.geo, geoip_url: e.target.value },
                    })
                  }
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
              <label className="block text-xs text-[var(--text-secondary)]">
                {t("settings.geositeUrl")}
                <input
                  type="url"
                  value={draft.geo.geosite_url}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      geo: { ...draft.geo, geosite_url: e.target.value },
                    })
                  }
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>
            </section>

            {/* Testing & Auto-Failover */}
            <section className="glass-surface space-y-3 rounded-3xl p-5">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-[var(--brand-secondary)]" />
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  {t("settings.testingFailoverTitle")}
                </h3>
              </div>

              <label className="block text-xs text-[var(--text-secondary)]">
                {t("settings.realDelayUrl")}
                <input
                  type="url"
                  value={draft.test.real_delay_url}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      test: { ...draft.test, real_delay_url: e.target.value },
                    })
                  }
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>

              <label className="block text-xs text-[var(--text-secondary)]">
                {t("settings.speedTestUrl")}
                <input
                  type="url"
                  value={draft.test.speed_test_url}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      test: { ...draft.test, speed_test_url: e.target.value },
                    })
                  }
                  className="c2ray-input mt-1 font-mono text-xs"
                />
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.delayConcurrency")}
                  <input
                    type="number"
                    min={1}
                    max={64}
                    value={draft.test.delay_concurrency}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        test: {
                          ...draft.test,
                          delay_concurrency: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.speedConcurrency")}
                  <input
                    type="number"
                    min={1}
                    max={8}
                    value={draft.test.speed_concurrency}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        test: {
                          ...draft.test,
                          speed_concurrency: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
              </div>

              <label className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs font-medium">
                <span className="inline-flex items-center gap-1.5">
                  <ShieldAlert className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
                  {t("settings.enableFailover")}
                </span>
                <input
                  type="checkbox"
                  checked={draft.failover.enabled}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      failover: { ...draft.failover, enabled: e.target.checked },
                    })
                  }
                  {...({ switch: "" } as Record<string, string>)}
                />
              </label>

              <div className="grid gap-3 sm:grid-cols-3">
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.intervalSec")}
                  <input
                    type="number"
                    min={10}
                    value={draft.failover.interval_sec}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        failover: {
                          ...draft.failover,
                          interval_sec: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.failThreshold")}
                  <input
                    type="number"
                    min={1}
                    value={draft.failover.fail_threshold}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        failover: {
                          ...draft.failover,
                          fail_threshold: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
                <label className="block text-xs text-[var(--text-secondary)]">
                  {t("settings.cooldownSec")}
                  <input
                    type="number"
                    min={10}
                    value={draft.failover.cooldown_sec}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        failover: {
                          ...draft.failover,
                          cooldown_sec: Number(e.target.value),
                        },
                      })
                    }
                    className="c2ray-input mt-1 text-xs"
                  />
                </label>
              </div>
            </section>
          </div>

          <div className="flex justify-end">
            <motion.button
              type="submit"
              disabled={saving}
              whileHover={{ y: -1 }}
              whileTap={{ scale: 0.98 }}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-6 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 disabled:opacity-60"
            >
              <Save className="h-4 w-4" />
              {saving ? t("settings.savingApplying") : t("settings.saveApply")}
            </motion.button>
          </div>
        </form>
      )}
    </div>
  );
}
