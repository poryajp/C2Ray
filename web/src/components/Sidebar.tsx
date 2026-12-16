import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Cpu,
  LogOut,
  Moon,
  Radar,
  Route,
  Rss,
  Server,
  Settings,
  ShieldCheck,
  Sun,
  Terminal,
} from "lucide-react";
import { motion } from "motion/react";
import { CORE_THEME, type CoreId } from "../lib/coreTheme";
import { useI18n, type TranslationKey } from "../lib/i18n";
import type {
  AetherStatus,
  CoreStatus,
  DNSTunnelStatus,
  FirefoxVPNStatus,
  HysteriaStatus,
  NavSection,
  PsiphonStatus,
  SNISpoofProxyStatus,
} from "../lib/types";
import { BrandLogo } from "./BrandLogo";
import { CoreIcon } from "./CoreIcons";
import { CountryFlag } from "./FlagText";

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onToggleTheme: () => void;
  onLogout: () => void;
  hideLogout?: boolean;
  apiOnline: boolean;
  coreRunning: boolean;
  coreStatus?: CoreStatus | null;
  aetherStatus?: AetherStatus | null;
  psiphonStatus?: PsiphonStatus | null;
  hysteriaStatus?: HysteriaStatus | null;
  dnstunnelStatus?: DNSTunnelStatus | null;
  firefoxvpnStatus?: FirefoxVPNStatus | null;
  snispoofProxyStatus?: SNISpoofProxyStatus | null;
  hostOS?: string;
  arch?: string;
}

const NAV_ITEMS: Array<{
  id: NavSection;
  labelKey: TranslationKey;
  shortLabelKey?: TranslationKey;
  icon: typeof Server;
  badge?: string;
}> = [
  { id: "servers", labelKey: "nav.servers", icon: Server },
  {
    id: "subscriptions",
    labelKey: "nav.subscriptions",
    shortLabelKey: "nav.subsShort",
    icon: Rss,
  },
  { id: "routing", labelKey: "nav.routing", icon: Route },
  { id: "core", labelKey: "nav.core", icon: Cpu },
  { id: "snispoof", labelKey: "nav.snispoof", icon: ShieldCheck },
  {
    id: "connections",
    labelKey: "nav.connections",
    shortLabelKey: "nav.liveShort",
    icon: Radar,
  },
  { id: "logs", labelKey: "nav.logs", icon: Terminal },
  { id: "settings", labelKey: "nav.settings", icon: Settings },
];

export function Sidebar({
  active,
  onSelect,
  collapsed,
  onToggleCollapse,
  onToggleTheme,
  onLogout,
  hideLogout = false,
  apiOnline,
  coreRunning,
  coreStatus,
  aetherStatus,
  psiphonStatus,
  hysteriaStatus,
  dnstunnelStatus,
  firefoxvpnStatus,
  snispoofProxyStatus,
  hostOS,
  arch,
}: SidebarProps) {
  const { t } = useI18n();
  const visibleNavItems = NAV_ITEMS.filter(
    (item) => !(item.id === "snispoof" && hostOS === "darwin"),
  );

  const runningCores: Array<{
    key: string;
    id: CoreId;
    label: string;
    detail: string;
    flag?: string;
    tone: "emerald" | "amber";
    isSniSpoof?: boolean;
  }> = [];

  if (coreStatus?.running ?? coreRunning) {
    runningCores.push({
      key: "xray",
      id: "xray",
      label: "Xray",
      detail: coreStatus?.version ? `v${coreStatus.version}` : t("common.running"),
      tone: "emerald",
    });
  }
  if (aetherStatus?.running) {
    runningCores.push({
      key: "aether",
      id: "aether",
      label: "Aether",
      detail: (aetherStatus.protocol || "masque").toUpperCase(),
      flag: aetherStatus.exit_country,
      tone: "emerald",
    });
  }
  if (psiphonStatus?.running) {
    runningCores.push({
      key: "psiphon",
      id: "psiphon",
      label: "Psiphon",
      detail: (psiphonStatus.mode || "bridge").toUpperCase(),
      flag: psiphonStatus.egress_region,
      tone: "emerald",
    });
  }
  if (hysteriaStatus?.running) {
    runningCores.push({
      key: "hysteria",
      id: "hysteria",
      label: "Hysteria 2",
      detail:
        hysteriaStatus.mode === "standalone"
          ? t("dock.hyStandalone")
          : t("dock.hyBridge"),
      tone: "emerald",
    });
  }
  if (dnstunnelStatus?.running) {
    const dnsLabel =
      dnstunnelStatus.active_mode === "cottenmax"
        ? "CottenMax"
        : dnstunnelStatus.active_engine === "cottendns"
          ? "CottenDNS"
          : dnstunnelStatus.active_engine === "masterdns"
            ? "MasterDNS"
            : dnstunnelStatus.active_engine === "stormdns"
              ? "StormDNS"
              : dnstunnelStatus.active_engine === "soar"
                ? "Soar"
                : "DNS";
    runningCores.push({
      key: "dnstunnel",
      id: "dnstunnel",
      label: dnsLabel,
      detail: `${dnstunnelStatus.readiness_pct ?? 0}%`,
      tone: "emerald",
    });
  }
  if (firefoxvpnStatus?.running) {
    runningCores.push({
      key: "firefoxvpn",
      id: "firefoxvpn",
      label: "Firefox VPN",
      detail: firefoxvpnStatus.daemon_only
        ? t("firefoxvpn.phaseDaemonStandby")
        : firefoxvpnStatus.sleeping
          ? t("firefoxvpn.phaseSleeping")
          : firefoxvpnStatus.phase || t("common.running"),
      flag: firefoxvpnStatus.country_code,
      tone:
        firefoxvpnStatus.phase === "error" ||
        firefoxvpnStatus.sleeping ||
        firefoxvpnStatus.daemon_only
          ? "amber"
          : "emerald",
    });
  }
  if (snispoofProxyStatus?.running) {
    runningCores.push({
      key: "snispoof",
      id: "aether",
      label: "SNI-spoof",
      detail: snispoofProxyStatus.active_spec || snispoofProxyStatus.drop_mode || t("common.running"),
      tone: "emerald",
      isSniSpoof: true,
    });
  }

  const anyActive = runningCores.length > 0;
  const primaryActiveCoreId: CoreId = runningCores[0]?.id ?? "xray";
  return (
    <>
      <motion.aside
        initial={false}
        animate={{ width: collapsed ? 84 : 256 }}
        transition={{ type: "spring", stiffness: 320, damping: 32 }}
        className="glass-elevated relative z-20 hidden shrink-0 flex-col justify-between rounded-2xl p-3 md:flex"
      >
        <div className="space-y-5">
          <div
            className={
              collapsed
                ? "flex flex-col items-center gap-2.5 pt-1"
                : "flex items-center justify-between px-1 pt-1"
            }
          >
            <BrandLogo compact={collapsed} arch={arch} />
            <button
              type="button"
              onClick={onToggleCollapse}
              title={
                collapsed ? t("nav.expandSidebar") : t("nav.collapseSidebar")
              }
              className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
            >
              {collapsed ? (
                <ChevronRight className="h-4 w-4" />
              ) : (
                <ChevronLeft className="h-4 w-4" />
              )}
            </button>
          </div>

          <nav className="space-y-1.5" aria-label="Primary navigation">
            {visibleNavItems.map((item) => {
              const Icon = item.icon;
              const isActive = active === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelect(item.id)}
                  className={`group relative flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors ${
                    isActive
                      ? "text-[var(--text-primary)]"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  } ${collapsed ? "justify-center px-2" : ""}`}
                >
                  {isActive && (
                    <motion.span
                      layoutId="active-nav-pill"
                      transition={{
                        type: "spring",
                        stiffness: 420,
                        damping: 32,
                      }}
                      className="absolute inset-0 rounded-xl bg-gradient-to-r from-cyan-500/18 via-sky-500/12 to-indigo-500/15 ring-1 ring-cyan-400/35"
                    />
                  )}
                  <Icon
                    className={`relative z-10 h-[18px] w-[18px] shrink-0 transition-transform duration-200 group-hover:scale-110 ${
                      isActive ? "text-[var(--brand-primary)]" : ""
                    }`}
                  />
                  {!collapsed && (
                    <>
                      <span className="relative z-10 flex-1 text-left">
                        {t(item.labelKey)}
                      </span>
                      {item.badge && (
                        <span className="relative z-10 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--text-muted)]">
                          {item.badge}
                        </span>
                      )}
                    </>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="space-y-2 border-t border-[var(--border-subtle)] pt-3">
          {!collapsed ? (
            !apiOnline ? (
              <div className="flex items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs">
                <div className="flex items-center gap-2">
                  <span className="h-2.5 w-2.5 rounded-full bg-amber-500" />
                  <span className="font-medium text-[var(--text-secondary)]">
                    {t("nav.reconnecting")}
                  </span>
                </div>
                <Activity className="h-3.5 w-3.5 text-amber-500" />
              </div>
            ) : !anyActive ? (
              <button
                type="button"
                onClick={() => onSelect("core")}
                className="flex w-full items-center justify-between rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-xs transition-colors hover:bg-[var(--bg-surface)] hover:ring-1 hover:ring-[var(--border-strong)]"
              >
                <div className="flex items-center gap-2">
                  <span className="h-2.5 w-2.5 rounded-full bg-slate-400" />
                  <span className="font-medium text-[var(--text-secondary)]">
                    {t("nav.noActiveCore")}
                  </span>
                </div>
                <Activity className="h-3.5 w-3.5 text-[var(--text-muted)]" />
              </button>
            ) : (
              <button
                type="button"
                onClick={() => onSelect("core")}
                className="w-full space-y-1.5 rounded-xl bg-[var(--bg-muted)] px-3 py-2 text-left text-xs transition-colors hover:bg-[var(--bg-surface)] hover:ring-1 hover:ring-[var(--border-strong)]"
              >
                {runningCores.length > 1 && (
                  <div className="flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    <span>{t("nav.activeCores")}</span>
                    <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[var(--status-success)]">
                      {t("nav.coresCount", { count: runningCores.length })}
                    </span>
                  </div>
                )}
                <div className="space-y-1">
                  {runningCores.map((core) => (
                    <div
                      key={core.key}
                      className="flex items-center justify-between gap-2"
                    >
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span className="relative flex h-2 w-2 shrink-0">
                          {core.tone === "emerald" && (
                            <span className="beacon-ring absolute inline-flex h-full w-full rounded-full bg-emerald-400" />
                          )}
                          <span
                            className={`relative inline-flex h-2 w-2 rounded-full ${
                              core.tone === "amber" ? "bg-amber-500" : "bg-emerald-500"
                            }`}
                          />
                        </span>
                        {core.isSniSpoof ? (
                          <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                        ) : (
                          <CoreIcon
                            name={core.id}
                            className={`h-3.5 w-3.5 shrink-0 ${CORE_THEME[core.id].iconColor}`}
                          />
                        )}
                        <span className="truncate font-medium text-[var(--text-primary)]">
                          {core.label}
                        </span>
                      </div>
                      <span className="flex shrink-0 items-center gap-1 text-[10px] font-medium text-[var(--text-muted)]">
                        {core.flag && (
                          <CountryFlag code={core.flag} className="h-2.5 w-3.5" />
                        )}
                        <span className="max-w-[78px] truncate tabular-nums">
                          {core.detail}
                        </span>
                      </span>
                    </div>
                  ))}
                </div>
              </button>
            )
          ) : (
            <button
              type="button"
              onClick={() => onSelect("core")}
              title={
                !apiOnline
                  ? t("nav.reconnecting")
                  : anyActive
                    ? runningCores.map((c) => `${c.label}: ${c.detail}`).join(" · ")
                    : t("nav.noActiveCore")
              }
              className="relative flex w-full items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-2 text-xs transition-colors hover:border-[var(--border-strong)]"
            >
              <CoreIcon
                name={primaryActiveCoreId}
                className={`h-4 w-4 ${
                  !apiOnline
                    ? "text-amber-500"
                    : anyActive
                      ? CORE_THEME[primaryActiveCoreId].iconColor
                      : "text-[var(--text-muted)]"
                }`}
              />
              <span
                className={`absolute top-1.5 right-2 h-2 w-2 rounded-full ${
                  !apiOnline
                    ? "bg-amber-500"
                    : anyActive
                      ? "bg-emerald-500"
                      : "bg-slate-400"
                }`}
              />
            </button>
          )}

          <button
            type="button"
            onClick={onToggleTheme}
            className={`theme-toggle-btn flex w-full items-center gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ${
              collapsed ? "justify-center px-2" : "justify-between"
            }`}
          >
            <span className="icon-to-light items-center gap-2">
              <Sun className="h-4 w-4 text-amber-400" />
              {!collapsed && <span>{t("nav.lightTheme")}</span>}
              <span className="sr-only">{t("nav.switchLight")}</span>
            </span>
            <span className="icon-to-dark items-center gap-2">
              <Moon className="h-4 w-4 text-indigo-500" />
              {!collapsed && <span>{t("nav.darkTheme")}</span>}
              <span className="sr-only">{t("nav.switchDark")}</span>
            </span>
          </button>

          {!hideLogout && (
            <button
              type="button"
              onClick={onLogout}
              title={t("nav.signOut")}
              className={`flex w-full items-center gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-red-500/35 hover:text-[var(--status-danger)] ${
                collapsed ? "justify-center px-2" : ""
              }`}
            >
              <LogOut className="h-4 w-4 shrink-0" />
              {!collapsed && <span>{t("nav.lockConsole")}</span>}
            </button>
          )}
        </div>
      </motion.aside>

      {/* Mobile bottom floating navigation */}
      <nav
        aria-label="Mobile navigation"
        className="glass-elevated fixed inset-x-3 bottom-3 z-30 flex items-center justify-around rounded-2xl p-1.5 shadow-xl md:hidden"
      >
        {visibleNavItems.map((item) => {
          const Icon = item.icon;
          const isActive = active === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.id)}
              className={`relative flex flex-col items-center gap-0.5 rounded-xl px-2 py-1.5 text-[10px] font-medium ${
                isActive
                  ? "text-[var(--brand-primary)]"
                  : "text-[var(--text-secondary)]"
              }`}
            >
              {isActive && (
                <motion.span
                  layoutId="mobile-nav-pill"
                  transition={{ type: "spring", stiffness: 420, damping: 32 }}
                  className="absolute inset-0 rounded-xl bg-cyan-500/15 ring-1 ring-cyan-400/35"
                />
              )}
              <Icon className="relative z-10 h-4 w-4" />
              <span className="relative z-10">
                {t(item.shortLabelKey ?? item.labelKey)}
              </span>
            </button>
          );
        })}
      </nav>
    </>
  );
}
