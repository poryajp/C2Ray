import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Ban,
  BookmarkPlus,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Edit3,
  FlaskConical,
  Globe,
  Layers,
  Network,
  Play,
  Plus,
  Route,
  Send,
  Shield,
  Sparkles,
  Trash2,
  Zap,
} from "lucide-react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type {
  AppSettings,
  RouteTestResult,
  RoutingRule,
  RoutingSet,
} from "../lib/types";

interface RoutingPageProps {
  settings: AppSettings | null;
  onSettingsUpdated: (s: AppSettings) => void;
}

function appendToken(current: string, token: string): string {
  const parts = current
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
  if (parts.includes(token)) return parts.join(", ");
  return [...parts, token].join(", ");
}

function getOutboundVisual(tag: string) {
  if (tag === "direct") {
    return {
      bar: "bg-emerald-500",
      badge: "bg-emerald-500/15 text-[var(--status-success)] ring-1 ring-emerald-500/30",
      modalAccent: "bg-gradient-to-r from-emerald-500 via-teal-500 to-emerald-400",
      buttonGradient: "bg-gradient-to-r from-emerald-500 to-teal-500 text-white shadow-md shadow-emerald-500/20",
      Icon: Zap,
    };
  }
  if (tag === "block") {
    return {
      bar: "bg-red-500",
      badge: "bg-red-500/15 text-[var(--status-danger)] ring-1 ring-red-500/30",
      modalAccent: "bg-gradient-to-r from-red-500 via-rose-500 to-orange-500",
      buttonGradient: "bg-gradient-to-r from-red-500 to-rose-500 text-white shadow-md shadow-red-500/20",
      Icon: Ban,
    };
  }
  return {
    bar: "bg-cyan-500",
    badge: "bg-cyan-500/15 text-[var(--brand-primary)] ring-1 ring-cyan-500/30",
    modalAccent: "bg-gradient-to-r from-cyan-500 via-sky-500 to-indigo-500",
    buttonGradient: "bg-gradient-to-r from-cyan-500 to-indigo-500 text-white shadow-md shadow-cyan-500/20",
    Icon: Send,
  };
}

export function RoutingPage({ settings, onSettingsUpdated }: RoutingPageProps) {
  const { pushToast } = useToast();
  const { locale, t } = useI18n();
  const prefersReducedMotion = useReducedMotion();
  const [rules, setRules] = useState<RoutingRule[]>([]);
  const [previewJSON, setPreviewJSON] = useState("");
  const [warnings, setWarnings] = useState<string[]>([]);
  const [showPreview, setShowPreview] = useState(false);
  const [copiedPreview, setCopiedPreview] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<RoutingRule | null>(null);
  const [name, setName] = useState("");
  const [outboundTag, setOutboundTag] = useState("direct");
  const [domainsStr, setDomainsStr] = useState("");
  const [ipsStr, setIpsStr] = useState("");
  const [ports, setPorts] = useState("");
  const [network, setNetwork] = useState("");
  const [saving, setSaving] = useState(false);

  // Interactive Route Tester
  const [testTarget, setTestTarget] = useState("");
  const [testPort, setTestPort] = useState("");
  const [testNet, setTestNet] = useState("tcp");
  const [testingRoute, setTestingRoute] = useState(false);
  const [routeResult, setRouteResult] = useState<RouteTestResult | null>(null);

  // Saved Routing Rule Sets
  const [routingSets, setRoutingSets] = useState<RoutingSet[]>([]);
  const [newSetName, setNewSetName] = useState("");
  const [savingSet, setSavingSet] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [rulesRes, prevRes, setsRes] = await Promise.all([
        api.listRoutingRules(),
        api.getConfigPreview(),
        api.listRoutingSets(),
      ]);
      setRules(rulesRes.rules || []);
      setPreviewJSON(prevRes.json || "");
      setWarnings(prevRes.warnings || []);
      setRoutingSets(setsRes.sets || []);
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }, [pushToast]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleModeChange(mode: string, domainStrategy?: string) {
    if (!settings) return;
    const next: AppSettings = {
      ...settings,
      routing: {
        mode,
        domain_strategy: domainStrategy ?? settings.routing.domain_strategy,
      },
    };
    try {
      const res = await api.updateSettings(next);
      onSettingsUpdated(res.settings);
      pushToast(t("routing.toastModeSet", { mode }), "success");
      await loadData();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handlePreset(preset: "bypass-iran" | "bypass-lan" | "clear") {
    try {
      const res = await api.applyRoutingPreset(preset);
      setRules(res.rules || []);
      pushToast(t("routing.toastPresetApplied", { preset }), "success");
      await loadData();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleToggleRule(rule: RoutingRule) {
    try {
      await api.updateRoutingRule(rule.id, { ...rule, enabled: !rule.enabled });
      await loadData();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleMove(index: number, delta: -1 | 1) {
    const target = index + delta;
    if (target < 0 || target >= rules.length) return;
    const next = [...rules];
    [next[index], next[target]] = [next[target], next[index]];
    setRules(next);
    try {
      await api.reorderRoutingRules(next.map((r) => r.id));
      await loadData();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  function openAdd() {
    setEditing(null);
    setName("");
    setOutboundTag("direct");
    setDomainsStr("");
    setIpsStr("");
    setPorts("");
    setNetwork("");
    setModalOpen(true);
  }

  function openEdit(r: RoutingRule) {
    setEditing(r);
    setName(r.name);
    setOutboundTag(r.outbound_tag);
    setDomainsStr((r.domains || []).join(", "));
    setIpsStr((r.ips || []).join(", "));
    setPorts(r.ports || "");
    setNetwork(r.network || "");
    setModalOpen(true);
  }

  async function handleSaveRule(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    const split = (s: string) =>
      s
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
    try {
      const payload: Partial<RoutingRule> = {
        name: name.trim() || "Custom Rule",
        enabled: editing?.enabled ?? true,
        outbound_tag: outboundTag,
        domains: split(domainsStr),
        ips: split(ipsStr),
        ports: ports.trim(),
        network: network.trim(),
        protocols: editing?.protocols ?? [],
        sort_order: editing?.sort_order ?? rules.length,
      };
      if (editing) {
        await api.updateRoutingRule(editing.id, payload);
        pushToast(t("routing.toastRuleUpdated"), "success");
      } else {
        await api.createRoutingRule(payload);
        pushToast(t("routing.toastRuleAdded"), "success");
      }
      setModalOpen(false);
      await loadData();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setSaving(false);
    }
  }

  async function handleTestRoute(e?: FormEvent, overrideTarget?: string) {
    if (e) e.preventDefault();
    const target = (overrideTarget ?? testTarget).trim();
    if (!target) return;
    if (overrideTarget) setTestTarget(overrideTarget);
    setTestingRoute(true);
    try {
      const res = await api.testRoute({
        target,
        port: testPort.trim() || undefined,
        network: testNet || undefined,
      });
      setRouteResult(res);
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setTestingRoute(false);
    }
  }

  async function handleSaveSet(e: FormEvent) {
    e.preventDefault();
    if (!newSetName.trim()) return;
    setSavingSet(true);
    try {
      await api.saveRoutingSet(newSetName.trim());
      setNewSetName("");
      pushToast(t("routing.toastSetSaved"), "success");
      await loadData();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setSavingSet(false);
    }
  }

  async function handleActivateSet(set: RoutingSet) {
    try {
      const res = await api.activateRoutingSet(set.id);
      setRules(res.rules || []);
      onSettingsUpdated(res.settings);
      pushToast(t("routing.toastSetActivated", { name: set.name }), "success");
      await loadData();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  const activeMode = settings?.routing.mode ?? "rule";
  const modeMeta: Record<
    "rule" | "global" | "direct",
    { label: string; Icon: typeof Route }
  > = {
    rule: { label: t("routing.modeRule"), Icon: Route },
    global: { label: t("routing.modeGlobal"), Icon: Globe },
    direct: { label: t("routing.modeDirect"), Icon: Zap },
  };
  const modalOutboundVisual = getOutboundVisual(outboundTag);
  const enabledCounts = rules.reduce(
    (acc, r) => {
      if (!r.enabled) return acc;
      if (r.outbound_tag === "direct") acc.direct += 1;
      else if (r.outbound_tag === "block") acc.block += 1;
      else acc.proxy += 1;
      return acc;
    },
    { direct: 0, proxy: 0, block: 0 },
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
            {t("routing.title")}
          </h1>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            {t("routing.subtitle")}
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowPreview((v) => !v)}
          className={`group inline-flex cursor-pointer items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-semibold transition-all duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none hover:-translate-y-0.5 active:translate-y-0 active:scale-[0.97] ${
            showPreview
              ? "border-cyan-500/45 bg-cyan-500/12 text-cyan-700 shadow-sm shadow-cyan-500/15 hover:bg-cyan-500/18 dark:text-cyan-300"
              : "border-[var(--border-strong)] bg-[var(--bg-muted)] text-[var(--text-primary)] hover:border-cyan-500/45 hover:bg-cyan-500/10 hover:shadow-md hover:shadow-cyan-500/10"
          }`}
        >
          <Code2 className="h-4 w-4 text-[var(--brand-primary)] transition-transform duration-150 group-hover:scale-110" />
          {showPreview ? t("routing.hidePreview") : t("routing.showPreview")}
        </button>
      </div>

      {/* Mode & Presets */}
      <div className="glass-elevated grid gap-4 rounded-3xl p-5 lg:grid-cols-2">
        <div className="space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            <Route className="h-4 w-4 text-[var(--brand-primary)]" />
            <span>{t("routing.modeTitle")}</span>
          </div>
          <div className="grid grid-cols-3 gap-1.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/75 p-1">
            {(["rule", "global", "direct"] as const).map((m) => {
              const selected = activeMode === m;
              const { label, Icon } = modeMeta[m];
              return (
                <button
                  key={m}
                  type="button"
                  onClick={() => void handleModeChange(m)}
                  className={`group relative inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-xs font-semibold transition-all duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 active:scale-[0.97] motion-reduce:transform-none ${
                    selected
                      ? "text-[var(--text-primary)]"
                      : "text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]/90 hover:text-[var(--text-primary)] hover:shadow-xs"
                  }`}
                >
                  {selected && (
                    <motion.span
                      layoutId="routing-mode-pill"
                      transition={
                        prefersReducedMotion
                          ? { duration: 0.08 }
                          : { type: "spring", stiffness: 440, damping: 32 }
                      }
                      className="absolute inset-0 rounded-xl bg-gradient-to-r from-cyan-500/18 to-indigo-500/15 shadow-xs ring-1 ring-cyan-400/40"
                    />
                  )}
                  <Icon
                    className={`relative z-10 h-3.5 w-3.5 shrink-0 transition-transform duration-150 group-hover:scale-110 ${
                      selected ? "text-[var(--brand-primary)]" : ""
                    }`}
                  />
                  <span className="relative z-10 uppercase tracking-wide">{label}</span>
                </button>
              );
            })}
          </div>
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("routing.domainStrategy")}
            <select
              value={settings?.routing.domain_strategy ?? "IPIfNonMatch"}
              onChange={(e) => void handleModeChange(activeMode, e.target.value)}
              className="c2ray-input mt-1 cursor-pointer text-xs"
            >
              <option value="IPIfNonMatch">{t("routing.strategyRecommended")}</option>
              <option value="AsIs">AsIs</option>
              <option value="IPOnDemand">IPOnDemand</option>
            </select>
          </label>
        </div>

        <div className="space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            <Sparkles className="h-4 w-4 text-[var(--status-success)]" />
            <span>{t("routing.presetsTitle")}</span>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void handlePreset("bypass-iran")}
              className="group inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-[var(--status-success)] ring-1 ring-emerald-500/30 transition-all duration-150 hover:-translate-y-0.5 hover:bg-emerald-500/25 hover:ring-emerald-500/50 hover:shadow-md hover:shadow-emerald-500/15 active:translate-y-0 active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400 motion-reduce:transform-none"
            >
              <Shield className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
              {t("routing.presetBypassIran")}
            </button>
            <button
              type="button"
              onClick={() => void handlePreset("bypass-lan")}
              className="group inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] transition-all duration-150 hover:-translate-y-0.5 hover:border-cyan-500/45 hover:bg-cyan-500/10 hover:text-cyan-700 hover:shadow-md hover:shadow-cyan-500/10 dark:hover:text-cyan-300 active:translate-y-0 active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none"
            >
              <Network className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
              {t("routing.presetBypassLan")}
            </button>
            <button
              type="button"
              onClick={() => void handlePreset("clear")}
              className="group inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-red-500/25 bg-red-500/10 px-3.5 py-2 text-xs font-semibold text-[var(--status-danger)] transition-all duration-150 hover:-translate-y-0.5 hover:border-red-500/45 hover:bg-red-500/20 hover:shadow-md hover:shadow-red-500/15 active:translate-y-0 active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-400 motion-reduce:transform-none"
            >
              <Trash2 className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
              {t("routing.presetClear")}
            </button>
          </div>
          <p className="text-[11px] text-[var(--text-muted)]">
            {t("routing.presetsHelp")}
          </p>
        </div>
      </div>

      {/* Interactive Route Tester & Saved Routing Rule Sets */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="glass-surface space-y-3 rounded-3xl p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-[var(--brand-primary)]" />
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                {t("routing.testerTitle")}
              </h2>
            </div>
            {routeResult && (
              <span
                className={`rounded-md px-2 py-0.5 text-[10px] font-semibold ${
                  routeResult.geo_loaded
                    ? "bg-emerald-500/15 text-[var(--status-success)]"
                    : "bg-amber-500/15 text-[var(--status-warning)]"
                }`}
              >
                {routeResult.geo_loaded ? t("routing.geoLoaded") : t("routing.noGeoFiles")}
              </span>
            )}
          </div>

          <form onSubmit={(e) => void handleTestRoute(e)} className="space-y-2.5">
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                required
                value={testTarget}
                onChange={(e) => setTestTarget(e.target.value)}
                placeholder={t("routing.targetPlaceholder")}
                className="c2ray-input min-w-[180px] flex-1 py-1.5 font-mono text-xs"
              />
              <input
                type="text"
                value={testPort}
                onChange={(e) => setTestPort(e.target.value)}
                placeholder={t("routing.portPlaceholder")}
                className="c2ray-input w-20 py-1.5 font-mono text-xs"
              />
              <select
                aria-label="Test network protocol"
                value={testNet}
                onChange={(e) => setTestNet(e.target.value)}
                className="c2ray-input w-20 cursor-pointer py-1.5 text-xs"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
              <button
                type="submit"
                disabled={testingRoute}
                className="group inline-flex cursor-pointer items-center gap-1 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-white shadow-md shadow-cyan-500/20 transition-all duration-150 hover:-translate-y-0.5 hover:brightness-110 hover:shadow-lg hover:shadow-cyan-500/30 active:translate-y-0 active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 disabled:pointer-events-none disabled:opacity-55 motion-reduce:transform-none"
              >
                <Play className="h-3.5 w-3.5 transition-transform duration-150 group-hover:translate-x-0.5" />
                {testingRoute ? "..." : t("routing.testBtn")}
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="text-[var(--text-muted)]">{t("routing.tryLabel")}</span>
              {["google.com", "digikala.com", "192.168.1.1", "ads.google.com"].map(
                (sample) => (
                  <button
                    key={sample}
                    type="button"
                    onClick={() => void handleTestRoute(undefined, sample)}
                    className="cursor-pointer rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] transition-all duration-150 hover:-translate-y-0.5 hover:border-cyan-500/50 hover:bg-cyan-500/12 hover:text-cyan-700 hover:shadow-xs dark:hover:text-cyan-300 active:translate-y-0 active:scale-[0.96] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none"
                  >
                    {sample}
                  </button>
                ),
              )}
            </div>
          </form>

          <AnimatePresence mode="wait">
            {routeResult && (() => {
              const resVis = getOutboundVisual(routeResult.outbound_tag);
              const ResIcon = resVis.Icon;
              return (
                <motion.div
                  key={`${routeResult.target}-${routeResult.outbound_tag}-${routeResult.matched_rule}`}
                  initial={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: prefersReducedMotion ? 0.08 : 0.16, ease: [0.22, 1, 0.36, 1] }}
                  className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-[var(--text-primary)]">
                      {routeResult.target}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-0.5 text-[11px] font-bold uppercase ${resVis.badge}`}
                    >
                      <ResIcon className="h-3 w-3" />
                      {routeResult.outbound_tag}
                    </span>
                  </div>
                  <div
                    dir={locale === "fa" ? "rtl" : undefined}
                    className="mt-1.5 text-[11px] text-[var(--text-secondary)]"
                  >
                    {t("routing.matchedRule")}{" "}
                    <bdi dir="auto" className="font-bold text-[var(--text-primary)]">
                      {routeResult.matched_rule}
                    </bdi>
                  </div>
                  <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                    {routeResult.reason}
                  </div>
                </motion.div>
              );
            })()}
          </AnimatePresence>
        </section>

        <section className="glass-surface space-y-3 rounded-3xl p-5">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-[var(--brand-secondary)]" />
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              {t("routing.savedSetsTitle")}
            </h2>
          </div>

          <form onSubmit={handleSaveSet} className="flex gap-2">
            <input
              type="text"
              required
              value={newSetName}
              onChange={(e) => setNewSetName(e.target.value)}
              placeholder={t("routing.snapshotPlaceholder")}
              className="c2ray-input flex-1 py-1.5 text-xs"
            />
            <button
              type="submit"
              disabled={savingSet}
              className="group inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-white shadow-md shadow-cyan-500/20 transition-all duration-150 hover:-translate-y-0.5 hover:brightness-110 hover:shadow-lg hover:shadow-cyan-500/30 active:translate-y-0 active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 disabled:pointer-events-none disabled:opacity-55 motion-reduce:transform-none"
            >
              <BookmarkPlus className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
              {t("routing.saveCurrent")}
            </button>
          </form>

          {routingSets.length === 0 ? (
            <p className="py-3 text-center text-xs text-[var(--text-muted)]">
              {t("routing.noSets")}
            </p>
          ) : (
            <div className="custom-scroll max-h-40 space-y-1.5 overflow-y-auto pr-0.5">
              {routingSets.map((set) => (
                <div
                  key={set.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 text-xs transition-colors duration-150 hover:border-[var(--border-strong)] hover:bg-[var(--bg-elevated)]/85"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-semibold text-[var(--text-primary)]">
                        {set.name}
                      </span>
                      <span className="rounded bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--brand-secondary)]">
                        {set.mode}
                      </span>
                    </div>
                    <div className="text-[11px] text-[var(--text-muted)]">
                      {t("routing.ruleCount", { count: (set.rules || []).length })} ·{" "}
                      {set.domain_strategy}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void handleActivateSet(set)}
                      className="inline-flex cursor-pointer items-center gap-1 rounded-lg bg-cyan-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--brand-primary)] ring-1 ring-cyan-500/25 transition-all duration-150 hover:-translate-y-0.5 hover:bg-cyan-500/25 hover:ring-cyan-400/50 hover:shadow-sm hover:shadow-cyan-500/15 active:translate-y-0 active:scale-[0.96] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none"
                    >
                      <CheckCircle2 className="h-3 w-3" />
                      {t("common.activate")}
                    </button>
                    <button
                      type="button"
                      title={t("common.delete")}
                      aria-label={`Delete ${set.name}`}
                      onClick={async () => {
                        await api.deleteRoutingSet(set.id);
                        pushToast(
                          t("routing.toastSetDeleted", { name: set.name }),
                          "info",
                        );
                        await loadData();
                      }}
                      className="group cursor-pointer rounded-lg border border-red-500/20 bg-red-500/10 p-1.5 text-[var(--status-danger)] transition-all duration-150 hover:-translate-y-0.5 hover:border-red-500/45 hover:bg-red-500/22 hover:shadow-sm hover:shadow-red-500/15 active:translate-y-0 active:scale-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-400 motion-reduce:transform-none"
                    >
                      <Trash2 className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {warnings.length > 0 && (
        <div className="space-y-1.5 rounded-2xl border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs text-[var(--status-warning)]">
          {warnings.map((w) => (
            <div key={w} className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}

      <AnimatePresence>
        {showPreview && (
          <motion.section
            initial={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, y: 6 }}
            transition={{ duration: prefersReducedMotion ? 0.08 : 0.18, ease: [0.22, 1, 0.36, 1] }}
            className="glass-surface rounded-3xl p-5"
          >
            <div className="mb-3 flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                {t("routing.previewTitle")}
              </h2>
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(previewJSON);
                  setCopiedPreview(true);
                  setTimeout(() => setCopiedPreview(false), 1500);
                  pushToast(t("routing.toastCopiedJson"), "success");
                }}
                className={`group inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition-all duration-150 hover:-translate-y-0.5 active:translate-y-0 active:scale-[0.96] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none ${
                  copiedPreview
                    ? "border-emerald-500/40 bg-emerald-500/15 text-[var(--status-success)]"
                    : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-primary)] hover:border-cyan-500/45 hover:bg-cyan-500/12 hover:text-cyan-700 hover:shadow-xs dark:hover:text-cyan-300"
                }`}
              >
                {copiedPreview ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
                )}
                {copiedPreview ? t("common.copied") : t("common.copy")}
              </button>
            </div>
            <pre className="custom-scroll max-h-80 overflow-auto rounded-2xl bg-slate-950/90 p-4 font-mono text-[11px] text-cyan-200">
              {previewJSON}
            </pre>
          </motion.section>
        )}
      </AnimatePresence>

      {/* Custom Rules List */}
      <section className="glass-surface rounded-3xl p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              {t("routing.rulesTitle", { count: rules.length })}
            </h2>
            {rules.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                {enabledCounts.direct > 0 && (
                  <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2 py-0.5 text-[10px] font-bold uppercase text-[var(--status-success)]">
                    <Zap className="h-3 w-3" />
                    direct {enabledCounts.direct}
                  </span>
                )}
                {enabledCounts.proxy > 0 && (
                  <span className="inline-flex items-center gap-1 rounded-md bg-cyan-500/15 px-2 py-0.5 text-[10px] font-bold uppercase text-[var(--brand-primary)]">
                    <Send className="h-3 w-3" />
                    proxy {enabledCounts.proxy}
                  </span>
                )}
                {enabledCounts.block > 0 && (
                  <span className="inline-flex items-center gap-1 rounded-md bg-red-500/15 px-2 py-0.5 text-[10px] font-bold uppercase text-[var(--status-danger)]">
                    <Ban className="h-3 w-3" />
                    block {enabledCounts.block}
                  </span>
                )}
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={openAdd}
            className="group inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-2 text-xs font-semibold text-white shadow-md shadow-cyan-500/20 transition-all duration-150 hover:-translate-y-0.5 hover:brightness-110 hover:shadow-lg hover:shadow-cyan-500/30 active:translate-y-0 active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none"
          >
            <Plus className="h-3.5 w-3.5 transition-transform duration-200 group-hover:rotate-90" />
            {t("routing.addRule")}
          </button>
        </div>

        {rules.length === 0 ? (
          <p className="py-6 text-center text-xs text-[var(--text-muted)]">
            {t("routing.noRules")}
          </p>
        ) : (
          <div className="space-y-2">
            {rules.map((rule, idx) => {
              const vis = getOutboundVisual(rule.outbound_tag);
              const RuleIcon = vis.Icon;
              const chips = [
                rule.domains?.length ? { key: "domain", val: rule.domains.join(", ") } : null,
                rule.ips?.length ? { key: "ip", val: rule.ips.join(", ") } : null,
                rule.ports ? { key: "port", val: rule.ports } : null,
                rule.network ? { key: "net", val: rule.network } : null,
              ].filter((c): c is { key: string; val: string } => c !== null);

              return (
                <div
                  key={rule.id}
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3.5 py-3 text-xs transition-all duration-150 hover:border-[var(--border-strong)] hover:bg-[var(--bg-elevated)]/90 hover:shadow-sm ${
                    rule.enabled ? "" : "opacity-60"
                  }`}
                >
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    <span
                      aria-hidden="true"
                      className={`h-8 w-1 shrink-0 rounded-full ${
                        rule.enabled ? vis.bar : "bg-slate-400/35"
                      }`}
                    />
                    <span className="hidden rounded-md bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-[var(--text-muted)] sm:inline-block">
                      #{idx + 1}
                    </span>
                    <input
                      type="checkbox"
                      aria-label={`Enable ${rule.name}`}
                      checked={rule.enabled}
                      onChange={() => void handleToggleRule(rule)}
                      className="cursor-pointer"
                      {...({ switch: "" } as Record<string, string>)}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-semibold text-[var(--text-primary)]">
                          {rule.name}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-bold uppercase ${vis.badge}`}
                        >
                          <RuleIcon className="h-3 w-3 shrink-0" />
                          {rule.outbound_tag}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-[var(--text-muted)]">
                        {chips.length === 0 ? (
                          <span>{t("routing.matchAll")}</span>
                        ) : (
                          chips.map((c) => (
                            <span
                              key={c.key}
                              className="inline-flex max-w-full items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 px-1.5 py-0.5 text-[10px]"
                            >
                              <span className="font-semibold text-[var(--text-secondary)]">
                                {c.key}:
                              </span>
                              <span className="truncate text-[var(--text-muted)]">
                                {c.val}
                              </span>
                            </span>
                          ))
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      type="button"
                      disabled={idx === 0}
                      onClick={() => void handleMove(idx, -1)}
                      title={t("servers.moveUp")}
                      aria-label="Move rule up"
                      className="group cursor-pointer rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-[var(--text-secondary)] transition-all duration-150 hover:-translate-y-0.5 hover:border-cyan-500/45 hover:bg-cyan-500/12 hover:text-cyan-600 hover:shadow-xs dark:hover:text-cyan-300 active:translate-y-0 active:scale-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 disabled:pointer-events-none disabled:opacity-30 motion-reduce:transform-none"
                    >
                      <ArrowUp className="h-3.5 w-3.5 transition-transform duration-150 group-hover:-translate-y-0.5" />
                    </button>
                    <button
                      type="button"
                      disabled={idx === rules.length - 1}
                      onClick={() => void handleMove(idx, 1)}
                      title={t("servers.moveDown")}
                      aria-label="Move rule down"
                      className="group cursor-pointer rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-[var(--text-secondary)] transition-all duration-150 hover:-translate-y-0.5 hover:border-cyan-500/45 hover:bg-cyan-500/12 hover:text-cyan-600 hover:shadow-xs dark:hover:text-cyan-300 active:translate-y-0 active:scale-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 disabled:pointer-events-none disabled:opacity-30 motion-reduce:transform-none"
                    >
                      <ArrowDown className="h-3.5 w-3.5 transition-transform duration-150 group-hover:translate-y-0.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => openEdit(rule)}
                      title={t("common.edit")}
                      aria-label={`Edit ${rule.name}`}
                      className="group cursor-pointer rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-[var(--text-secondary)] transition-all duration-150 hover:-translate-y-0.5 hover:border-indigo-500/45 hover:bg-indigo-500/12 hover:text-indigo-600 hover:shadow-xs dark:hover:text-indigo-300 active:translate-y-0 active:scale-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-400 motion-reduce:transform-none"
                    >
                      <Edit3 className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        await api.deleteRoutingRule(rule.id);
                        await loadData();
                      }}
                      title={t("common.delete")}
                      aria-label={`Delete ${rule.name}`}
                      className="group cursor-pointer rounded-lg border border-red-500/20 bg-red-500/10 p-1.5 text-[var(--status-danger)] transition-all duration-150 hover:-translate-y-0.5 hover:border-red-500/45 hover:bg-red-500/22 hover:shadow-xs hover:shadow-red-500/15 active:translate-y-0 active:scale-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-400 motion-reduce:transform-none"
                    >
                      <Trash2 className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editing ? t("routing.editRuleTitle") : t("routing.newRuleTitle")}
        subtitle={t("routing.ruleModalSubtitle")}
        accentBarClass={modalOutboundVisual.modalAccent}
      >
        <form onSubmit={handleSaveRule} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("routing.ruleName")}
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="c2ray-input mt-1"
              />
            </label>
            <div className="block text-xs font-medium text-[var(--text-secondary)]">
              <span>{t("routing.outboundAction")}</span>
              <div className="mt-1 grid grid-cols-3 gap-1.5">
                {(["direct", "proxy", "block"] as const).map((tag) => {
                  const selected = outboundTag === tag;
                  const tv = getOutboundVisual(tag);
                  const TagIcon = tv.Icon;
                  return (
                    <button
                      key={tag}
                      type="button"
                      onClick={() => setOutboundTag(tag)}
                      className={`group inline-flex cursor-pointer items-center justify-center gap-1 rounded-xl border px-2.5 py-2 text-xs font-bold uppercase transition-all duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 active:scale-[0.97] motion-reduce:transform-none ${
                        selected
                          ? `${tv.badge} border-transparent shadow-xs`
                          : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:-translate-y-0.5 hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <TagIcon className="h-3.5 w-3.5 transition-transform duration-150 group-hover:scale-110" />
                      <span>{tag}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("routing.domainsLabel")}
              <input
                type="text"
                value={domainsStr}
                onChange={(e) => setDomainsStr(e.target.value)}
                placeholder="geosite:ir, domain:digikala.com"
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
            <div className="flex flex-wrap items-center gap-1.5">
              {["geosite:ir", "geosite:category-ads-all", "geosite:private"].map((tok) => (
                <button
                  key={tok}
                  type="button"
                  onClick={() => setDomainsStr((prev) => appendToken(prev, tok))}
                  className="cursor-pointer rounded-md border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 font-mono text-[10px] text-[var(--text-secondary)] transition-all duration-150 hover:-translate-y-0.5 hover:border-cyan-500/45 hover:bg-cyan-500/12 hover:text-cyan-700 dark:hover:text-cyan-300 active:translate-y-0 active:scale-[0.96] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none"
                >
                  + {tok}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("routing.ipsLabel")}
              <input
                type="text"
                value={ipsStr}
                onChange={(e) => setIpsStr(e.target.value)}
                placeholder="geoip:ir, geoip:private"
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>
            <div className="flex flex-wrap items-center gap-1.5">
              {["geoip:ir", "geoip:private"].map((tok) => (
                <button
                  key={tok}
                  type="button"
                  onClick={() => setIpsStr((prev) => appendToken(prev, tok))}
                  className="cursor-pointer rounded-md border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 font-mono text-[10px] text-[var(--text-secondary)] transition-all duration-150 hover:-translate-y-0.5 hover:border-cyan-500/45 hover:bg-cyan-500/12 hover:text-cyan-700 dark:hover:text-cyan-300 active:translate-y-0 active:scale-[0.96] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none"
                >
                  + {tok}
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("routing.portsLabel")}
              <input
                type="text"
                value={ports}
                onChange={(e) => setPorts(e.target.value)}
                placeholder="80,443 or 1000-2000"
                className="c2ray-input mt-1"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("routing.networkLabel")}
              <select
                value={network}
                onChange={(e) => setNetwork(e.target.value)}
                className="c2ray-input mt-1 cursor-pointer"
              >
                <option value="">{t("routing.anyNetwork")}</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
          </div>

          <div className="flex justify-end gap-2 border-t border-[var(--border-subtle)] pt-3">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="cursor-pointer rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium text-[var(--text-secondary)] transition-all duration-150 hover:border-[var(--border-strong)] hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)] active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 motion-reduce:transform-none"
            >
              {t("common.cancel")}
            </button>
            <button
              type="submit"
              disabled={saving}
              className={`cursor-pointer rounded-xl px-5 py-2 text-xs font-semibold transition-all duration-150 hover:-translate-y-0.5 hover:brightness-110 hover:shadow-lg active:translate-y-0 active:scale-[0.97] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 disabled:pointer-events-none disabled:opacity-60 motion-reduce:transform-none ${modalOutboundVisual.buttonGradient}`}
            >
              {saving ? t("common.saving") : t("routing.saveRuleBtn")}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
