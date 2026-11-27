import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  BookmarkPlus,
  CheckCircle2,
  Code2,
  Copy,
  Edit3,
  FlaskConical,
  Layers,
  Play,
  Plus,
  Route,
  Shield,
  Sparkles,
  Trash2,
} from "lucide-react";
import { motion } from "motion/react";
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

export function RoutingPage({ settings, onSettingsUpdated }: RoutingPageProps) {
  const { pushToast } = useToast();
  const { locale, t } = useI18n();
  const [rules, setRules] = useState<RoutingRule[]>([]);
  const [previewJSON, setPreviewJSON] = useState("");
  const [warnings, setWarnings] = useState<string[]>([]);
  const [showPreview, setShowPreview] = useState(false);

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
  const modeLabelMap: Record<"rule" | "global" | "direct", string> = {
    rule: t("routing.modeRule"),
    global: t("routing.modeGlobal"),
    direct: t("routing.modeDirect"),
  };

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
          className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-cyan-500/40"
        >
          <Code2 className="h-4 w-4 text-[var(--brand-primary)]" />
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
          <div className="grid grid-cols-3 gap-2">
            {(["rule", "global", "direct"] as const).map((m) => {
              const selected = activeMode === m;
              return (
                <button
                  key={m}
                  type="button"
                  onClick={() => void handleModeChange(m)}
                  className={`relative rounded-xl border px-3 py-2 text-xs font-semibold transition-colors ${
                    selected
                      ? "border-cyan-500/45 text-[var(--text-primary)]"
                      : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)]"
                  }`}
                >
                  {selected && (
                    <motion.span
                      layoutId="routing-mode-pill"
                      transition={{ type: "spring", stiffness: 420, damping: 30 }}
                      className="absolute inset-0 rounded-xl bg-gradient-to-r from-cyan-500/18 to-indigo-500/15 ring-1 ring-cyan-400/35"
                    />
                  )}
                  <span className="relative z-10">{modeLabelMap[m]}</span>
                </button>
              );
            })}
          </div>
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("routing.domainStrategy")}
            <select
              value={settings?.routing.domain_strategy ?? "IPIfNonMatch"}
              onChange={(e) => void handleModeChange(activeMode, e.target.value)}
              className="c2ray-input mt-1 text-xs"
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
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-[var(--status-success)] ring-1 ring-emerald-500/30 hover:bg-emerald-500/25"
            >
              <Shield className="h-3.5 w-3.5" />
              {t("routing.presetBypassIran")}
            </button>
            <button
              type="button"
              onClick={() => void handlePreset("bypass-lan")}
              className="rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)]"
            >
              {t("routing.presetBypassLan")}
            </button>
            <button
              type="button"
              onClick={() => void handlePreset("clear")}
              className="rounded-xl border border-red-500/25 bg-red-500/10 px-3.5 py-2 text-xs font-semibold text-[var(--status-danger)]"
            >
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
                className="c2ray-input w-20 py-1.5 text-xs"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
              <button
                type="submit"
                disabled={testingRoute}
                className="inline-flex items-center gap-1 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-white disabled:opacity-60"
              >
                <Play className="h-3.5 w-3.5" />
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
                    className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] hover:border-cyan-500/40 hover:text-[var(--text-primary)]"
                  >
                    {sample}
                  </button>
                ),
              )}
            </div>
          </form>

          {routeResult && (
            <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono font-semibold text-[var(--text-primary)]">
                  {routeResult.target}
                </span>
                <span
                  className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-0.5 text-[11px] font-bold uppercase ${
                    routeResult.outbound_tag === "direct"
                      ? "bg-emerald-500/18 text-[var(--status-success)] ring-1 ring-emerald-500/30"
                      : routeResult.outbound_tag === "block"
                        ? "bg-red-500/18 text-[var(--status-danger)] ring-1 ring-red-500/30"
                        : "bg-cyan-500/18 text-[var(--brand-primary)] ring-1 ring-cyan-500/30"
                  }`}
                >
                  <CheckCircle2 className="h-3 w-3" />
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
            </div>
          )}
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
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-white disabled:opacity-60"
            >
              <BookmarkPlus className="h-3.5 w-3.5" />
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
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2 text-xs"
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
                      className="rounded-lg bg-cyan-500/15 px-2.5 py-1 text-[11px] font-semibold text-[var(--brand-primary)] hover:bg-cyan-500/25"
                    >
                      {t("common.activate")}
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete ${set.name}`}
                      onClick={async () => {
                        await api.deleteRoutingSet(set.id);
                        pushToast(
                          t("routing.toastSetDeleted", { name: set.name }),
                          "info",
                        );
                        await loadData();
                      }}
                      className="rounded-lg border border-red-500/20 bg-red-500/10 p-1 text-[var(--status-danger)] hover:bg-red-500/20"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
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

      {showPreview && (
        <motion.section
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          className="glass-surface rounded-3xl p-5"
        >
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              {t("routing.previewTitle")}
            </h2>
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(previewJSON);
                pushToast(t("routing.toastCopiedJson"), "success");
              }}
              className="inline-flex items-center gap-1 rounded-lg bg-[var(--bg-muted)] px-2.5 py-1 text-xs font-medium text-[var(--text-primary)]"
            >
              <Copy className="h-3.5 w-3.5" />
              {t("common.copy")}
            </button>
          </div>
          <pre className="custom-scroll max-h-80 overflow-auto rounded-2xl bg-slate-950/90 p-4 font-mono text-[11px] text-cyan-200">
            {previewJSON}
          </pre>
        </motion.section>
      )}

      {/* Custom Rules List */}
      <section className="glass-surface rounded-3xl p-5">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-base font-semibold text-[var(--text-primary)]">
            {t("routing.rulesTitle", { count: rules.length })}
          </h2>
          <button
            type="button"
            onClick={openAdd}
            className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-2 text-xs font-semibold text-white"
          >
            <Plus className="h-3.5 w-3.5" />
            {t("routing.addRule")}
          </button>
        </div>

        {rules.length === 0 ? (
          <p className="py-6 text-center text-xs text-[var(--text-muted)]">
            {t("routing.noRules")}
          </p>
        ) : (
          <div className="space-y-2">
            {rules.map((rule, idx) => (
              <div
                key={rule.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-4 py-3 text-xs"
              >
                <div className="flex items-center gap-3">
                  <input
                    type="checkbox"
                    aria-label={`Enable ${rule.name}`}
                    checked={rule.enabled}
                    onChange={() => void handleToggleRule(rule)}
                    {...({ switch: "" } as Record<string, string>)}
                  />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-[var(--text-primary)]">
                        {rule.name}
                      </span>
                      <span
                        className={`rounded-md px-2 py-0.5 text-[10px] font-bold uppercase ${
                          rule.outbound_tag === "direct"
                            ? "bg-emerald-500/15 text-[var(--status-success)]"
                            : rule.outbound_tag === "block"
                              ? "bg-red-500/15 text-[var(--status-danger)]"
                              : "bg-cyan-500/15 text-[var(--brand-primary)]"
                        }`}
                      >
                        {rule.outbound_tag}
                      </span>
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[var(--text-muted)]">
                      {[
                        rule.domains?.length ? `domain: ${rule.domains.join(", ")}` : "",
                        rule.ips?.length ? `ip: ${rule.ips.join(", ")}` : "",
                        rule.ports ? `port: ${rule.ports}` : "",
                        rule.network ? `net: ${rule.network}` : "",
                      ]
                        .filter(Boolean)
                        .join(" · ") || t("routing.matchAll")}
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    disabled={idx === 0}
                    onClick={() => void handleMove(idx, -1)}
                    aria-label="Move rule up"
                    className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-[var(--text-secondary)] disabled:opacity-35"
                  >
                    <ArrowUp className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    disabled={idx === rules.length - 1}
                    onClick={() => void handleMove(idx, 1)}
                    aria-label="Move rule down"
                    className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-[var(--text-secondary)] disabled:opacity-35"
                  >
                    <ArrowDown className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => openEdit(rule)}
                    aria-label={`Edit ${rule.name}`}
                    className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-[var(--text-secondary)]"
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await api.deleteRoutingRule(rule.id);
                      await loadData();
                    }}
                    aria-label={`Delete ${rule.name}`}
                    className="rounded-lg border border-red-500/20 bg-red-500/10 p-1.5 text-[var(--status-danger)]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editing ? t("routing.editRuleTitle") : t("routing.newRuleTitle")}
        subtitle={t("routing.ruleModalSubtitle")}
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
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("routing.outboundAction")}
              <select
                value={outboundTag}
                onChange={(e) => setOutboundTag(e.target.value)}
                className="c2ray-input mt-1"
              >
                <option value="direct">direct</option>
                <option value="proxy">proxy</option>
                <option value="block">block</option>
              </select>
            </label>
          </div>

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
                className="c2ray-input mt-1"
              >
                <option value="">{t("routing.anyNetwork")}</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium text-[var(--text-secondary)]"
            >
              {t("common.cancel")}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-5 py-2 text-xs font-semibold text-white disabled:opacity-60"
            >
              {saving ? t("common.saving") : t("routing.saveRuleBtn")}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
