import { Calendar, Edit3, Plus, RefreshCw, Rss, Trash2 } from "lucide-react";
import { motion } from "motion/react";
import { useState, type FormEvent } from "react";
import { Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type { Subscription } from "../lib/types";

interface SubscriptionsPageProps {
  subscriptions: Subscription[];
  onReload: () => Promise<void>;
}

function formatGiB(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 GB";
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function SubscriptionsPage({
  subscriptions,
  onReload,
}: SubscriptionsPageProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Subscription | null>(null);
  const [refreshingID, setRefreshingID] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);

  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [userAgent, setUserAgent] = useState("");
  const [filterRegex, setFilterRegex] = useState("");
  const [excludeRegex, setExcludeRegex] = useState("");
  const [intervalMin, setIntervalMin] = useState(0);
  const [useProxy, setUseProxy] = useState(false);

  function openCreate() {
    setEditing(null);
    setName("");
    setUrl("");
    setUserAgent("");
    setFilterRegex("");
    setExcludeRegex("");
    setIntervalMin(0);
    setUseProxy(false);
    setModalOpen(true);
  }

  function openEdit(sub: Subscription) {
    setEditing(sub);
    setName(sub.name);
    setUrl(sub.url);
    setUserAgent(sub.user_agent);
    setFilterRegex(sub.filter_regex);
    setExcludeRegex(sub.exclude_regex);
    setIntervalMin(sub.update_interval_min);
    setUseProxy(sub.use_proxy);
    setModalOpen(true);
  }

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const payload = {
        name: name.trim(),
        url: url.trim(),
        user_agent: userAgent.trim(),
        filter_regex: filterRegex.trim(),
        exclude_regex: excludeRegex.trim(),
        update_interval_min: Number(intervalMin) || 0,
        use_proxy: useProxy,
      };
      if (editing) {
        await api.updateSubscription(editing.id, payload);
        pushToast(t("subs.toastUpdated"), "success");
      } else {
        await api.createSubscription(payload);
        pushToast(t("subs.toastCreated"), "success");
      }
      setModalOpen(false);
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setSaving(false);
    }
  }

  async function handleRefresh(sub: Subscription) {
    setRefreshingID(sub.id);
    try {
      const res = await api.refreshSubscription(sub.id);
      pushToast(
        t("subs.toastRefreshed", {
          name: sub.name,
          added: res.added,
          updated: res.updated,
          removed: res.removed,
        }),
        "success",
      );
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setRefreshingID(null);
    }
  }

  async function handleDelete(sub: Subscription) {
    try {
      await api.deleteSubscription(sub.id);
      pushToast(t("subs.toastDeleted", { name: sub.name }), "info");
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
            {t("subs.title")}
          </h1>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            {t("subs.subtitle")}
          </p>
        </div>

        <motion.button
          type="button"
          whileHover={{ y: -1 }}
          whileTap={{ scale: 0.98 }}
          onClick={openCreate}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-white shadow-lg shadow-cyan-500/20"
        >
          <Plus className="h-4 w-4" />
          {t("subs.addBtn")}
        </motion.button>
      </div>

      {subscriptions.length === 0 ? (
        <div className="glass-surface flex flex-col items-center justify-center rounded-3xl p-12 text-center">
          <Rss className="h-10 w-10 text-[var(--brand-primary)] opacity-80" />
          <h2 className="mt-3 text-base font-semibold text-[var(--text-primary)]">
            {t("subs.emptyTitle")}
          </h2>
          <p className="mt-1 max-w-md text-xs text-[var(--text-secondary)]">
            {t("subs.emptyDesc")}
          </p>
          <button
            type="button"
            onClick={openCreate}
            className="mt-4 rounded-xl border border-cyan-500/35 bg-cyan-500/12 px-4 py-2 text-xs font-semibold text-[var(--brand-primary)]"
          >
            {t("subs.createFirst")}
          </button>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {subscriptions.map((sub, idx) => {
            const used = sub.upload_used + sub.download_used;
            const pct =
              sub.total_bytes > 0
                ? Math.min(100, Math.round((used / sub.total_bytes) * 100))
                : 0;
            const isRefreshing = refreshingID === sub.id;

            return (
              <motion.article
                key={sub.id}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 0.04 * idx }}
                className="glass-surface flex flex-col justify-between gap-4 rounded-3xl p-5"
              >
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <h2 className="truncate text-base font-bold text-[var(--text-primary)]">
                          {sub.name}
                        </h2>
                        <span className="tabular-nums rounded-lg bg-cyan-500/12 px-2 py-0.5 text-[11px] font-semibold text-[var(--brand-primary)]">
                          {t("subs.serverCount", { count: sub.profile_count })}
                        </span>
                      </div>
                      <p className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-muted)]">
                        {sub.url || t("subs.manualGroup")}
                      </p>
                    </div>
                  </div>

                  {sub.total_bytes > 0 && (
                    <div className="space-y-1.5 pt-1">
                      <div className="flex justify-between text-[11px] text-[var(--text-secondary)]">
                        <span>
                          {t("subs.used", {
                            used: formatGiB(used),
                            total: formatGiB(sub.total_bytes),
                          })}
                        </span>
                        <span className="tabular-nums font-semibold">{pct}%</span>
                      </div>
                      <div className="h-2 overflow-hidden rounded-full bg-[var(--bg-muted)]">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-indigo-500 transition-all"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  )}

                  <div className="flex flex-wrap gap-2 text-[11px] text-[var(--text-muted)]">
                    {sub.expire_at && (
                      <span className="inline-flex items-center gap-1 rounded-md bg-[var(--bg-muted)] px-2 py-0.5">
                        <Calendar className="h-3 w-3" />
                        {t("subs.expires", {
                          date: new Date(sub.expire_at).toLocaleDateString(),
                        })}
                      </span>
                    )}
                    {sub.last_updated_at && (
                      <span className="rounded-md bg-[var(--bg-muted)] px-2 py-0.5">
                        {t("subs.synced", {
                          date: new Date(sub.last_updated_at).toLocaleString(),
                        })}
                      </span>
                    )}
                    {sub.use_proxy && (
                      <span className="rounded-md bg-indigo-500/12 px-2 py-0.5 text-[var(--brand-secondary)]">
                        {t("subs.viaProxy")}
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex items-center justify-end gap-2 border-t border-[var(--border-subtle)] pt-3">
                  <button
                    type="button"
                    disabled={!sub.url || isRefreshing}
                    onClick={() => void handleRefresh(sub)}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500/12 px-3 py-1.5 text-xs font-semibold text-[var(--brand-primary)] hover:bg-cyan-500/20 disabled:opacity-45"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${isRefreshing ? "animate-spin" : ""}`}
                    />
                    {isRefreshing ? t("subs.syncing") : t("subs.update")}
                  </button>
                  <button
                    type="button"
                    onClick={() => openEdit(sub)}
                    className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                    {t("common.edit")}
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDelete(sub)}
                    className="inline-flex items-center gap-1 rounded-xl border border-red-500/25 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-[var(--status-danger)] hover:bg-red-500/20"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {t("common.delete")}
                  </button>
                </div>
              </motion.article>
            );
          })}
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editing ? t("subs.editTitle") : t("subs.newTitle")}
        subtitle={t("subs.modalSubtitle")}
      >
        <form onSubmit={handleSave} className="space-y-4">
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("subs.groupName")}
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("subs.groupPlaceholder")}
              className="c2ray-input mt-1"
            />
          </label>

          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("subs.url")}
            <input
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/sub/..."
              className="c2ray-input mt-1"
            />
          </label>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("subs.includeRegex")}
              <input
                type="text"
                value={filterRegex}
                onChange={(e) => setFilterRegex(e.target.value)}
                placeholder="e.g. DE|NL|FI"
                className="c2ray-input mt-1"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("subs.excludeRegex")}
              <input
                type="text"
                value={excludeRegex}
                onChange={(e) => setExcludeRegex(e.target.value)}
                placeholder="e.g. Expire|Traffic"
                className="c2ray-input mt-1"
              />
            </label>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("subs.userAgent")}
              <input
                type="text"
                value={userAgent}
                onChange={(e) => setUserAgent(e.target.value)}
                placeholder="v2rayN/7.0 c2ray/0.1"
                className="c2ray-input mt-1"
              />
            </label>
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("subs.autoUpdate")}
              <input
                type="number"
                min={0}
                value={intervalMin}
                onChange={(e) => setIntervalMin(Number(e.target.value))}
                className="c2ray-input mt-1"
              />
            </label>
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={useProxy}
              onChange={(e) => setUseProxy(e.target.checked)}
            />
            <span>{t("subs.fetchViaProxy")}</span>
          </label>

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
              {saving ? t("common.saving") : t("subs.saveBtn")}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
