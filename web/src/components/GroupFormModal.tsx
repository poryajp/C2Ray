import { useEffect, useState, type FormEvent } from "react";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type { Subscription } from "../lib/types";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

interface GroupFormModalProps {
  open: boolean;
  onClose: () => void;
  editing?: Subscription | null;
  onSaved: (subscription: Subscription) => Promise<void> | void;
}

/**
 * Shared modal for creating or editing a manual server group or remote subscription.
 */
export function GroupFormModal({
  open,
  onClose,
  editing = null,
  onSaved,
}: GroupFormModalProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();

  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [userAgent, setUserAgent] = useState("");
  const [filterRegex, setFilterRegex] = useState("");
  const [excludeRegex, setExcludeRegex] = useState("");
  const [intervalMin, setIntervalMin] = useState(0);
  const [useProxy, setUseProxy] = useState(false);
  const [fetchNow, setFetchNow] = useState(true);
  const [saving, setSaving] = useState(false);
  const [syncing, setSyncing] = useState(false);

  useEffect(() => {
    if (!open) return;
    if (editing) {
      setName(editing.name);
      setUrl(editing.url);
      setUserAgent(editing.user_agent);
      setFilterRegex(editing.filter_regex);
      setExcludeRegex(editing.exclude_regex);
      setIntervalMin(editing.update_interval_min);
      setUseProxy(editing.use_proxy);
      setFetchNow(false);
    } else {
      setName("");
      setUrl("");
      setUserAgent("");
      setFilterRegex("");
      setExcludeRegex("");
      setIntervalMin(0);
      setUseProxy(false);
      setFetchNow(true);
    }
    setSaving(false);
    setSyncing(false);
  }, [open, editing]);

  const trimmedUrl = url.trim();
  const hasUrl = trimmedUrl.length > 0;
  const hasExistingSubscriptionOpts = Boolean(
    editing &&
      (editing.filter_regex ||
        editing.exclude_regex ||
        editing.user_agent ||
        editing.update_interval_min > 0 ||
        editing.use_proxy),
  );
  const showSubscriptionOptions = hasUrl || hasExistingSubscriptionOpts;
  const defaultAdvancedOpen = Boolean(
    editing &&
      (editing.filter_regex ||
        editing.exclude_regex ||
        editing.user_agent ||
        editing.update_interval_min > 0),
  );

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) return;

    setSaving(true);
    try {
      const payload = {
        name: trimmedName,
        url: trimmedUrl,
        user_agent: trimmedUrl ? userAgent.trim() : "",
        filter_regex: trimmedUrl ? filterRegex.trim() : "",
        exclude_regex: trimmedUrl ? excludeRegex.trim() : "",
        update_interval_min: trimmedUrl ? Number(intervalMin) || 0 : 0,
        use_proxy: trimmedUrl ? useProxy : false,
      };

      let saved: Subscription;
      if (editing) {
        const res = await api.updateSubscription(editing.id, payload);
        saved = res.subscription;
        pushToast(t("subs.toastUpdated"), "success");
      } else {
        const res = await api.createSubscription(payload);
        saved = res.subscription;

        if (trimmedUrl && fetchNow) {
          setSyncing(true);
          try {
            const refreshed = await api.refreshSubscription(saved.id);
            saved = refreshed.subscription ?? saved;
            pushToast(
              t("subs.toastRefreshed", {
                name: saved.name,
                added: refreshed.added,
                updated: refreshed.updated,
                removed: refreshed.removed,
              }),
              "success",
            );
          } catch (err) {
            pushToast(
              t("subs.toastCreatedSyncFailed", {
                name: saved.name,
                error: (err as Error).message,
              }),
              "error",
            );
          }
        } else if (trimmedUrl) {
          pushToast(t("subs.toastCreated"), "success");
        } else {
          pushToast(t("subs.toastGroupCreated", { name: saved.name }), "success");
        }
      }

      onClose();
      await onSaved(saved);
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setSyncing(false);
      setSaving(false);
    }
  }

  const submitLabel = syncing
    ? t("subs.syncing")
    : saving
      ? t("common.saving")
      : editing
        ? t("subs.saveBtn")
        : hasUrl && fetchNow
          ? t("subs.createAndSyncBtn")
          : t("subs.createGroupBtn");

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={editing ? t("subs.editTitle") : t("subs.newGroupTitle")}
      subtitle={editing ? t("subs.modalSubtitle") : t("subs.newGroupSubtitle")}
    >
      {open && (
        <form onSubmit={handleSave} className="space-y-4">
          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("subs.groupName")}
            <input
              type="text"
              required
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("subs.groupPlaceholder")}
              className="c2ray-input mt-1"
            />
          </label>

          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("subs.urlOptional")}
            <input
              type="url"
              dir="ltr"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/sub/..."
              className="c2ray-input mt-1 font-mono text-xs"
            />
            <p className="mt-1 text-[11px] font-normal text-[var(--text-muted)]">
              {t("subs.urlOptionalHint")}
            </p>
          </label>

          {showSubscriptionOptions && (
            <div className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5">
              {!editing && hasUrl && (
                <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={fetchNow}
                    onChange={(e) => setFetchNow(e.target.checked)}
                  />
                  <span>{t("subs.fetchNow")}</span>
                </label>
              )}

              <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={useProxy}
                  onChange={(e) => setUseProxy(e.target.checked)}
                />
                <span>{t("subs.fetchViaProxy")}</span>
              </label>

              <details open={defaultAdvancedOpen} className="pt-1">
                <summary className="cursor-pointer select-none text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
                  {t("subs.advancedOptions")}
                </summary>
                <div className="mt-3 space-y-3">
                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("subs.includeRegex")}
                      <input
                        type="text"
                        dir="ltr"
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
                        dir="ltr"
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
                        dir="ltr"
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
                </div>
              </details>
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium text-[var(--text-secondary)]"
            >
              {t("common.cancel")}
            </button>
            <button
              type="submit"
              disabled={saving || !name.trim()}
              className="rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-5 py-2 text-xs font-semibold text-white disabled:opacity-60"
            >
              {submitLabel}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}
