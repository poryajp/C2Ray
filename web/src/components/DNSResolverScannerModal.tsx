import {
  ArrowDownToLine,
  CheckCircle2,
  Database,
  FileUp,
  Play,
  Radar,
  Sparkles,
  Square,
  Trash2,
  Wand2,
} from "lucide-react";
import { useEffect, useState, type ChangeEvent } from "react";
import * as api from "../lib/api";
import { useI18n } from "../lib/i18n";
import type {
  DNSResolverProfile,
  DNSTunnelAutoTune,
  DNSTunnelScanEvent,
  DNSTunnelScanResultItem,
  KevinNetStatus,
  Profile,
} from "../lib/types";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

interface DNSResolverScannerModalProps {
  open: boolean;
  onClose: () => void;
  profiles: Profile[];
  scanEvent: DNSTunnelScanEvent | null;
  initialTab?: "pools" | "scanner";
  initialTargetProfileId?: number;
  onReload: () => Promise<void>;
}

export function DNSResolverScannerModal({
  open,
  onClose,
  profiles,
  scanEvent,
  initialTab = "scanner",
  initialTargetProfileId,
  onReload,
}: DNSResolverScannerModalProps) {
  const { t } = useI18n();
  const { pushToast } = useToast();
  const [tab, setTab] = useState<"pools" | "scanner">(initialTab);

  // Resolver Pools state
  const [pools, setPools] = useState<DNSResolverProfile[]>([]);
  const [kevinnet, setKevinnet] = useState<KevinNetStatus | null>(null);
  const [loadingPools, setLoadingPools] = useState(false);
  const [updatingKN, setUpdatingKN] = useState(false);
  const [knUseProxy, setKnUseProxy] = useState(false);

  const [poolName, setPoolName] = useState("");
  const [poolDesc, setPoolDesc] = useState("");
  const [poolRawText, setPoolRawText] = useState("");
  const [savingPool, setSavingPool] = useState(false);

  // Scanner state
  const dnsProfiles = profiles.filter(
    (p) => !p.is_custom && (p.protocol === "dnstunnel" || p.protocol === "dns-tunnel"),
  );
  const [scanMode, setScanMode] = useState<"quick" | "verify">("quick");
  const [targetProfID, setTargetProfID] = useState<string>("");
  const [sourceType, setSourceType] = useState<"kevinnet" | "pool" | "custom">("kevinnet");
  const [sourcePoolID, setSourcePoolID] = useState<string>("");
  const [customScanText, setCustomScanText] = useState("");
  const [transport, setTransport] = useState<"udp" | "tcp" | "auto">("udp");
  const [concurrency, setConcurrency] = useState(32);
  const [timeoutMs, setTimeoutMs] = useState(2000);
  const [scanning, setScanning] = useState(false);
  const [liveResults, setLiveResults] = useState<DNSTunnelScanResultItem[]>([]);
  const [autoTune, setAutoTune] = useState<DNSTunnelAutoTune | null>(null);
  const [saveScanName, setSaveScanName] = useState("");

  async function loadPools() {
    setLoadingPools(true);
    try {
      const res = await api.listDNSResolverProfiles();
      setPools(res.profiles || []);
      setKevinnet(res.kevinnet || null);
      if (!sourcePoolID && res.profiles?.length) {
        setSourcePoolID(String(res.profiles[0].id));
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setLoadingPools(false);
    }
  }

  useEffect(() => {
    if (!open) return;
    setTab(initialTab);
    if (initialTargetProfileId) {
      setTargetProfID(String(initialTargetProfileId));
    } else if (!targetProfID && dnsProfiles.length > 0) {
      setTargetProfID(String(dnsProfiles[0].id));
    }
    void loadPools();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, initialTab, initialTargetProfileId]);

  useEffect(() => {
    if (!scanEvent) return;
    setScanning(Boolean(scanEvent.running));
    if (scanEvent.item) {
      setLiveResults((prev) => {
        if (prev.some((x) => x.resolver === scanEvent.item?.resolver && x.transport === scanEvent.item?.transport)) {
          return prev;
        }
        return [...prev, scanEvent.item as DNSTunnelScanResultItem].sort((a, b) => a.rtt_ms - b.rtt_ms);
      });
    }
    if (scanEvent.done && scanEvent.results) {
      setLiveResults(scanEvent.results);
      setAutoTune(scanEvent.auto_tune || null);
    }
  }, [scanEvent]);

  async function handleUpdateKevinNet() {
    setUpdatingKN(true);
    try {
      const res = await api.updateKevinNetDataset({ use_proxy: knUseProxy });
      setKevinnet(res.kevinnet);
      pushToast(t("dnsPools.kevinnetUpdated", { count: res.kevinnet.count }), "success");
      await loadPools();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setUpdatingKN(false);
    }
  }

  async function handleCreatePool() {
    if (!poolName.trim() || !poolRawText.trim()) return;
    setSavingPool(true);
    try {
      const res = await api.createDNSResolverProfile({
        name: poolName.trim(),
        description: poolDesc.trim(),
        source: "manual",
        raw_text: poolRawText,
      });
      pushToast(
        t("dnsPools.poolSaved", { name: res.profile.name, count: res.profile.resolver_count }),
        "success",
      );
      setPoolName("");
      setPoolDesc("");
      setPoolRawText("");
      await loadPools();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setSavingPool(false);
    }
  }

  async function handleDeletePool(id: number) {
    try {
      await api.deleteDNSResolverProfile(id);
      await loadPools();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  function handleUploadPoolFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setPoolRawText(reader.result);
      }
    };
    reader.readAsText(file);
  }

  async function handleStartScan() {
    if (scanMode === "verify" && !targetProfID) {
      pushToast(t("dnsScanner.selectProfileFirst"), "error");
      return;
    }
    setScanning(true);
    setLiveResults([]);
    setAutoTune(null);
    try {
      const res = await api.scanDNSTunnelResolvers({
        mode: scanMode,
        profile_id: targetProfID ? Number(targetProfID) : undefined,
        use_kevinnet: sourceType === "kevinnet",
        resolver_profile_id: sourceType === "pool" && sourcePoolID ? Number(sourcePoolID) : undefined,
        raw_text: sourceType === "custom" ? customScanText : undefined,
        transport,
        concurrency,
        timeout_ms: timeoutMs,
        max_results: 50,
        pre_filter: true,
      });
      setLiveResults(res.results || []);
      setAutoTune(res.auto_tune || null);
      pushToast(t("dnsScanner.completed", { valid: res.valid, tested: res.tested }), "success");
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setScanning(false);
    }
  }

  async function handleCancelScan() {
    try {
      await api.cancelDNSTunnelScan();
    } catch {
      // ignore
    }
  }

  async function handleSaveResultsAsPool() {
    const name = saveScanName.trim() || `Scan ${new Date().toLocaleTimeString()}`;
    const list = liveResults.map((r) => r.resolver);
    if (list.length === 0) return;
    try {
      const res = await api.createDNSResolverProfile({
        name,
        source: "scan",
        resolvers: list,
      });
      pushToast(
        t("dnsPools.poolSaved", { name: res.profile.name, count: res.profile.resolver_count }),
        "success",
      );
      setSaveScanName("");
      await loadPools();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleApplyResultsToProfile() {
    const prof = dnsProfiles.find((p) => String(p.id) === targetProfID);
    if (!prof || liveResults.length === 0) return;
    const list = liveResults.map((r) => r.resolver);
    try {
      await api.updateProfile(prof.id, {
        ...prof,
        settings: {
          ...prof.settings,
          dnstunnel: {
            ...(prof.settings.dnstunnel || { engine: "cottendns" }),
            resolvers: list,
          },
        },
      });
      pushToast(t("dnsScanner.appliedToProfile", { name: prof.remark }), "success");
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleApplyAutoTune() {
    const prof = dnsProfiles.find((p) => String(p.id) === targetProfID);
    if (!prof || !autoTune) return;
    const dt = prof.settings.dnstunnel || { engine: "cottendns" };
    const nextDT = { ...dt };
    if (dt.engine === "soar") {
      nextDT.soar = {
        ...(dt.soar || {}),
        preset: autoTune.suggested_preset,
        transport: autoTune.suggested_transport,
        max_inflight: autoTune.suggested_max_inflight,
        max_qname: autoTune.suggested_max_qname,
      };
    } else if (dt.engine === "cottendns") {
      nextDT.cotten = {
        ...(dt.cotten || {}),
        config_preset: autoTune.suggested_preset,
        transport_mode: autoTune.suggested_transport,
      };
      if (dt.cotten?.tunnel_mode === "cottenmax") {
        nextDT.cotten_max = {
          ...(dt.cotten_max || {}),
          max_inflight: autoTune.suggested_max_inflight,
          fec_download_enabled: autoTune.suggested_fec,
        };
      }
    }
    try {
      await api.updateProfile(prof.id, {
        ...prof,
        settings: { ...prof.settings, dnstunnel: nextDT },
      });
      pushToast(t("dnsScanner.autoTuneApplied", { name: prof.remark }), "success");
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t("dnsScanner.modalTitle")}
      subtitle={t("dnsScanner.modalSubtitle")}
      maxWidthClass="max-w-3xl"
    >
      <div className="space-y-4">
        <div className="flex gap-2 border-b border-[var(--border-subtle)] pb-2">
          <button
            type="button"
            onClick={() => setTab("scanner")}
            className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold transition-colors ${
              tab === "scanner"
                ? "bg-sky-500/18 text-sky-700 dark:text-sky-300"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <Radar className="h-3.5 w-3.5" />
            {t("dnsScanner.tabScanner")}
          </button>
          <button
            type="button"
            onClick={() => setTab("pools")}
            className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold transition-colors ${
              tab === "pools"
                ? "bg-sky-500/18 text-sky-700 dark:text-sky-300"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <Database className="h-3.5 w-3.5" />
            {t("dnsPools.tabPools")}
          </button>
        </div>

        {tab === "pools" && (
          <div className="space-y-4">
            {/* KevinNet Dataset Banner */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-sky-500/25 bg-sky-500/8 p-3.5">
              <div className="space-y-0.5">
                <p className="text-xs font-semibold text-[var(--text-primary)]">
                  KevinNet DNS Dataset (MIT)
                </p>
                <p className="text-[11px] text-[var(--text-muted)]">
                  {kevinnet?.exists
                    ? t("dnsPools.kevinnetStatus", { count: kevinnet.count })
                    : t("dnsPools.kevinnetMissing")}
                </p>
              </div>
              <div className="flex items-center gap-3">
                <label className="flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={knUseProxy}
                    onChange={(e) => setKnUseProxy(e.target.checked)}
                    className="h-3.5 w-3.5 rounded accent-sky-400"
                  />
                  <span>{t("subs.viaProxy")}</span>
                </label>
                <button
                  type="button"
                  disabled={updatingKN}
                  onClick={() => void handleUpdateKevinNet()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-cyan-500 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-60"
                >
                  <ArrowDownToLine className="h-3.5 w-3.5" />
                  {updatingKN ? t("core.installing") : t("dnsPools.updateKevinnet")}
                </button>
              </div>
            </div>

            {/* Existing Pools */}
            <div className="space-y-2">
              <h4 className="text-xs font-semibold text-[var(--text-secondary)]">
                {t("dnsPools.savedPools")} ({pools.length})
              </h4>
              {loadingPools ? (
                <p className="text-xs text-[var(--text-muted)]">...</p>
              ) : pools.length === 0 ? (
                <p className="rounded-xl border border-dashed border-[var(--border-subtle)] p-3 text-xs text-[var(--text-muted)]">
                  {t("dnsPools.emptyPools")}
                </p>
              ) : (
                <div className="grid gap-2 sm:grid-cols-2">
                  {pools.map((pool) => (
                    <div
                      key={pool.id}
                      className="flex items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-2.5"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-xs font-semibold text-[var(--text-primary)]">
                          {pool.name}
                        </p>
                        <p className="text-[11px] text-[var(--text-muted)]">
                          {pool.source} · {pool.resolver_count} {t("dnsPools.resolversUnit")}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleDeletePool(pool.id)}
                        className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-red-500/15 hover:text-[var(--status-danger)]"
                        title={t("common.delete")}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Create Pool Form */}
            <div className="space-y-2.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-[var(--text-primary)]">
                  {t("dnsPools.createPoolTitle")}
                </h4>
                <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11px] text-[var(--text-secondary)]">
                  <FileUp className="h-3.5 w-3.5" />
                  <span>{t("dnsPools.importTxt")}</span>
                  <input
                    type="file"
                    accept=".txt,.list"
                    onChange={handleUploadPoolFile}
                    className="sr-only"
                  />
                </label>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <input
                  type="text"
                  value={poolName}
                  onChange={(e) => setPoolName(e.target.value)}
                  placeholder={t("dnsPools.poolNamePlaceholder")}
                  className="c2ray-input text-xs"
                />
                <input
                  type="text"
                  value={poolDesc}
                  onChange={(e) => setPoolDesc(e.target.value)}
                  placeholder={t("dnsPools.poolDescPlaceholder")}
                  className="c2ray-input text-xs"
                />
              </div>
              <textarea
                rows={4}
                value={poolRawText}
                onChange={(e) => setPoolRawText(e.target.value)}
                placeholder={"1.1.1.1\n192.0.2.0/29\n[2606:4700:4700::1111]:53"}
                className="c2ray-input font-mono text-xs"
              />
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={savingPool || !poolName.trim() || !poolRawText.trim()}
                  onClick={() => void handleCreatePool()}
                  className="rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 py-1.5 text-xs font-semibold text-white disabled:opacity-50"
                >
                  {savingPool ? t("common.saving") : t("dnsPools.savePoolBtn")}
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === "scanner" && (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("dnsScanner.modeLabel")}
                <select
                  value={scanMode}
                  onChange={(e) => setScanMode(e.target.value as "quick" | "verify")}
                  className="c2ray-input mt-1"
                >
                  <option value="quick">{t("dnsScanner.modeQuick")}</option>
                  <option value="verify">{t("dnsScanner.modeVerify")}</option>
                </select>
              </label>

              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("dnsScanner.targetProfile")}
                <select
                  value={targetProfID}
                  onChange={(e) => setTargetProfID(e.target.value)}
                  className="c2ray-input mt-1"
                >
                  <option value="">—</option>
                  {dnsProfiles.map((p) => (
                    <option key={p.id} value={String(p.id)}>
                      {p.remark} ({p.settings.dnstunnel?.engine || "dnstunnel"})
                    </option>
                  ))}
                </select>
              </label>

              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("dnsScanner.sourceLabel")}
                <select
                  value={sourceType}
                  onChange={(e) =>
                    setSourceType(e.target.value as "kevinnet" | "pool" | "custom")
                  }
                  className="c2ray-input mt-1"
                >
                  <option value="kevinnet">
                    KevinNet Dataset ({kevinnet?.count ?? 0})
                  </option>
                  <option value="pool">{t("dnsScanner.sourcePool")}</option>
                  <option value="custom">{t("dnsScanner.sourceCustom")}</option>
                </select>
              </label>

              {sourceType === "pool" && (
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("dnsScanner.choosePool")}
                  <select
                    value={sourcePoolID}
                    onChange={(e) => setSourcePoolID(e.target.value)}
                    className="c2ray-input mt-1"
                  >
                    {pools.map((pool) => (
                      <option key={pool.id} value={String(pool.id)}>
                        {pool.name} ({pool.resolver_count})
                      </option>
                    ))}
                  </select>
                </label>
              )}

              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                {t("dnstunnel.transportMode")}
                <select
                  value={transport}
                  onChange={(e) => setTransport(e.target.value as "udp" | "tcp" | "auto")}
                  className="c2ray-input mt-1"
                >
                  <option value="udp">UDP</option>
                  <option value="tcp">TCP</option>
                  <option value="auto">Auto (UDP → TCP)</option>
                </select>
              </label>

              <div className="grid grid-cols-2 gap-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("dnsScanner.concurrency")}
                  <input
                    type="number"
                    min={1}
                    max={128}
                    value={concurrency}
                    onChange={(e) => setConcurrency(Number(e.target.value))}
                    className="c2ray-input mt-1"
                  />
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("dnsScanner.timeoutMs")}
                  <input
                    type="number"
                    min={500}
                    max={15000}
                    step={250}
                    value={timeoutMs}
                    onChange={(e) => setTimeoutMs(Number(e.target.value))}
                    className="c2ray-input mt-1"
                  />
                </label>
              </div>
            </div>

            {sourceType === "custom" && (
              <textarea
                rows={3}
                value={customScanText}
                onChange={(e) => setCustomScanText(e.target.value)}
                placeholder={"1.1.1.1\n8.8.8.8\n192.0.2.0/29"}
                className="c2ray-input font-mono text-xs"
              />
            )}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={scanning}
                  onClick={() => void handleStartScan()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-cyan-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
                >
                  <Play className="h-3.5 w-3.5" />
                  {scanning ? t("dnsScanner.scanning") : t("dnsScanner.startScan")}
                </button>
                {scanning && (
                  <button
                    type="button"
                    onClick={() => void handleCancelScan()}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-red-500/35 bg-red-500/12 px-3 py-2 text-xs font-semibold text-[var(--status-danger)]"
                  >
                    <Square className="h-3.5 w-3.5" />
                    {t("common.cancel")}
                  </button>
                )}
              </div>

              {scanEvent && (
                <div className="text-xs tabular-nums text-[var(--text-secondary)]">
                  {scanEvent.tested}/{scanEvent.total} ·{" "}
                  <span className="font-semibold text-[var(--status-success)]">
                    {scanEvent.valid} {t("dnsScanner.validLabel")}
                  </span>
                </div>
              )}
            </div>

            {autoTune && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1.5 font-semibold text-[var(--status-success)]">
                    <Sparkles className="h-3.5 w-3.5" />
                    <span>{t("dnsScanner.autoTuneTitle")}</span>
                  </div>
                  <p className="text-[var(--text-primary)]">{autoTune.summary}</p>
                </div>
                {targetProfID && (
                  <button
                    type="button"
                    onClick={() => void handleApplyAutoTune()}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500/20 px-3 py-1.5 font-semibold text-emerald-700 hover:bg-emerald-500/30 dark:text-emerald-300"
                  >
                    <Wand2 className="h-3.5 w-3.5" />
                    {t("dnsScanner.applyAutoTune")}
                  </button>
                )}
              </div>
            )}

            {liveResults.length > 0 && (
              <div className="space-y-2.5">
                <div className="custom-scroll max-h-56 overflow-auto rounded-xl border border-[var(--border-subtle)]">
                  <table className="w-full text-left text-xs">
                    <thead className="sticky top-0 bg-[var(--bg-surface)] text-[11px] text-[var(--text-muted)]">
                      <tr>
                        <th className="px-3 py-2">{t("dnsScanner.colResolver")}</th>
                        <th className="px-3 py-2">{t("dnstunnel.transportMode")}</th>
                        <th className="px-3 py-2">RTT</th>
                        <th className="px-3 py-2">{t("dnsScanner.colStatus")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)]">
                      {liveResults.map((item) => (
                        <tr key={`${item.resolver}-${item.transport}`}>
                          <td className="px-3 py-1.5 font-mono">{item.resolver}</td>
                          <td className="px-3 py-1.5 uppercase">{item.transport}</td>
                          <td className="px-3 py-1.5 tabular-nums">{item.rtt_ms} ms</td>
                          <td className="px-3 py-1.5">
                            {item.verified ? (
                              <span className="inline-flex items-center gap-1 text-[var(--status-success)]">
                                <CheckCircle2 className="h-3 w-3" /> tunnel
                              </span>
                            ) : (
                              <span className="text-sky-700 dark:text-sky-400">dns</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={saveScanName}
                      onChange={(e) => setSaveScanName(e.target.value)}
                      placeholder={t("dnsPools.poolNamePlaceholder")}
                      className="c2ray-input w-44 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => void handleSaveResultsAsPool()}
                      className="rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)]"
                    >
                      {t("dnsScanner.saveAsPool")}
                    </button>
                  </div>
                  {targetProfID && (
                    <button
                      type="button"
                      onClick={() => void handleApplyResultsToProfile()}
                      className="rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-white"
                    >
                      {t("dnsScanner.applyToProfile")}
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
