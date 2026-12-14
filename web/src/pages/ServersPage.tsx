import { useVirtualizer } from "@tanstack/react-virtual";
import jsQR from "jsqr";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ClipboardPaste,
  Copy,
  CopyPlus,
  Edit3,
  Filter,
  Gauge,
  Globe,
  ImagePlus,
  Keyboard,
  Layers,
  Loader2,
  MoreHorizontal,
  Play,
  Plus,
  QrCode,
  Search,
  Sparkles,
  Square,
  Trash2,
  Wrench,
  X,
  XCircle,
  Zap,
} from "lucide-react";
import { motion } from "motion/react";
import { QRCodeSVG } from "qrcode.react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import { CoreIcon } from "../components/CoreIcons";
import { CountryFlag, FlagText } from "../components/FlagText";
import { GroupFormModal } from "../components/GroupFormModal";
import { Modal } from "../components/Modal";
import { ProfileEditorModal } from "../components/ProfileEditorModal";
import { useToast } from "../components/Toast";
import * as api from "../lib/api";
import { CORE_THEME, getProfileCoreId } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type {
  AetherScanEvent,
  AetherStatus,
  BalancerGroup,
  CoreStatus,
  DNSTunnelStatus,
  ExitIPResult,
  FirefoxVPNPingStreamEvent,
  FirefoxVPNRelayStreamEvent,
  FirefoxVPNStatus,
  HysteriaStatus,
  Profile,
  PsiphonStatus,
  SNISpoofScanEvent,
  Subscription,
  TestJobStatus,
  TestMode,
} from "../lib/types";

interface ServersPageProps {
  profiles: Profile[];
  subscriptions: Subscription[];
  coreStatus: CoreStatus | null;
  hostOS?: string;
  aetherStatus: AetherStatus | null;
  psiphonStatus: PsiphonStatus | null;
  hysteriaStatus: HysteriaStatus | null;
  dnstunnelStatus: DNSTunnelStatus | null;
  aetherScanEvent: AetherScanEvent | null;
  sniSpoofScanEvent?: SNISpoofScanEvent | null;
  firefoxvpnStatus: FirefoxVPNStatus | null;
  firefoxvpnPingEvent: FirefoxVPNPingStreamEvent | null;
  firefoxvpnRelayEvent: FirefoxVPNRelayStreamEvent | null;
  testJob: TestJobStatus | null;
  singleTestingKeys: Record<string, boolean>;
  liveSpeedMap: Record<number, number>;
  dnsPoolsVersion: number;
  onOpenDNSScanner: (opts?: { tab?: "pools" | "scanner"; targetProfileId?: number }) => void;
  onReload: () => Promise<void>;
  onRefreshCore: () => void;
  onTestJobStarted: (status: TestJobStatus, targetIDs?: number[]) => void;
  onSingleTestStarted: (profileId: number, mode: TestMode) => void;
  onSingleTestFailed: (profileId: number, mode: TestMode) => void;
}

type SortKey = "order" | "remark" | "protocol" | "tcping" | "delay" | "speed";

export function ServersPage({
  profiles,
  subscriptions,
  coreStatus,
  hostOS,
  aetherStatus,
  psiphonStatus,
  hysteriaStatus,
  dnstunnelStatus,
  aetherScanEvent,
  sniSpoofScanEvent,
  firefoxvpnStatus,
  firefoxvpnPingEvent,
  firefoxvpnRelayEvent,
  testJob,
  singleTestingKeys,
  liveSpeedMap,
  dnsPoolsVersion,
  onOpenDNSScanner,
  onReload,
  onRefreshCore,
  onTestJobStarted,
  onSingleTestStarted,
  onSingleTestFailed,
}: ServersPageProps) {
  const { pushToast } = useToast();
  const { locale, t } = useI18n();
  const [group, setGroup] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<SortKey>("order");
  const [selectedIDs, setSelectedIDs] = useState<Set<number>>(new Set());
  const [exitIP, setExitIP] = useState<ExitIPResult | null>(null);
  const [checkingIP, setCheckingIP] = useState(false);

  // Modals
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importGroup, setImportGroup] = useState<string>("default");
  const [importHyCore, setImportHyCore] = useState<string>("");
  const [importing, setImporting] = useState(false);
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  const [shareModal, setShareModal] = useState<{
    remark: string;
    link: string;
  } | null>(null);

  const [balancerOpen, setBalancerOpen] = useState(false);
  const [balancers, setBalancers] = useState<BalancerGroup[]>([]);
  const [activeBalID, setActiveBalID] = useState<number>(0);
  const [balName, setBalName] = useState("");
  const [balStrategy, setBalStrategy] = useState("leastPing");
  const [balMembers, setBalMembers] = useState<Set<number>>(new Set());
  const [balFallback, setBalFallback] = useState<string>("");

  const [editOpen, setEditOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);
  const [cancellingTest, setCancellingTest] = useState(false);
  const [toolsMenuOpen, setToolsMenuOpen] = useState(false);
  const toolsMenuRef = useRef<HTMLDivElement>(null);
  const [openRowMenu, setOpenRowMenu] = useState<{
    profile: Profile;
    index: number;
    top: number;
    right: number;
    openUp: boolean;
  } | null>(null);
  const rowMenuRef = useRef<HTMLDivElement>(null);
  const [tableScrollEl, setTableScrollEl] = useState<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!openRowMenu || !tableScrollEl) return;
    const onScroll = () => setOpenRowMenu(null);
    tableScrollEl.addEventListener("scroll", onScroll, { passive: true });
    return () => tableScrollEl.removeEventListener("scroll", onScroll);
  }, [openRowMenu, tableScrollEl]);

  useEffect(() => {
    if (!toolsMenuOpen && !openRowMenu) return;
    const onMouseDown = (e: MouseEvent) => {
      if (toolsMenuOpen && !toolsMenuRef.current?.contains(e.target as Node)) {
        setToolsMenuOpen(false);
      }
      if (openRowMenu && !rowMenuRef.current?.contains(e.target as Node)) {
        setOpenRowMenu(null);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setToolsMenuOpen(false);
        setOpenRowMenu(null);
      }
    };
    document.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [toolsMenuOpen, openRowMenu]);

  const [isStacked, setIsStacked] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.innerWidth < 680 : false,
  );
  const isStackedRef = useRef(isStacked);
  isStackedRef.current = isStacked;
  const searchInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!tableScrollEl) return;
    const update = () => {
      const width = tableScrollEl.clientWidth;
      if (width > 0) {
        setIsStacked(width < 680);
      }
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(tableScrollEl);
    return () => ro.disconnect();
  }, [tableScrollEl]);

  useEffect(() => {
    if (!balancerOpen) return;
    void api
      .listBalancers()
      .then((res) => {
        setBalancers(res.balancers || []);
        setActiveBalID(res.active_balancer_id || 0);
      })
      .catch((err) => pushToast((err as Error).message, "error"));
  }, [balancerOpen, pushToast]);

  const activeSub = useMemo(() => {
    const id = Number(group);
    if (!Number.isFinite(id)) return null;
    return subscriptions.find((s) => s.id === id) ?? null;
  }, [group, subscriptions]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = profiles.filter((p) => {
      if (group === "default" && p.subscription_id != null) return false;
      if (
        group !== "all" &&
        group !== "default" &&
        String(p.subscription_id ?? "") !== group
      ) {
        return false;
      }
      if (q) {
        const hay = `${p.remark} ${p.address} ${p.protocol} ${p.network}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sorted = [...list];
    sorted.sort((a, b) => {
      switch (sortBy) {
        case "remark":
          return a.remark.localeCompare(b.remark);
        case "protocol":
          return a.protocol.localeCompare(b.protocol);
        case "tcping": {
          const av = a.test_result?.tcping_ms;
          const bv = b.test_result?.tcping_ms;
          return (av != null && av > 0 ? av : 999999) - (bv != null && bv > 0 ? bv : 999999);
        }
        case "delay": {
          const av = a.test_result?.delay_ms;
          const bv = b.test_result?.delay_ms;
          return (av != null && av > 0 ? av : 999999) - (bv != null && bv > 0 ? bv : 999999);
        }
        case "speed": {
          const av = a.test_result?.speed_mbps;
          const bv = b.test_result?.speed_mbps;
          return (bv != null && bv >= 0 ? bv : -999) - (av != null && av >= 0 ? av : -999);
        }
        default:
          return a.sort_order - b.sort_order || a.id - b.id;
      }
    });
    return sorted;
  }, [profiles, group, search, sortBy]);

  // Keyboard shortcuts (ignored inside text fields and open dialogs)
  const canRunDelayOrSpeed = Boolean(
    coreStatus?.installed ||
      aetherStatus?.installed ||
      psiphonStatus?.installed ||
      hysteriaStatus?.installed,
  );
  const shortcutStateRef = useRef({
    filtered,
    selectedIDs,
    coreInstalled: canRunDelayOrSpeed,
    testRunning: Boolean(testJob?.running),
    anyModalOpen: false,
  });
  shortcutStateRef.current = {
    filtered,
    selectedIDs,
    coreInstalled: canRunDelayOrSpeed,
    testRunning: Boolean(testJob?.running),
    anyModalOpen: importOpen || editOpen || shareModal != null || balancerOpen || shortcutsOpen || groupModalOpen,
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);
      if (inInput || shortcutStateRef.current.anyModalOpen) return;

      if (e.key === "/") {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.key === "Escape") {
        setSelectedIDs(new Set());
      } else if (e.key === "?") {
        e.preventDefault();
        setShortcutsOpen(true);
      } else if (e.key.toLowerCase() === "t" && !e.ctrlKey && !e.metaKey) {
        if (!shortcutStateRef.current.testRunning) {
          void handleRunTest("tcping");
        }
      } else if (e.key.toLowerCase() === "r" && !e.ctrlKey && !e.metaKey) {
        if (!shortcutStateRef.current.testRunning && shortcutStateRef.current.coreInstalled) {
          void handleRunTest("delay");
        }
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v") {
        e.preventDefault();
        setImportOpen(true);
        void handlePasteClipboard();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const gapSize = isStacked ? 10 : 0;

  const getItemKey = useCallback(
    (index: number) => `${isStacked ? "m" : "d"}-${filtered[index]?.id ?? index}`,
    [filtered, isStacked],
  );

  const estimateSize = useCallback(
    () => (isStacked ? 356 : 56),
    [isStacked],
  );

  const measureRow = useCallback(
    (el: Element, entry: ResizeObserverEntry | undefined) => {
      const borderBox = entry?.borderBoxSize?.[0]?.blockSize;
      if (borderBox && borderBox > 0) {
        return Math.round(borderBox);
      }
      const rectHeight = Math.round(el.getBoundingClientRect().height);
      return rectHeight > 0 ? rectHeight : isStackedRef.current ? 356 : 56;
    },
    [],
  );

  const rowVirtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => tableScrollEl,
    getItemKey,
    estimateSize,
    measureElement: measureRow,
    gap: gapSize,
    overscan: isStacked ? 4 : 8,
    initialRect: { width: isStacked ? 360 : 900, height: 480 },
  });

  const virtualItems = rowVirtualizer.getVirtualItems();
  const paddingTop = virtualItems.length > 0 ? virtualItems[0].start : 0;
  const lastVirtualItem =
    virtualItems.length > 0 ? virtualItems[virtualItems.length - 1] : null;
  const trailingGap =
    lastVirtualItem && lastVirtualItem.index < filtered.length - 1 ? gapSize : 0;
  const paddingBottom = lastVirtualItem
    ? Math.max(0, rowVirtualizer.getTotalSize() - lastVirtualItem.end - trailingGap)
    : 0;

  function toggleRow(id: number) {
    setSelectedIDs((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAllVisible() {
    if (selectedIDs.size === filtered.length && filtered.length > 0) {
      setSelectedIDs(new Set());
    } else {
      setSelectedIDs(new Set(filtered.map((p) => p.id)));
    }
  }

  async function handleRunTest(mode: TestMode) {
    const st = shortcutStateRef.current;
    const targetIDs =
      st.selectedIDs.size > 0
        ? Array.from(st.selectedIDs)
        : st.filtered.map((p) => p.id);
    if (targetIDs.length === 0) {
      pushToast(t("servers.toastNoServers"), "info");
      return;
    }
    try {
      const res = await api.runTests(mode, targetIDs);
      onTestJobStarted(
        {
          running: true,
          job_id: res.job_id,
          mode: res.mode,
          completed: 0,
          total: res.total,
        },
        targetIDs,
      );
      pushToast(
        t("servers.toastStartedTest", { mode, total: res.total }),
        "info",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleRunSingleTest(mode: TestMode, profile: Profile) {
    const key = `${profile.id}:${mode}`;
    if (singleTestingKeys[key]) {
      return;
    }
    if (mode === "delay" || mode === "speed") {
      const coreId = getProfileCoreId(profile);
      if (coreId === "aether" && !aetherStatus?.installed) {
        pushToast(t("servers.toastInstallAether"), "error");
        return;
      }
      if (coreId === "psiphon" && !psiphonStatus?.installed) {
        pushToast(t("psi.notInstalledHint"), "error");
        return;
      }
      if (coreId === "hysteria" && !hysteriaStatus?.installed) {
        pushToast(t("hy.binaryNotInstalled"), "error");
        return;
      }
      if (coreId === "firefoxvpn" && !firefoxvpnStatus?.installed) {
        pushToast(t("firefoxvpn.notInstalledHint"), "error");
        return;
      }
      if (coreId === "xray" && !coreStatus?.installed) {
        pushToast(t("servers.toastInstallXray"), "error");
        return;
      }
    }
    onSingleTestStarted(profile.id, mode);
    try {
      await api.runTests(mode, [profile.id], true);
    } catch (err) {
      onSingleTestFailed(profile.id, mode);
      pushToast((err as Error).message, "error");
    }
  }

  async function handleCheckExitIP() {
    setCheckingIP(true);
    try {
      const res = await api.checkExitIP();
      setExitIP(res);
      pushToast(
        t("servers.toastExitIp", { ip: res.ip, country: res.country }),
        "success",
      );
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setCheckingIP(false);
    }
  }

  async function handlePruneTimeouts() {
    try {
      const res = await api.pruneTimeoutProfiles(group);
      pushToast(t("servers.toastPruned", { count: res.deleted }), "info");
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleDeduplicate() {
    try {
      const res = await api.deduplicateProfiles(group);
      pushToast(
        res.removed > 0
          ? t("servers.toastDeduped", { count: res.removed })
          : t("servers.toastNoDuplicates"),
        res.removed > 0 ? "success" : "info",
      );
      if (res.removed > 0) {
        setSelectedIDs(new Set());
        await onReload();
      }
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleSelectFastest() {
    try {
      const res = await api.selectFastestProfile(group);
      if (res.warning) {
        pushToast(res.warning, "info");
      } else {
        pushToast(
          t("servers.toastFastest", { remark: res.profile.remark }),
          "success",
        );
      }
      await onReload();
      onRefreshCore();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleActivate(p: Profile) {
    try {
      const res = await api.activateProfile(p.id);
      if (res.warning) {
        pushToast(res.warning, "info");
      } else {
        pushToast(t("servers.toastConnected", { remark: p.remark }), "success");
      }
      await onReload();
      onRefreshCore();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleMoveOrder(idx: number, delta: -1 | 1) {
    const target = idx + delta;
    if (target < 0 || target >= filtered.length) return;
    const next = [...filtered];
    [next[idx], next[target]] = [next[target], next[idx]];
    try {
      await api.reorderProfiles(next.map((p) => p.id));
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleMoveSelectedGroup(targetVal: string) {
    if (!targetVal || selectedIDs.size === 0) return;
    const subID = targetVal === "default" ? null : Number(targetVal);
    try {
      const res = await api.moveProfiles(Array.from(selectedIDs), subID);
      pushToast(t("servers.toastMoved", { count: res.moved }), "success");
      setSelectedIDs(new Set());
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handlePasteClipboard() {
    try {
      const txt = await navigator.clipboard.readText();
      if (txt) {
        setImportText((prev) => (prev ? `${prev}\n${txt}` : txt));
        pushToast(t("servers.toastPasted"), "info");
      }
    } catch {
      pushToast(t("servers.toastClipboardDenied"), "error");
    }
  }

  async function handleQRUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;

    const img = new Image();
    const objURL = URL.createObjectURL(file);
    img.onload = () => {
      try {
        const canvas = document.createElement("canvas");
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(imageData.data, imageData.width, imageData.height);
        if (decoded?.data) {
          setImportText((prev) =>
            prev ? `${prev}\n${decoded.data}` : decoded.data,
          );
          pushToast(t("servers.toastQrDecoded"), "success");
        } else {
          pushToast(t("servers.toastQrNotFound"), "error");
        }
      } finally {
        URL.revokeObjectURL(objURL);
      }
    };
    img.src = objURL;
  }

  async function handleImportSubmit(e: FormEvent) {
    e.preventDefault();
    if (!importText.trim()) return;
    setImporting(true);
    try {
      const subID = importGroup === "default" ? null : Number(importGroup);
      const res = await api.importProfiles(importText, subID, importHyCore || undefined);
      pushToast(t("servers.toastImported", { count: res.imported }), "success");
      setImportText("");
      setImportHyCore("");
      setImportOpen(false);
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setImporting(false);
    }
  }

  async function handleShare(p: Profile) {
    try {
      const res = await api.getProfileShare(p.id);
      setShareModal({ remark: res.remark, link: res.share_link });
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleBulkDelete() {
    if (selectedIDs.size === 0) return;
    try {
      const res = await api.bulkDeleteProfiles(Array.from(selectedIDs));
      pushToast(
        t("servers.toastDeletedCount", { count: res.deleted }),
        "info",
      );
      setSelectedIDs(new Set());
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  async function handleCreateBalancer(e: FormEvent) {
    e.preventDefault();
    if (!balName.trim() || balMembers.size === 0) return;
    try {
      await api.createBalancer({
        name: balName.trim(),
        strategy: balStrategy,
        member_ids: Array.from(balMembers),
        fallback_profile_id: balFallback ? Number(balFallback) : null,
      });
      setBalName("");
      setBalMembers(new Set());
      setBalFallback("");
      const res = await api.listBalancers();
      setBalancers(res.balancers || []);
      pushToast(t("servers.toastBalancerCreated"), "success");
    } catch (err) {
      pushToast((err as Error).message, "error");
    }
  }

  function openAddModal() {
    setEditingProfile(null);
    setEditOpen(true);
  }

  function openEditModal(p: Profile) {
    setEditingProfile(p);
    setEditOpen(true);
  }

  async function handleCancelTest() {
    setCancellingTest(true);
    try {
      const res = await api.cancelTests();
      const status = await api.getTestsStatus();
      if (!res.cancelled || !status.running) {
        onTestJobStarted({ ...status, running: false });
      } else {
        onTestJobStarted(status);
      }
      pushToast(
        res.cancelled
          ? t("servers.toastCancelling")
          : t("servers.toastAlreadyFinished"),
        "info",
      );
      await onReload();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setCancellingTest(false);
    }
  }

  const tabs = [
    { id: "all", label: t("servers.allTab", { count: profiles.length }) },
    {
      id: "default",
      label: t("servers.defaultTab", {
        count: profiles.filter((p) => p.subscription_id == null).length,
      }),
    },
    ...subscriptions.map((s) => ({
      id: String(s.id),
      label: `${s.name} (${s.profile_count})`,
    })),
  ];

  const canReorder = sortBy === "order" && !search.trim();

  return (
    <div className="flex flex-col gap-3 md:h-full md:min-h-0 md:gap-3.5">
      {/* Group tabs + Balancers + Shortcuts + quick power pill */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div className="flex max-w-full items-center gap-1 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5">
          <div
            role="tablist"
            aria-label="Server groups"
            className="custom-scroll flex min-w-0 items-center gap-1.5 overflow-x-auto p-0.5"
          >
            {tabs.map((tab) => {
              const active = group === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => {
                    setGroup(tab.id);
                    setSelectedIDs(new Set());
                  }}
                  className={`relative shrink-0 rounded-xl px-3 py-1.5 text-xs font-semibold transition-colors ${
                    active
                      ? "text-[var(--text-primary)]"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="group-tab-pill"
                      transition={{ type: "spring", stiffness: 420, damping: 32 }}
                      className="absolute inset-0 rounded-xl border border-cyan-500/50 bg-gradient-to-r from-cyan-500/18 to-indigo-500/15 dark:border-cyan-400/40"
                    />
                  )}
                  <span className="relative z-10">{tab.label}</span>
                </button>
              );
            })}
          </div>
          <div
            aria-hidden="true"
            className="mx-0.5 h-4 w-px shrink-0 bg-[var(--border-subtle)]"
          />
          <button
            type="button"
            onClick={() => setGroupModalOpen(true)}
            aria-label={t("servers.addGroup")}
            title={t("servers.addGroup")}
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-xl text-[var(--text-secondary)] transition-colors hover:bg-cyan-500/12 hover:text-[var(--brand-primary)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div ref={toolsMenuRef} className="relative">
            <button
              type="button"
              aria-expanded={toolsMenuOpen}
              onMouseDown={(e) => e.stopPropagation()}
              onClick={() => setToolsMenuOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3 py-2 text-xs font-semibold text-[var(--text-primary)] transition-colors hover:border-cyan-500/40 hover:bg-[var(--bg-surface)]"
            >
              <Wrench className="h-3.5 w-3.5 text-[var(--brand-secondary)]" />
              <span>{t("servers.toolsMenu")}</span>
              <ChevronDown
                className={`h-3.5 w-3.5 text-[var(--text-muted)] transition-transform ${
                  toolsMenuOpen ? "rotate-180" : ""
                }`}
              />
            </button>

            {toolsMenuOpen && (
              <div
                role="menu"
                className="glass-elevated absolute right-0 z-40 mt-1.5 w-56 rounded-2xl border border-[var(--border-strong)] p-1.5 shadow-2xl"
              >
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setToolsMenuOpen(false);
                    setBalancerOpen(true);
                  }}
                  className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-muted)]"
                >
                  <Layers className="h-3.5 w-3.5 text-[var(--brand-secondary)]" />
                  <span>{t("servers.balancers")}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setToolsMenuOpen(false);
                    void handleDeduplicate();
                  }}
                  className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-muted)]"
                >
                  <Filter className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
                  <span>{t("servers.dedupe")}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setToolsMenuOpen(false);
                    setShortcutsOpen(true);
                  }}
                  className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-muted)]"
                >
                  <Keyboard className="h-3.5 w-3.5 text-[var(--text-secondary)]" />
                  <span>{t("servers.shortcutsTitle")}</span>
                </button>
                <div className="my-1 border-t border-[var(--border-subtle)]" />
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setToolsMenuOpen(false);
                    void handlePruneTimeouts();
                  }}
                  className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium text-[var(--status-danger)] transition-colors hover:bg-red-500/10"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>{t("servers.pruneTimeouts")}</span>
                </button>
              </div>
            )}
          </div>

          {coreStatus?.running ? (
            <button
              type="button"
              onClick={async () => {
                await api.stopCore();
                onRefreshCore();
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-red-500/25 bg-red-500/10 px-3 py-2 text-xs font-semibold text-[var(--status-danger)] transition-colors hover:border-red-500/45 hover:bg-red-500/18"
            >
              <Square className="h-3.5 w-3.5" />
              {t("servers.stopXray")}
            </button>
          ) : (
            <button
              type="button"
              disabled={!coreStatus?.installed}
              onClick={async () => {
                try {
                  await api.startCore();
                  onRefreshCore();
                } catch (err) {
                  pushToast((err as Error).message, "error");
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-xs font-semibold text-[var(--status-success)] transition-colors hover:border-emerald-500/45 hover:bg-emerald-500/18 disabled:opacity-45 disabled:hover:border-emerald-500/25 disabled:hover:bg-emerald-500/10"
            >
              <Play className="h-3.5 w-3.5" />
              {t("servers.startXray")}
            </button>
          )}
        </div>
      </div>

      {activeSub && activeSub.total_bytes > 0 && (
        <div className="glass-surface flex shrink-0 flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-2.5 text-xs text-[var(--text-secondary)]">
          <span dir={locale === "fa" ? "rtl" : undefined}>
            {t("servers.quota")}{" "}
            <bdi dir="ltr">
              <strong className="text-[var(--text-primary)]">
                {((activeSub.upload_used + activeSub.download_used) / 1024 ** 3).toFixed(2)} GB
              </strong>{" "}
              / {(activeSub.total_bytes / 1024 ** 3).toFixed(2)} GB
            </bdi>
          </span>
          {activeSub.expire_at && (
            <span>
              {t("servers.expires", {
                date: new Date(activeSub.expire_at).toLocaleDateString(),
              })}
            </span>
          )}
        </div>
      )}

      {/* Testing & Action Toolbar */}
      <div className="glass-surface shrink-0 space-y-2.5 rounded-2xl p-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-1 flex-wrap items-center gap-2">
            <div className="relative min-w-[180px] flex-1 max-w-xs">
              <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
              <input
                ref={searchInputRef}
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("servers.searchPlaceholder")}
                className="c2ray-input py-1.5 pl-9 text-xs"
              />
            </div>

            <select
              aria-label="Sort servers"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as SortKey)}
              className="c2ray-input w-auto py-1.5 text-xs"
            >
              <option value="order">{t("servers.sortDefault")}</option>
              <option value="remark">{t("servers.sortRemark")}</option>
              <option value="protocol">{t("servers.sortProtocol")}</option>
              <option value="tcping">{t("servers.sortTcping")}</option>
              <option value="delay">{t("servers.sortDelay")}</option>
              <option value="speed">{t("servers.sortSpeed")}</option>
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setImportGroup(group !== "all" ? group : "default");
                setImportOpen(true);
              }}
              className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-3.5 py-2 text-xs font-semibold text-white shadow-md shadow-cyan-500/15 transition-opacity hover:opacity-90"
            >
              <ClipboardPaste className="h-3.5 w-3.5" />
              {t("servers.importLinks")}
            </button>
            <button
              type="button"
              onClick={openAddModal}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3 py-2 text-xs font-semibold text-[var(--text-primary)] transition-colors hover:border-cyan-500/40 hover:bg-[var(--bg-surface)]"
            >
              <Plus className="h-3.5 w-3.5" />
              {t("servers.addServer")}
            </button>
          </div>
        </div>

        {/* Batch Testing Bar (progress bar only appears for batch jobs, never single-config tests) */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-subtle)] pt-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={testJob?.running}
              onClick={() => void handleRunTest("tcping")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] transition-colors hover:border-cyan-500/40 disabled:opacity-45 disabled:hover:border-[var(--border-subtle)]"
            >
              <Activity className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
              {selectedIDs.size > 0
                ? `${t("servers.tcping")} (${selectedIDs.size})`
                : t("servers.tcpingAll")}
            </button>
            <button
              type="button"
              disabled={testJob?.running || !canRunDelayOrSpeed}
              onClick={() => void handleRunTest("delay")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] transition-colors hover:border-emerald-500/40 disabled:opacity-45 disabled:hover:border-[var(--border-subtle)]"
            >
              <Zap className="h-3.5 w-3.5 text-[var(--status-success)]" />
              {t("servers.realDelay")}
            </button>
            <button
              type="button"
              disabled={testJob?.running || !canRunDelayOrSpeed}
              onClick={() => void handleRunTest("speed")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] transition-colors hover:border-indigo-500/40 disabled:opacity-45 disabled:hover:border-[var(--border-subtle)]"
            >
              <Gauge className="h-3.5 w-3.5 text-[var(--brand-secondary)]" />
              {t("servers.speedTest")}
            </button>
            <button
              type="button"
              onClick={() => void handleSelectFastest()}
              title={t("servers.fastestTitle")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-[var(--status-success)] hover:bg-emerald-500/18"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {t("servers.fastest")}
            </button>
            <button
              type="button"
              disabled={!coreStatus?.running || checkingIP}
              onClick={() => void handleCheckExitIP()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] transition-colors hover:border-cyan-500/40 disabled:opacity-45 disabled:hover:border-[var(--border-subtle)]"
            >
              <Globe className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
              {checkingIP ? t("servers.checking") : t("servers.exitIp")}
            </button>
          </div>

          <div className="ml-auto flex flex-wrap items-center gap-2">
            {testJob?.running && (
              <div
                role="status"
                aria-live="polite"
                className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/25 bg-cyan-500/8 px-2.5 py-1 text-xs"
              >
                <span className="whitespace-nowrap font-medium text-[var(--text-secondary)]">
                  <strong className="uppercase text-[var(--brand-primary)]">
                    {testJob.mode}
                  </strong>{" "}
                  <span className="tabular-nums font-semibold text-[var(--text-primary)]">
                    {testJob.completed}/{testJob.total}
                  </span>
                  <span className="ml-1 tabular-nums text-[11px] text-[var(--text-muted)]">
                    ({Math.round((testJob.completed / Math.max(1, testJob.total)) * 100)}%)
                  </span>
                </span>
                <progress
                  aria-label="Server test progress"
                  value={testJob.completed}
                  max={Math.max(1, testJob.total)}
                  className="c2ray-progress w-20 sm:w-28"
                />
                <button
                  type="button"
                  disabled={cancellingTest}
                  onClick={() => void handleCancelTest()}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-red-500/12 px-2 py-0.5 text-[11px] font-semibold text-[var(--status-danger)] hover:bg-red-500/20 disabled:opacity-50"
                >
                  <XCircle className="h-3 w-3" />
                  {cancellingTest ? "..." : t("common.cancel")}
                </button>
              </div>
            )}

            {exitIP && (
              <div className="inline-flex items-center gap-2 rounded-xl bg-emerald-500/12 px-3 py-1 text-xs font-medium text-[var(--status-success)] ring-1 ring-emerald-500/25">
                {exitIP.country_code ? (
                  <CountryFlag code={exitIP.country_code} />
                ) : (
                  <Globe className="h-3.5 w-3.5" />
                )}
                <span className="tabular-nums font-mono">{exitIP.ip}</span>
                <span>
                  ({exitIP.country_code} · {exitIP.isp})
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Contextual Bulk Selection Bar */}
        {selectedIDs.size > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-cyan-500/30 bg-cyan-500/8 px-3 py-2 text-xs">
            <span className="font-semibold text-[var(--brand-primary)] tabular-nums">
              {t("servers.selectedCount", { count: selectedIDs.size })}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Move selected servers to group"
                value=""
                onChange={(e) => void handleMoveSelectedGroup(e.target.value)}
                className="c2ray-input w-auto py-1 text-xs"
              >
                <option value="">
                  {t("servers.moveTo", { count: selectedIDs.size })}
                </option>
                <option value="default">{t("servers.defaultGroup")}</option>
                {subscriptions.map((s) => (
                  <option key={s.id} value={String(s.id)}>
                    {s.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => void handleBulkDelete()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-red-500/25 bg-red-500/10 px-2.5 py-1 text-xs font-semibold text-[var(--status-danger)] transition-colors hover:border-red-500/45 hover:bg-red-500/18"
              >
                <Trash2 className="h-3.5 w-3.5" />
                {t("servers.deleteSelected", { count: selectedIDs.size })}
              </button>
              <button
                type="button"
                onClick={() => setSelectedIDs(new Set())}
                className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <X className="h-3 w-3" />
                {t("servers.clearSelection")}
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Virtualized semantic responsive table */}
      <div className="glass-elevated flex min-h-0 flex-1 flex-col overflow-hidden rounded-3xl">
        {filtered.length === 0 ? (
          <div className="flex flex-1 flex-col items-center justify-center p-12 text-center">
            <Zap className="h-10 w-10 text-[var(--brand-primary)] opacity-80" />
            <h2 className="mt-3 text-base font-semibold text-[var(--text-primary)]">
              {t("servers.emptyTitle")}
            </h2>
            <p className="mt-1 max-w-md text-xs text-[var(--text-secondary)]">
              {t("servers.emptyDesc")}
            </p>
            <button
              type="button"
              onClick={() => {
                setImportGroup(group !== "all" ? group : "default");
                setImportOpen(true);
              }}
              className="mt-4 rounded-xl bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-[var(--brand-primary)] ring-1 ring-cyan-500/30"
            >
              {t("servers.importShareLinks")}
            </button>
          </div>
        ) : (
          <div
            ref={setTableScrollEl}
            tabIndex={0}
            role="region"
            aria-label="Proxy servers"
            className="table-wrapper table-wrapper-fill custom-scroll"
          >
            <table className="c2ray-table c2ray-table-compact">
              <thead>
                <tr>
                  <th className="w-9">
                    <input
                      type="checkbox"
                      aria-label="Select all visible servers"
                      checked={
                        filtered.length > 0 && selectedIDs.size === filtered.length
                      }
                      onChange={toggleAllVisible}
                    />
                  </th>
                  <th>{t("servers.colRemark")}</th>
                  <th>{t("servers.colProtocol")}</th>
                  <th>{t("servers.colAddress")}</th>
                  <th>{t("servers.colTransport")}</th>
                  <th>{t("servers.colTcping")}</th>
                  <th>{t("servers.colDelay")}</th>
                  <th>{t("servers.colSpeed")}</th>
                  <th className="text-right">{t("servers.colActions")}</th>
                </tr>
              </thead>
              <tbody>
                {paddingTop > 0 && (
                  <tr aria-hidden="true" className="virtual-spacer">
                    <td colSpan={9} style={{ height: `${paddingTop}px`, padding: 0, border: 0 }} />
                  </tr>
                )}
                {virtualItems.map((vRow) => {
                  const p = filtered[vRow.index];
                  const isActive = p.is_active;
                  const tr = p.test_result;
                  const rowCoreId = getProfileCoreId(p);
                  const rowTheme = CORE_THEME[rowCoreId];
                  const addrText = p.is_custom
                    ? t("servers.customJson")
                    : p.protocol === "aether"
                      ? (() => {
                          const ac = p.settings.aether;
                          const ap = ac?.protocol || "masque";
                          const twoHops =
                            ap === "gool" || ap === "mim" || ap === "wg-over-masque";
                          if (twoHops) {
                            if (ac?.outer_endpoint || ac?.inner_endpoint) {
                              return `${ac?.outer_endpoint || t("common.auto")} → ${ac?.inner_endpoint || t("common.auto")}`;
                            }
                            return t("servers.autoScan2Hop");
                          }
                          return p.address
                            ? `${p.address}:${p.port || 443}`
                            : t("servers.autoScan");
                        })()
                      : p.protocol === "firefoxvpn"
                        ? (() => {
                            const fc = p.settings.firefoxvpn;
                            const m = (fc?.selection_mode || "fastest").toLowerCase();
                            if (m === "country" && fc?.country) {
                              return `${fc.country.toUpperCase()} · Mozilla VPN`;
                            }
                            if (m === "server" && fc?.server) {
                              return fc.server;
                            }
                            if (m === "recommended") return t("firefoxvpn.modeRecommended");
                            return t("firefoxvpn.modeFastest");
                          })()
                        : `${p.address}:${p.port}`;
                  return (
                    <tr
                      key={`${isStacked ? "m" : "d"}-${p.id}`}
                      data-index={vRow.index}
                      ref={rowVirtualizer.measureElement}
                      className={`server-row transition-colors hover:bg-[var(--bg-muted)] ${
                        isActive ? rowTheme.rowActiveBg : ""
                      }`}
                    >
                      <td data-label={t("servers.colSelect")}>
                        <input
                          type="checkbox"
                          aria-label={`Select ${p.remark}`}
                          checked={selectedIDs.has(p.id)}
                          onChange={() => toggleRow(p.id)}
                        />
                      </td>
                      <th scope="row" className="font-semibold text-[var(--text-primary)]">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`inline-block h-2 w-2 shrink-0 rounded-full ${
                              isActive
                                ? "bg-emerald-500 shadow-[0_0_8px_#10b981]"
                                : "bg-slate-500/35"
                            }`}
                          />
                          <span
                            className="server-remark-cell max-w-[135px] truncate lg:max-w-[165px] xl:max-w-[215px]"
                            title={p.remark}
                          >
                            <FlagText text={p.remark} />
                          </span>
                        </div>
                      </th>
                      <td data-label={t("servers.colProtocol")} className="whitespace-nowrap">
                        {p.protocol === "hysteria2" ? (
                          <button
                            type="button"
                            onClick={async () => {
                              const nextCore = p.settings.hy_core === "hysteria" ? "xray" : "hysteria";
                              await api.updateProfile(p.id, {
                                ...p,
                                settings: { ...p.settings, hy_core: nextCore },
                              });
                              pushToast(
                                t("servers.toastSwitchedHyCore", {
                                  core: nextCore === "hysteria" ? "Hysteria 2" : "Xray",
                                }),
                                "info",
                              );
                              await onReload();
                            }}
                            title={t("servers.switchHyCoreTip")}
                            className={`inline-flex cursor-pointer items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-semibold uppercase transition-colors hover:brightness-110 ${rowTheme.badge}`}
                          >
                            <CoreIcon name={rowCoreId} className="h-3 w-3 shrink-0" />
                            {p.settings.hy_core === "hysteria"
                              ? p.settings.hysteria?.run_mode === "standalone"
                                ? "HY2 · Direct"
                                : "HY2 · Hysteria"
                              : "HY2 · Xray"}
                          </button>
                        ) : (
                          <span
                            className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-semibold uppercase ${rowTheme.badge}`}
                          >
                            <CoreIcon name={rowCoreId} className="h-3 w-3 shrink-0" />
                            {p.protocol === "psiphon"
                              ? `PSIPHON${p.settings.psiphon?.region ? ` · ${p.settings.psiphon.region}` : ""}${p.settings.psiphon?.run_mode === "standalone" ? " · STANDALONE" : ""}`
                              : p.protocol === "firefoxvpn"
                                ? "FIREFOX VPN"
                                : p.protocol === "aether" && p.settings.aether?.psiphon_mode && p.settings.aether.psiphon_mode !== "off"
                                ? `AETHER · PSI:${p.settings.aether.psiphon_mode.toUpperCase()}`
                                : p.protocol === "dnstunnel"
                              ? p.settings.dnstunnel?.engine === "cottendns" &&
                                p.settings.dnstunnel?.cotten?.tunnel_mode === "cottenmax"
                                ? "CottenMax"
                                : p.settings.dnstunnel?.engine === "cottendns"
                                  ? "CottenDNS"
                                  : p.settings.dnstunnel?.engine === "masterdns"
                                    ? "MasterDNS"
                                    : p.settings.dnstunnel?.engine === "stormdns"
                                      ? "StormDNS"
                                      : p.settings.dnstunnel?.engine === "soar"
                                        ? "Soar"
                                        : "DNS Tunnel"
                              : p.protocol}
                          </span>
                        )}
                      </td>
                      <td
                        data-label={t("servers.colAddress")}
                        className="tabular-nums font-mono text-xs text-[var(--text-secondary)]"
                      >
                        <span
                          className="server-addr-cell block max-w-[140px] truncate lg:max-w-[165px] xl:max-w-[205px]"
                          title={addrText}
                        >
                          {addrText}
                        </span>
                      </td>
                      <td data-label={t("servers.colTransport")}>
                        {p.protocol === "aether" ? (
                          (() => {
                            const ac = p.settings.aether;
                            const ap = (ac?.protocol || "masque").toLowerCase();
                            const trMode = (ac?.transport || "h3").toLowerCase();
                            const overMasque =
                              ap === "masque" || ap === "mim" || ap === "wg-over-masque";
                            return (
                              <div className="flex flex-wrap items-center gap-1 text-[10px]">
                                <span className="rounded bg-violet-500/15 px-1.5 py-0.5 font-semibold uppercase text-violet-700 dark:text-violet-300">
                                  {overMasque ? `${ap}·${trMode}` : ap}
                                </span>
                                {ac?.noize &&
                                  ac.noize !== "auto" &&
                                  ac.noize !== "off" &&
                                  !(overMasque && trMode === "h2") && (
                                    <span
                                      title={`UDP Noize: ${ac.noize}`}
                                      className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--status-warning)]"
                                    >
                                      NOIZE
                                    </span>
                                  )}
                                {ac?.fragment && (
                                  <span
                                    title="TLS Fragment enabled"
                                    className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--brand-primary)]"
                                  >
                                    FRAG
                                  </span>
                                )}
                                {ac?.ech && (
                                  <span
                                    title="Encrypted ClientHello (ECH)"
                                    className="rounded bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--brand-secondary)]"
                                  >
                                    ECH
                                  </span>
                                )}
                                {ac?.team && (
                                  <span
                                    title={`Cloudflare Zero Trust: ${ac.team}`}
                                    className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--status-success)]"
                                  >
                                    ZT
                                  </span>
                                )}
                                {ac?.exit_loc && (
                                  <span
                                    title={`Exit location filter: ${ac.exit_loc}`}
                                    className="rounded bg-[var(--bg-muted)] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[var(--text-secondary)]"
                                  >
                                    {ac.exit_loc}
                                  </span>
                                )}
                                {overMasque && trMode !== "h2" && ac?.handshake_via && (
                                  <span
                                    title={`HTTP/3 Handshake via: ${ac.handshake_via}`}
                                    className="inline-flex items-center gap-1 rounded bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-violet-700 dark:text-violet-300"
                                  >
                                    {/^[A-Za-z]{2}$/.test(ac.handshake_via.trim()) && (
                                      <CountryFlag code={ac.handshake_via.trim()} className="h-2.5 w-3.5" />
                                    )}
                                    VIA:{/^[A-Za-z]{2}$/.test(ac.handshake_via.trim()) ? ac.handshake_via.trim().toUpperCase() : "PROXY"}
                                  </span>
                                )}
                                {ap === "wg-over-masque" &&
                                  ac?.nat64 &&
                                  ac.nat64.toLowerCase() !== "auto" && (
                                    <span
                                      title={`Gool NAT64: ${ac.nat64}`}
                                      className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-emerald-700 dark:text-emerald-300"
                                    >
                                      NAT64:{ac.nat64}
                                    </span>
                                  )}
                                {overMasque &&
                                  trMode !== "h2" &&
                                  ac?.opener &&
                                  ac.opener !== "auto" && (
                                    <span
                                      title={`HTTP/3 Opener: ${ac.opener}`}
                                      className="rounded bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-sky-700 dark:text-sky-300"
                                    >
                                      OPENER:{ac.opener}
                                    </span>
                                  )}
                                {ac?.masque_sni && ac.masque_sni.includes(",") && (
                                  <span
                                    title={`Multi-SNI: ${ac.masque_sni}`}
                                    className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--brand-primary)]"
                                  >
                                    MULTI-SNI
                                  </span>
                                )}
                                {ac?.insecure && (
                                  <span
                                    title="Skip root certificate verification (--insecure)"
                                    className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--status-warning)]"
                                  >
                                    INSECURE
                                  </span>
                                )}
                                {p.settings.dialer_proxy_id != null &&
                                  p.settings.dialer_proxy_id > 0 && (
                                    <span
                                      title="Chained over upstream Xray server"
                                      className="rounded bg-violet-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-violet-700 dark:text-violet-300"
                                    >
                                      CHAIN
                                    </span>
                                  )}
                              </div>
                            );
                          })()
                        ) : p.protocol === "firefoxvpn" ? (
                          (() => {
                            const fc = p.settings.firefoxvpn;
                            const trMode = (fc?.transport || "h2").toUpperCase();
                            const sel = (fc?.selection_mode || "fastest").toLowerCase();
                            return (
                              <div className="flex flex-wrap items-center gap-1 text-[10px]">
                                {sel === "country" && fc?.country ? (
                                  <span className="inline-flex items-center gap-1 rounded bg-orange-500/15 px-1.5 py-0.5 font-semibold uppercase text-orange-700 dark:text-orange-300">
                                    <CountryFlag code={fc.country} />
                                    {fc.country}
                                  </span>
                                ) : (
                                  <span className="rounded bg-orange-500/15 px-1.5 py-0.5 font-semibold uppercase text-orange-700 dark:text-orange-300">
                                    {sel === "recommended"
                                      ? "AUTO REC"
                                      : sel === "server"
                                        ? "SERVER"
                                        : "AUTO FASTEST"}
                                  </span>
                                )}
                                <span className="rounded bg-[var(--bg-muted)] px-1.5 py-0.5 font-mono font-semibold text-[var(--text-secondary)]">
                                  {trMode}
                                </span>
                                {fc?.warp_only && (
                                  <span className="rounded bg-violet-500/15 px-1.5 py-0.5 font-bold uppercase text-violet-700 dark:text-violet-300">
                                    WARP
                                  </span>
                                )}
                                {p.settings.dialer_proxy_id != null &&
                                  p.settings.dialer_proxy_id > 0 && (
                                    <span className="rounded bg-violet-500/15 px-1.5 py-0.5 font-bold uppercase text-violet-700 dark:text-violet-300">
                                      CHAIN
                                    </span>
                                  )}
                              </div>
                            );
                          })()
                        ) : (
                        <div className="flex flex-wrap items-center gap-1 text-[10px]">
                          <span className="rounded bg-[var(--bg-muted)] px-1.5 py-0.5 uppercase text-[var(--text-secondary)]">
                            {p.network || "tcp"}
                            {p.network === "xhttp" && p.settings.mode
                              ? `·${p.settings.mode}`
                              : ""}
                          </span>
                          {p.security && p.security !== "none" && (
                            <span className="rounded bg-cyan-500/12 px-1.5 py-0.5 uppercase text-[var(--brand-primary)]">
                              {p.security}
                            </span>
                          )}
                          {p.settings.finalmask_json && (
                            <span
                              title="FinalMask enabled"
                              className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--status-warning)]"
                            >
                              FM
                            </span>
                          )}
                          {p.settings.mldsa65_verify && (
                            <span
                              title="Post-Quantum Verification (ML-DSA-65)"
                              className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--status-success)]"
                            >
                              PQ
                            </span>
                          )}
                          {p.protocol === "vless" &&
                            p.settings.encryption &&
                            p.settings.encryption.toLowerCase() !== "none" && (
                              <span
                                title="VLESS Encryption enabled"
                                className="rounded bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-sky-700 dark:text-sky-300"
                              >
                                ENC
                              </span>
                            )}
                          {p.settings.ech_config_list && (
                            <span
                              title="Encrypted Client Hello (ECH)"
                              className="rounded bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[var(--brand-secondary)]"
                            >
                              ECH
                            </span>
                          )}
                          {p.settings.dialer_proxy_id != null &&
                            p.settings.dialer_proxy_id > 0 && (
                              <span
                                title="Chained via upstream relay (dialerProxy)"
                                className="rounded bg-violet-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase text-violet-700 dark:text-violet-300"
                              >
                                CHAIN
                              </span>
                            )}
                        </div>
                        )}
                      </td>
                      <td data-label={t("servers.colTcping")} className="whitespace-nowrap tabular-nums text-xs">
                        <button
                          type="button"
                          onClick={() => void handleRunSingleTest("tcping", p)}
                          aria-label={`Run TCPing on ${p.remark}`}
                          title={
                            tr?.tcping_ms != null && tr.tcping_ms <= 0
                              ? `${tr.tcping_error || t("servers.timeout")} — ${t("servers.tcping")}`
                              : t("servers.tcping")
                          }
                          className="inline-flex min-w-[52px] items-center justify-start rounded-lg px-1.5 py-1 text-left transition-colors hover:bg-cyan-500/12 hover:ring-1 hover:ring-cyan-500/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                        >
                          {singleTestingKeys[`${p.id}:tcping`] ? (
                            <span className="inline-flex items-center gap-1 font-medium text-[var(--brand-primary)]">
                              <Loader2 className="h-3 w-3 animate-spin" />
                              {t("servers.testing")}
                            </span>
                          ) : tr?.tcping_ms != null && tr.tcping_ms > 0 ? (
                            <span
                              className={`font-medium ${
                                tr.tcping_ms < 150
                                  ? "text-[var(--status-success)]"
                                  : tr.tcping_ms < 400
                                    ? "text-[var(--status-warning)]"
                                    : "text-[var(--text-secondary)]"
                              }`}
                            >
                              {tr.tcping_ms} ms
                            </span>
                          ) : tr?.tcping_ms != null && tr.tcping_ms <= 0 ? (
                            <span className="text-[11px] font-medium text-[var(--status-danger)]">
                              {t("servers.timeout")}
                            </span>
                          ) : (
                            <span className="text-[var(--text-muted)]">--</span>
                          )}
                        </button>
                      </td>
                      <td data-label={t("servers.colDelay")} className="whitespace-nowrap tabular-nums text-xs">
                        <button
                          type="button"
                          onClick={() => void handleRunSingleTest("delay", p)}
                          aria-label={`Run Real Delay on ${p.remark}`}
                          title={
                            tr?.delay_ms != null && tr.delay_ms <= 0
                              ? `${tr.delay_error || t("servers.timeout")} — ${t("servers.realDelay")}`
                              : t("servers.realDelay")
                          }
                          className="inline-flex min-w-[54px] items-center justify-start rounded-lg px-1.5 py-1 text-left transition-colors hover:bg-emerald-500/12 hover:ring-1 hover:ring-emerald-500/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                        >
                          {singleTestingKeys[`${p.id}:delay`] ? (
                            <span className="inline-flex items-center gap-1 font-medium text-[var(--status-success)]">
                              <Loader2 className="h-3 w-3 animate-spin" />
                              {t("servers.testing")}
                            </span>
                          ) : tr?.delay_ms != null && tr.delay_ms > 0 ? (
                            <span
                              className={`font-semibold ${
                                tr.delay_ms < 250
                                  ? "text-[var(--status-success)]"
                                  : tr.delay_ms < 600
                                    ? "text-[var(--status-warning)]"
                                    : "text-[var(--status-danger)]"
                              }`}
                            >
                              {tr.delay_ms} ms
                            </span>
                          ) : tr?.delay_ms != null && tr.delay_ms <= 0 ? (
                            <span className="text-[11px] font-medium text-[var(--status-danger)]">
                              {t("servers.timeout")}
                            </span>
                          ) : (
                            <span className="text-[var(--text-muted)]">--</span>
                          )}
                        </button>
                      </td>
                      <td data-label={t("servers.colSpeed")} className="whitespace-nowrap tabular-nums text-xs">
                        <button
                          type="button"
                          onClick={() => void handleRunSingleTest("speed", p)}
                          aria-label={`Run Speed Test on ${p.remark}`}
                          title={
                            tr?.speed_mbps != null && tr.speed_mbps < 0
                              ? `${tr.speed_error || t("servers.failed")} — ${t("servers.speedTest")}`
                              : t("servers.speedTest")
                          }
                          className="inline-flex min-w-[68px] items-center justify-start gap-1.5 rounded-lg px-1.5 py-1 text-left transition-colors hover:bg-indigo-500/12 hover:ring-1 hover:ring-indigo-500/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400"
                        >
                          {liveSpeedMap[p.id] !== undefined ? (
                            <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--brand-primary)]">
                              <span className="h-1.5 w-1.5 animate-ping rounded-full bg-cyan-400" />
                              {liveSpeedMap[p.id].toFixed(1)} Mbps
                            </span>
                          ) : singleTestingKeys[`${p.id}:speed`] ? (
                            <span className="inline-flex items-center gap-1 font-medium text-[var(--brand-secondary)]">
                              <Loader2 className="h-3 w-3 animate-spin" />
                              {t("servers.testing")}
                            </span>
                          ) : tr?.speed_mbps != null && tr.speed_mbps >= 0 ? (
                            <span className="font-semibold text-[var(--brand-primary)]">
                              {tr.speed_mbps.toFixed(1)} Mbps
                            </span>
                          ) : tr?.speed_mbps != null && tr.speed_mbps < 0 ? (
                            <span className="text-[11px] font-medium text-[var(--status-danger)]">
                              {t("servers.failed")}
                            </span>
                          ) : (
                            <span className="text-[var(--text-muted)]">--</span>
                          )}
                        </button>
                      </td>
                      <td data-label={t("servers.colActions")} className="whitespace-nowrap">
                        <div className="flex items-center justify-end gap-1">
                          <button
                            type="button"
                            onClick={() => void handleActivate(p)}
                            className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-semibold transition-colors ${
                              isActive
                                ? "bg-emerald-500/18 text-[var(--status-success)] ring-1 ring-emerald-500/35"
                                : "bg-cyan-500/12 text-[var(--brand-primary)] hover:bg-cyan-500/22"
                            }`}
                          >
                            {isActive ? (
                              <Check className="h-3 w-3" />
                            ) : (
                              <Play className="h-3 w-3" />
                            )}
                            {isActive ? t("common.active") : t("common.connect")}
                          </button>
                          <button
                            type="button"
                            onClick={() => openEditModal(p)}
                            aria-label={`Edit ${p.remark}`}
                            title={t("servers.editServer")}
                            className="rounded-lg p-1.5 text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)]"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleShare(p)}
                            aria-label={`Share ${p.remark}`}
                            title={t("servers.shareLink")}
                            className="rounded-lg p-1.5 text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)]"
                          >
                            <QrCode className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              await api.deleteProfile(p.id);
                              pushToast(t("servers.toastDeletedOne", { remark: p.remark }), "info");
                              await onReload();
                            }}
                            aria-label={`Delete ${p.remark}`}
                            title={t("servers.deleteServer")}
                            className="rounded-lg p-1.5 text-[var(--status-danger)]/85 transition-colors hover:bg-red-500/12 hover:text-[var(--status-danger)]"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            aria-expanded={openRowMenu?.profile.id === p.id}
                            aria-label={t("servers.moreActions")}
                            title={t("servers.moreActions")}
                            onMouseDown={(e) => e.stopPropagation()}
                            onClick={(e) => {
                              if (openRowMenu?.profile.id === p.id) {
                                setOpenRowMenu(null);
                                return;
                              }
                              const rect = e.currentTarget.getBoundingClientRect();
                              const openUp = window.innerHeight - rect.bottom < 160 && rect.top > 160;
                              setOpenRowMenu({
                                profile: p,
                                index: vRow.index,
                                top: openUp ? rect.top - 6 : rect.bottom + 6,
                                right: Math.max(8, window.innerWidth - rect.right),
                                openUp,
                              });
                            }}
                            className="rounded-lg p-1.5 text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)]"
                          >
                            <MoreHorizontal className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {paddingBottom > 0 && (
                  <tr aria-hidden="true" className="virtual-spacer">
                    <td colSpan={9} style={{ height: `${paddingBottom}px`, padding: 0, border: 0 }} />
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {openRowMenu && (
        <div
          ref={rowMenuRef}
          role="menu"
          style={{
            position: "fixed",
            top: openRowMenu.top,
            right: openRowMenu.right,
            transform: openRowMenu.openUp ? "translateY(-100%)" : undefined,
          }}
          className="glass-elevated z-50 w-44 rounded-2xl border border-[var(--border-strong)] p-1.5 shadow-2xl"
        >
          <button
            type="button"
            role="menuitem"
            onClick={async () => {
              const target = openRowMenu.profile;
              setOpenRowMenu(null);
              await api.cloneProfile(target.id);
              pushToast(t("servers.toastCloned", { remark: target.remark }), "success");
              await onReload();
            }}
            className="flex w-full items-center gap-2 rounded-xl px-3 py-1.5 text-left text-xs font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-muted)]"
          >
            <CopyPlus className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
            <span>{t("servers.cloneServer")}</span>
          </button>
          {canReorder && (
            <>
              <button
                type="button"
                role="menuitem"
                disabled={openRowMenu.index === 0}
                onClick={async () => {
                  const idx = openRowMenu.index;
                  setOpenRowMenu(null);
                  await handleMoveOrder(idx, -1);
                }}
                className="flex w-full items-center gap-2 rounded-xl px-3 py-1.5 text-left text-xs font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-muted)] disabled:opacity-40"
              >
                <ArrowUp className="h-3.5 w-3.5 text-[var(--text-secondary)]" />
                <span>{t("servers.moveUp")}</span>
              </button>
              <button
                type="button"
                role="menuitem"
                disabled={openRowMenu.index === filtered.length - 1}
                onClick={async () => {
                  const idx = openRowMenu.index;
                  setOpenRowMenu(null);
                  await handleMoveOrder(idx, 1);
                }}
                className="flex w-full items-center gap-2 rounded-xl px-3 py-1.5 text-left text-xs font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-muted)] disabled:opacity-40"
              >
                <ArrowDown className="h-3.5 w-3.5 text-[var(--text-secondary)]" />
                <span>{t("servers.moveDown")}</span>
              </button>
            </>
          )}
        </div>
      )}

      {/* Keyboard Shortcuts Modal */}
      <Modal
        open={shortcutsOpen}
        onClose={() => setShortcutsOpen(false)}
        title={t("servers.shortcutsTitle")}
        subtitle={t("servers.shortcutsSubtitle")}
        maxWidthClass="max-w-md"
      >
        <div className="space-y-2 text-xs">
          {[
            ["/", t("servers.shortcutSearch")],
            ["t", t("servers.shortcutTcping")],
            ["r", t("servers.shortcutDelay")],
            ["Ctrl + V", t("servers.shortcutPaste")],
            ["Esc", t("servers.shortcutEsc")],
            ["?", t("servers.shortcutHelp")],
          ].map(([k, desc]) => (
            <div
              key={k}
              className="flex items-center justify-between rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3.5 py-2"
            >
              <span className="text-[var(--text-secondary)]">{desc}</span>
              <kbd className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[11px] font-semibold text-[var(--brand-primary)]">
                {k}
              </kbd>
            </div>
          ))}
        </div>
      </Modal>

      {/* Balancer Groups Modal */}
      <Modal
        open={balancerOpen}
        onClose={() => setBalancerOpen(false)}
        title={t("servers.balancersTitle")}
        subtitle={t("servers.balancersSubtitle")}
      >
        <div className="space-y-5">
          {balancers.length > 0 && (
            <div className="space-y-2">
              {balancers.map((bg) => (
                <div
                  key={bg.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-4 py-3 text-xs"
                >
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">
                      {bg.name}{" "}
                      <span className="ml-1 rounded bg-indigo-500/15 px-1.5 py-0.5 text-[10px] text-[var(--brand-secondary)]">
                        {bg.strategy}
                      </span>
                    </div>
                    <div className="text-[11px] text-[var(--text-muted)]">
                      {t("servers.memberCount", { count: bg.member_ids.length })}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={async () => {
                        const res = await api.activateBalancer(bg.id);
                        setActiveBalID(res.active_balancer_id);
                        onRefreshCore();
                        pushToast(
                          res.warning || t("servers.toastBalancerActive", { name: bg.name }),
                          "success",
                        );
                      }}
                      className={`rounded-xl px-3 py-1.5 text-xs font-semibold ${
                        activeBalID === bg.id
                          ? "bg-emerald-500/20 text-[var(--status-success)]"
                          : "bg-cyan-500/15 text-[var(--brand-primary)]"
                      }`}
                    >
                      {activeBalID === bg.id ? t("common.active") : t("common.activate")}
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        await api.deleteBalancer(bg.id);
                        const res = await api.listBalancers();
                        setBalancers(res.balancers || []);
                      }}
                      className="rounded-xl bg-red-500/10 p-1.5 text-[var(--status-danger)]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          <form onSubmit={handleCreateBalancer} className="space-y-3 border-t border-[var(--border-subtle)] pt-4">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              {t("servers.createBalancer")}
            </h2>
            <div className="grid gap-3 sm:grid-cols-2">
              <input
                type="text"
                required
                placeholder={t("servers.balancerName")}
                value={balName}
                onChange={(e) => setBalName(e.target.value)}
                className="c2ray-input text-xs"
              />
              <select
                value={balStrategy}
                onChange={(e) => setBalStrategy(e.target.value)}
                className="c2ray-input text-xs"
              >
                <option value="leastPing">{t("servers.leastPingOpt")}</option>
                <option value="leastLoad">leastLoad</option>
                <option value="random">random</option>
                <option value="roundRobin">roundRobin</option>
              </select>
            </div>

            <div className="custom-scroll max-h-40 space-y-1.5 overflow-y-auto rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3 text-xs">
              {profiles
                .filter((p) => !p.is_custom)
                .map((p) => (
                  <label key={p.id} className="flex cursor-pointer items-center gap-2">
                    <input
                      type="checkbox"
                      checked={balMembers.has(p.id)}
                      onChange={() =>
                        setBalMembers((prev) => {
                          const next = new Set(prev);
                          if (next.has(p.id)) next.delete(p.id);
                          else next.add(p.id);
                          return next;
                        })
                      }
                    />
                    <span className="truncate">
                      <FlagText text={p.remark} />
                    </span>
                  </label>
                ))}
            </div>

            <select
              value={balFallback}
              onChange={(e) => setBalFallback(e.target.value)}
              className="c2ray-input text-xs"
            >
              <option value="">{t("servers.fallbackOpt")}</option>
              {profiles
                .filter((p) => balMembers.has(p.id))
                .map((p) => (
                  <option key={p.id} value={String(p.id)}>
                    {t("servers.fallbackPrefix", { remark: p.remark })}
                  </option>
                ))}
            </select>

            <button
              type="submit"
              className="rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 py-2 text-xs font-semibold text-white"
            >
              {t("servers.createBalancerBtn")}
            </button>
          </form>
        </div>
      </Modal>

      {/* Import Links / QR Modal */}
      <Modal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        title={t("servers.importTitle")}
        subtitle={t("servers.importSubtitle")}
      >
        <form onSubmit={handleImportSubmit} className="space-y-4">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void handlePasteClipboard()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)]"
            >
              <ClipboardPaste className="h-3.5 w-3.5 text-[var(--brand-primary)]" />
              {t("servers.pasteClipboard")}
            </button>
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)]">
              <ImagePlus className="h-3.5 w-3.5 text-[var(--brand-secondary)]" />
              {t("servers.scanQr")}
              <input
                type="file"
                accept="image/*"
                onChange={handleQRUpload}
                className="sr-only"
              />
            </label>
          </div>

          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("servers.targetGroup")}
            <select
              value={importGroup}
              onChange={(e) => setImportGroup(e.target.value)}
              className="c2ray-input mt-1"
            >
              <option value="default">{t("servers.defaultGroup")}</option>
              {subscriptions.map((s) => (
                <option key={s.id} value={String(s.id)}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>

          <label className="block text-xs font-medium text-[var(--text-secondary)]">
            {t("servers.shareLinksLabel")}
            <textarea
              rows={7}
              required
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder="vless://...&#10;vmess://...&#10;trojan://...&#10;hysteria2://...&#10;aether://...&#10;psiphon://...&#10;cottendns://... | soar://... | masterdns://... | stormdns://... | TOML"
              className="c2ray-input mt-1 font-mono text-xs"
            />
          </label>

          {/hysteria2?:\/\/|hy2:\/\//i.test(importText) && (
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("servers.importHyCoreLabel")}
              <select
                value={importHyCore}
                onChange={(e) => setImportHyCore(e.target.value)}
                className="c2ray-input mt-1"
              >
                <option value="">{t("servers.importHyCoreDefault")}</option>
                <option value="hysteria">{t("hy.engineHysteria")}</option>
                <option value="xray">{t("hy.engineXray")}</option>
              </select>
            </label>
          )}

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setImportOpen(false)}
              className="rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium text-[var(--text-secondary)]"
            >
              {t("common.cancel")}
            </button>
            <button
              type="submit"
              disabled={importing}
              className="rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-5 py-2 text-xs font-semibold text-white disabled:opacity-60"
            >
              {importing ? t("servers.importing") : t("servers.importBtn")}
            </button>
          </div>
        </form>
      </Modal>

      {/* Share / QR Modal */}
      <Modal
        open={shareModal != null}
        onClose={() => setShareModal(null)}
        title={shareModal ? <FlagText text={shareModal.remark} /> : t("servers.shareTitle")}
        subtitle={t("servers.shareSubtitle")}
        maxWidthClass="max-w-md"
      >
        {shareModal && (
          <div className="flex flex-col items-center gap-4">
            <div className="rounded-2xl bg-white p-4 shadow-md">
              <QRCodeSVG value={shareModal.link} size={200} />
            </div>
            <textarea
              readOnly
              rows={3}
              value={shareModal.link}
              className="c2ray-input font-mono text-xs"
            />
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(shareModal.link);
                pushToast(t("servers.toastCopiedShare"), "success");
              }}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-5 py-2 text-xs font-semibold text-white"
            >
              <Copy className="h-3.5 w-3.5" />
              {t("servers.copyShareUri")}
            </button>
          </div>
        )}
      </Modal>

      {/* Comprehensive Tabbed Add / Edit Profile Modal */}
      <ProfileEditorModal
        open={editOpen}
        onClose={() => setEditOpen(false)}
        editingProfile={editingProfile}
        allProfiles={profiles}
        defaultSubscriptionID={
          group !== "all" && group !== "default" ? Number(group) : null
        }
        coreStatus={coreStatus}
        hostOS={hostOS}
        aetherInstalled={Boolean(aetherStatus?.installed)}
        psiphonStatus={psiphonStatus}
        hysteriaInstalled={Boolean(hysteriaStatus?.installed)}
        dnstunnelStatus={dnstunnelStatus}
        dnsPoolsVersion={dnsPoolsVersion}
        onOpenDNSScanner={onOpenDNSScanner}
        aetherScanEvent={aetherScanEvent}
        sniSpoofScanEvent={sniSpoofScanEvent}
        firefoxvpnStatus={firefoxvpnStatus}
        firefoxvpnPingEvent={firefoxvpnPingEvent}
        firefoxvpnRelayEvent={firefoxvpnRelayEvent}
        onRefreshCore={onRefreshCore}
        onSaved={onReload}
      />

      {/* Quick Create Group / Subscription Modal */}
      <GroupFormModal
        open={groupModalOpen}
        onClose={() => setGroupModalOpen(false)}
        onSaved={async (created) => {
          await onReload();
          setGroup(String(created.id));
          setSelectedIDs(new Set());
        }}
      />
    </div>
  );
}
