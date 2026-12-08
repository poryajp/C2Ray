import { Check, ChevronDown } from "lucide-react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import { CORE_THEME, type CoreId } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import { CoreIcon } from "./CoreIcons";

export interface ProtocolOption {
  value: string;
  label: string;
  cores: CoreId[];
  group: "xray" | "companion";
}

export const PROTOCOL_OPTIONS: ProtocolOption[] = [
  { value: "vless", label: "VLESS", cores: ["xray"], group: "xray" },
  { value: "vmess", label: "VMess", cores: ["xray"], group: "xray" },
  { value: "trojan", label: "Trojan", cores: ["xray"], group: "xray" },
  { value: "shadowsocks", label: "Shadowsocks (incl. 2022)", cores: ["xray"], group: "xray" },
  { value: "hysteria2", label: "Hysteria2", cores: ["xray", "hysteria"], group: "xray" },
  { value: "wireguard", label: "WireGuard (Xray)", cores: ["xray"], group: "xray" },
  { value: "socks", label: "SOCKS5", cores: ["xray"], group: "xray" },
  { value: "http", label: "HTTP / HTTPS", cores: ["xray"], group: "xray" },
  { value: "custom", label: "Custom Full Xray JSON", cores: ["xray"], group: "xray" },
  { value: "aether", label: "Aether (WARP / MASQUE)", cores: ["aether"], group: "companion" },
  { value: "psiphon", label: "Psiphon (psiphon-tunnel-core)", cores: ["psiphon"], group: "companion" },
  { value: "dnstunnel", label: "DNS Tunnel (Cotten / Master / Storm / Soar)", cores: ["dnstunnel"], group: "companion" },
  { value: "firefoxvpn", label: "Firefox VPN (arman-vpn-core)", cores: ["firefoxvpn"], group: "companion" },
];

const CORE_LABEL: Record<CoreId, string> = {
  xray: "Xray-core",
  aether: "Aether",
  psiphon: "Psiphon",
  hysteria: "Hysteria 2",
  dnstunnel: "DNS Tunnel",
  firefoxvpn: "Firefox VPN",
};

interface ProtocolSelectProps {
  value: string;
  onChange: (value: string) => void;
  ariaLabel?: string;
}

export function ProtocolSelect({ value, onChange, ariaLabel }: ProtocolSelectProps) {
  const { t } = useI18n();
  const prefersReducedMotion = useReducedMotion();
  const [open, setOpen] = useState(false);
  const [flipUp, setFlipUp] = useState(false);
  const [highlightIdx, setHighlightIdx] = useState(() =>
    Math.max(0, PROTOCOL_OPTIONS.findIndex((o) => o.value === value)),
  );
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const listId = useId();

  const selected =
    PROTOCOL_OPTIONS.find((o) => o.value === value) ?? PROTOCOL_OPTIONS[0];

  useEffect(() => {
    const idx = PROTOCOL_OPTIONS.findIndex((o) => o.value === value);
    if (idx >= 0) setHighlightIdx(idx);
  }, [value]);

  useEffect(() => {
    if (!open) return;
    if (triggerRef.current) {
      const rect = triggerRef.current.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom;
      setFlipUp(spaceBelow < 290 && rect.top > 290);
    }
    const onMouseDown = (e: MouseEvent) => {
      if (!rootRef.current?.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onMouseDown);
    return () => document.removeEventListener("mousedown", onMouseDown);
  }, [open]);

  function selectByIndex(idx: number) {
    const opt = PROTOCOL_OPTIONS[idx];
    if (!opt) return;
    onChange(opt.value);
    setOpen(false);
    triggerRef.current?.focus();
  }

  function handleKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      setHighlightIdx((i) => (i + 1) % PROTOCOL_OPTIONS.length);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      setHighlightIdx((i) => (i - 1 + PROTOCOL_OPTIONS.length) % PROTOCOL_OPTIONS.length);
    } else if (e.key === "Home" && open) {
      e.preventDefault();
      setHighlightIdx(0);
    } else if (e.key === "End" && open) {
      e.preventDefault();
      setHighlightIdx(PROTOCOL_OPTIONS.length - 1);
    } else if ((e.key === "Enter" || e.key === " ") && open) {
      e.preventDefault();
      selectByIndex(highlightIdx);
    } else if (e.key === "Escape" && open) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
    }
  }

  const xrayGroup = PROTOCOL_OPTIONS.filter((o) => o.group === "xray");
  const companionGroup = PROTOCOL_OPTIONS.filter((o) => o.group === "companion");

  function renderOption(opt: ProtocolOption) {
    const idx = PROTOCOL_OPTIONS.indexOf(opt);
    const isSelected = opt.value === selected.value;
    const isHighlighted = idx === highlightIdx;
    return (
      <button
        key={opt.value}
        type="button"
        role="option"
        aria-selected={isSelected}
        onMouseEnter={() => setHighlightIdx(idx)}
        onClick={() => selectByIndex(idx)}
        className={`flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-2 text-left text-xs transition-colors ${
          isSelected
            ? "bg-cyan-500/14 font-semibold text-[var(--text-primary)]"
            : isHighlighted
              ? "bg-[var(--bg-muted)] text-[var(--text-primary)]"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-muted)] hover:text-[var(--text-primary)]"
        }`}
      >
        <span className="flex min-w-0 items-center gap-2">
          <Check
            className={`h-3.5 w-3.5 shrink-0 ${
              isSelected ? "text-[var(--brand-primary)] opacity-100" : "opacity-0"
            }`}
          />
          <span className="truncate">{opt.label}</span>
        </span>
        <span className="flex shrink-0 items-center gap-1">
          {opt.cores.map((coreId) => (
            <span
              key={coreId}
              title={CORE_LABEL[coreId]}
              className={`inline-flex items-center justify-center rounded-md px-1.5 py-0.5 ${CORE_THEME[coreId].badge}`}
            >
              <CoreIcon name={coreId} className="h-3.5 w-3.5" />
            </span>
          ))}
        </span>
      </button>
    );
  }

  return (
    <div ref={rootRef} className="relative mt-1">
      <button
        ref={triggerRef}
        type="button"
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={handleKeyDown}
        className="c2ray-input flex items-center justify-between gap-2 text-left"
      >
        <span className="truncate font-medium text-[var(--text-primary)]">
          {selected.label}
        </span>
        <span className="flex shrink-0 items-center gap-1.5">
          {selected.cores.map((coreId) => (
            <span
              key={coreId}
              title={CORE_LABEL[coreId]}
              className={`inline-flex items-center justify-center rounded-md px-1.5 py-0.5 ${CORE_THEME[coreId].badge}`}
            >
              <CoreIcon name={coreId} className="h-3.5 w-3.5" />
            </span>
          ))}
          <ChevronDown
            className={`h-4 w-4 text-[var(--text-muted)] transition-transform ${
              open ? "rotate-180" : ""
            }`}
          />
        </span>
      </button>

      <AnimatePresence>
        {open && (
          <motion.div
            ref={listRef}
            id={listId}
            role="listbox"
            initial={
              prefersReducedMotion
                ? { opacity: 0 }
                : { opacity: 0, y: flipUp ? 4 : -4, scale: 0.985 }
            }
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={
              prefersReducedMotion
                ? { opacity: 0 }
                : { opacity: 0, y: flipUp ? 4 : -4, scale: 0.985 }
            }
            transition={{
              duration: prefersReducedMotion ? 0.08 : 0.14,
              ease: [0.22, 1, 0.36, 1],
            }}
            className={`custom-scroll glass-elevated absolute right-0 left-0 z-50 max-h-72 overflow-y-auto rounded-2xl border border-[var(--border-strong)] p-1.5 shadow-2xl ${
              flipUp ? "bottom-full mb-1.5" : "top-full mt-1.5"
            }`}
          >
            <div className="px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-[var(--text-muted)]">
              {t("editor.protoGroupXray")}
            </div>
            <div className="space-y-0.5">{xrayGroup.map(renderOption)}</div>

            <div className="mt-1.5 border-t border-[var(--border-subtle)] px-2.5 pt-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-[var(--text-muted)]">
              {t("editor.protoGroupCompanion")}
            </div>
            <div className="space-y-0.5">{companionGroup.map(renderOption)}</div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
