import { AlertTriangle, CheckCircle2, Info, Radar, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { useI18n } from "../lib/i18n";
import type { CoreStatus, SNISpoofScanEvent } from "../lib/types";
import { SNISpoofScannerPanel } from "./SNISpoofScannerPanel";

export const DIAL_MODE_PROTOCOLS = new Set(["vless", "vmess", "trojan"]);

export type Decoy222Method =
  | "clienthello"
  | "fullhello"
  | "hellostart"
  | "hostname"
  | "hex";

export type Decoy222Drop = "auto" | "auto-ipopt" | "ttl" | "ipopt" | "md5";

export interface Decoy222Options {
  strict: boolean;
  method: Decoy222Method;
  drop: Decoy222Drop;
  ttl: number;
  target: string;
}

const DECOY_METHODS = new Set<Decoy222Method>([
  "clienthello",
  "fullhello",
  "hellostart",
  "hostname",
  "hex",
]);

const DECOY_DROPS = new Set(["auto", "auto-ipopt", "ipopt", "md5"]);

const DECOY_SNI_CHIPS = [
  "chatgpt.com",
  "www.google.com",
  "www.cloudflare.com",
];

const DIAL_MODE_PRESETS = [
  { labelKey: "editor.dialModePresetDefault" as const, value: "" },
  { label: "Decoy222.auto.chatgpt.com", value: "Decoy222.auto.chatgpt.com", highlight: true },
  { label: "oob.0", value: "oob.0" },
  { label: "oob.0,0", value: "oob.0,0" },
  { label: "ttl.10", value: "ttl.10" },
];

export function isDecoy222DialMode(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  return trimmed
    .split(";")
    .some((entry) => entry.toLowerCase().startsWith("decoy222."));
}

function isValidDomain(name: string): boolean {
  if (!name || name.length > 253) return false;
  // Reject IPv4 / IPv6 literals
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(name) || name.includes(":")) {
    return false;
  }
  const labels = name.split(".");
  if (labels.some((l) => !l || l.length > 63)) return false;
  return /^[a-zA-Z0-9.-]+$/.test(name);
}

function isValidHexPayload(hexStr: string): boolean {
  return (
    hexStr.length >= 12 &&
    hexStr.length % 2 === 0 &&
    /^[0-9a-fA-F]+$/.test(hexStr)
  );
}

export function parseDecoy222(raw: string): Decoy222Options | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("Decoy222.")) return null;

  let rest = trimmed.slice("Decoy222.".length);
  let strict = false;
  if (rest.startsWith("strict.")) {
    strict = true;
    rest = rest.slice("strict.".length);
  }

  let method: Decoy222Method = "clienthello";
  const dot1 = rest.indexOf(".");
  if (dot1 < 0) return null;
  const firstWord = rest.slice(0, dot1);
  if (DECOY_METHODS.has(firstWord as Decoy222Method)) {
    method = firstWord as Decoy222Method;
    rest = rest.slice(dot1 + 1);
  }

  const dot2 = rest.indexOf(".");
  if (dot2 < 0) return null;
  const dropWord = rest.slice(0, dot2);
  const target = rest.slice(dot2 + 1);

  let drop: Decoy222Drop;
  let ttl = 10;
  if (DECOY_DROPS.has(dropWord)) {
    drop = dropWord as Decoy222Drop;
  } else {
    const parsed = Number(dropWord);
    if (
      !Number.isInteger(parsed) ||
      parsed < 1 ||
      parsed > 255 ||
      String(parsed) !== dropWord
    ) {
      return null;
    }
    drop = "ttl";
    ttl = parsed;
  }

  if (method === "hex") {
    if (!isValidHexPayload(target)) return null;
  } else if (!isValidDomain(target)) {
    return null;
  }

  return { strict, method, drop, ttl, target };
}

export function buildDecoy222(opts: Decoy222Options): string {
  const parts: string[] = ["Decoy222"];
  if (opts.strict) parts.push("strict");
  if (opts.method && opts.method !== "clienthello") parts.push(opts.method);
  if (opts.drop === "ttl") {
    const clamped = Math.min(255, Math.max(1, Math.round(opts.ttl || 10)));
    parts.push(String(clamped));
  } else {
    parts.push(opts.drop || "auto");
  }
  const target =
    opts.method === "hex"
      ? opts.target.trim()
      : (opts.target.trim() || "chatgpt.com").toLowerCase();
  parts.push(target);
  return parts.join(".");
}

export function validateDialMode(raw: string): { valid: boolean; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true };

  const entries = trimmed.split(";");
  const seen = new Set<string>();
  let hasDecoy = false;

  for (const entry of entries) {
    if (entry.startsWith("Decoy222.")) {
      if (hasDecoy || entries.length > 1) {
        return {
          valid: false,
          error: 'Decoy222 cannot be combined with "oob" or "ttl"',
        };
      }
      if (!parseDecoy222(entry)) {
        return {
          valid: false,
          error:
            "Want Decoy222.[strict.][method.]<auto|auto-ipopt|1..255|ipopt|md5>.<domain|hex>",
        };
      }
      hasDecoy = true;
      seen.add("Decoy222");
      continue;
    }

    const dotIdx = entry.indexOf(".");
    if (dotIdx < 0) {
      return { valid: false, error: `Unsupported dialMode "${entry}"` };
    }
    const head = entry.slice(0, dotIdx);
    const list = entry.slice(dotIdx + 1);
    const match = /^(oob|ttl)(4|6)?$/.exec(head);
    if (!match) {
      return { valid: false, error: `Unsupported dialMode "${head}"` };
    }
    if (hasDecoy) {
      return {
        valid: false,
        error: 'Decoy222 cannot be combined with "oob" or "ttl"',
      };
    }
    const name = match[1];
    const family = match[2] || "";
    const key = name + family;
    if (seen.has(key)) {
      return { valid: false, error: `Duplicate ${key} option` };
    }
    seen.add(key);

    if (!list) {
      return { valid: false, error: `Empty list in "${entry}"` };
    }
    const minVal = name === "ttl" ? 1 : 0;
    for (const part of list.split(",")) {
      if (part === "_") continue;
      const n = Number(part);
      if (
        !part ||
        !Number.isInteger(n) ||
        n < minVal ||
        n > 255 ||
        String(n) !== part
      ) {
        return {
          valid: false,
          error: `Step "${part}" must be _ or ${minVal}..255`,
        };
      }
    }
  }

  for (const name of ["oob", "ttl"]) {
    if (seen.has(name) && (seen.has(`${name}4`) || seen.has(`${name}6`))) {
      return {
        valid: false,
        error: `"${name}" cannot be combined with "${name}4"/"${name}6"`,
      };
    }
  }

  return { valid: true };
}

interface DialModeEditorProps {
  value: string;
  onChange: (next: string) => void;
  network: string;
  security: string;
  hasDialerProxy: boolean;
  finalMaskJSON: string;
  sockoptJSON: string;
  coreStatus?: CoreStatus | null;
  hostOS?: string;
  address?: string;
  scanEvent?: SNISpoofScanEvent | null;
  onApplyScanResult?: (ip: string, domain: string) => void;
}

export function DialModeEditor({
  value,
  onChange,
  network,
  security,
  hasDialerProxy,
  finalMaskJSON,
  sockoptJSON,
  coreStatus,
  hostOS,
  address = "",
  scanEvent,
  onApplyScanResult,
}: DialModeEditorProps) {
  const { t } = useI18n();
  const [scannerOpen, setScannerOpen] = useState(false);
  const [scannerRunning, setScannerRunning] = useState(false);
  const validation = useMemo(() => validateDialMode(value), [value]);
  const isDecoy = useMemo(() => isDecoy222DialMode(value), [value]);
  const parsedDecoy = useMemo<Decoy222Options>(
    () =>
      parseDecoy222(value) ?? {
        strict: false,
        method: "clienthello",
        drop: "auto",
        ttl: 10,
        target: "chatgpt.com",
      },
    [value],
  );

  const sockoptConflicts = useMemo(() => {
    if (!isDecoy || !sockoptJSON.trim()) return false;
    try {
      const parsed = JSON.parse(sockoptJSON) as Record<string, unknown>;
      const tfo = parsed.tcpFastOpen;
      const hasTfo =
        tfo === true || (typeof tfo === "number" && tfo > 0);
      const hasMptcp = parsed.tcpMptcp === true;
      return hasTfo || hasMptcp;
    } catch {
      return false;
    }
  }, [isDecoy, sockoptJSON]);

  const hasFragmentMask = useMemo(
    () => isDecoy && finalMaskJSON.toLowerCase().includes('"fragment"'),
    [isDecoy, finalMaskJSON],
  );

  const normOS = (hostOS || "").toLowerCase();
  const unsupportedOS =
    isDecoy && normOS !== "" && normOS !== "linux" && normOS !== "android";
  const needsPatternihaCore =
    Boolean(value.trim()) && coreStatus?.source !== "patterniha";

  const updateDecoy = (patch: Partial<Decoy222Options>) => {
    const next: Decoy222Options = { ...parsedDecoy, ...patch };
    if (patch.method === "hex" && parsedDecoy.method !== "hex" && !isValidHexPayload(next.target)) {
      next.target = "160301000501";
    } else if (patch.method && patch.method !== "hex" && parsedDecoy.method === "hex" && !isValidDomain(next.target)) {
      next.target = "chatgpt.com";
    }
    onChange(buildDecoy222(next));
  };

  return (
    <div className="space-y-3 border-t border-[var(--border-subtle)] pt-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="text-xs font-semibold text-[var(--text-primary)]">
            {t("editor.dialModeTitle")}
          </div>
          <p className="text-[11px] text-[var(--text-muted)]">
            {t("editor.dialModeDesc")}
          </p>
        </div>

        <div className="flex items-center gap-1.5">
          {onApplyScanResult && (
            <button
              type="button"
              onClick={() => setScannerOpen((v) => !v)}
              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition-colors ${
                scannerOpen
                  ? "border-cyan-500/50 bg-cyan-500/15 text-[var(--brand-primary)]"
                  : "border-cyan-500/35 bg-cyan-500/10 text-[var(--brand-primary)] hover:border-cyan-500/50"
              }`}
            >
              <Radar className={`h-3.5 w-3.5 ${scannerRunning ? "animate-spin" : ""}`} />
              <span>{t("editor.sniScanBtn")}</span>
            </button>
          )}
          {value.trim() ? (
            validation.valid ? (
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-[var(--status-success)]">
                <CheckCircle2 className="h-3 w-3" />
                {isDecoy ? "Decoy222" : "Valid"}
              </span>
            ) : (
              <span
                title={validation.error}
                className="inline-flex items-center gap-1 rounded-full bg-red-500/15 px-2 py-0.5 text-[10px] font-semibold text-[var(--status-danger)]"
              >
                <ShieldAlert className="h-3 w-3" />
                Invalid
              </span>
            )
          ) : (
            <span className="rounded-full bg-[var(--bg-muted)] px-2 py-0.5 text-[10px] font-medium text-[var(--text-muted)]">
              {t("common.default")}
            </span>
          )}

          {value.trim() && (
            <button
              type="button"
              onClick={() => onChange("")}
              className="rounded-lg border border-red-500/20 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-[var(--status-danger)]"
            >
              {t("common.clear")}
            </button>
          )}
        </div>
      </div>

      {/* PattNG v2.4.6-P82 presets */}
      <div className="flex flex-wrap gap-1.5">
        {DIAL_MODE_PRESETS.map((preset) => {
          const label = preset.labelKey ? t(preset.labelKey) : preset.label;
          const active = value.trim() === preset.value;
          return (
            <button
              key={preset.value || "__default"}
              type="button"
              onClick={() => onChange(preset.value)}
              className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                active
                  ? "border-cyan-500/50 bg-cyan-500/15 text-[var(--brand-primary)]"
                  : preset.highlight
                    ? "border-cyan-500/30 bg-cyan-500/8 text-[var(--brand-primary)] hover:border-cyan-500/50"
                    : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              {label}
            </button>
          );
        })}
      </div>

      {/* Raw dialMode string */}
      <input
        type="text"
        name="dial_mode"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="Decoy222.auto.chatgpt.com or oob.0,0;ttl.10"
        autoCorrect="off"
        autoCapitalize="none"
        spellCheck={false}
        className="c2ray-input font-mono text-xs"
      />

      {!validation.valid && validation.error && (
        <p className="text-[11px] font-medium text-[var(--status-danger)]">
          {validation.error}
        </p>
      )}

      {onApplyScanResult && (
        <SNISpoofScannerPanel
          open={scannerOpen}
          currentAddress={address}
          currentDecoySNI={isDecoy ? parsedDecoy.target : ""}
          scanEvent={scanEvent}
          onApply={onApplyScanResult}
          onScanningChange={setScannerRunning}
        />
      )}

      {/* Interactive Decoy222 SNI-Spoofing Builder */}
      {isDecoy && (
        <div className="space-y-3 rounded-2xl border border-cyan-500/25 bg-cyan-500/6 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[var(--text-primary)]">
              {t("editor.decoyBuilderTitle")}
            </span>
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] font-medium text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={parsedDecoy.strict}
                onChange={(e) => updateDecoy({ strict: e.target.checked })}
              />
              <span>{t("editor.decoyStrictMode")}</span>
            </label>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {t("editor.decoyMethodLabel")}
              <select
                value={parsedDecoy.method}
                onChange={(e) =>
                  updateDecoy({ method: e.target.value as Decoy222Method })
                }
                className="c2ray-input mt-1 text-xs"
              >
                <option value="clienthello">clienthello ({t("common.default")})</option>
                <option value="fullhello">fullhello</option>
                <option value="hellostart">hellostart</option>
                <option value="hostname">hostname</option>
                <option value="hex">hex</option>
              </select>
            </label>

            <div className="grid grid-cols-3 gap-2">
              <label
                className={`block text-xs font-medium text-[var(--text-secondary)] ${
                  parsedDecoy.drop === "ttl" ? "col-span-2" : "col-span-3"
                }`}
              >
                {t("editor.decoyDropLabel")}
                <select
                  value={parsedDecoy.drop}
                  onChange={(e) =>
                    updateDecoy({ drop: e.target.value as Decoy222Drop })
                  }
                  className="c2ray-input mt-1 text-xs"
                >
                  <option value="auto">auto</option>
                  <option value="auto-ipopt">auto-ipopt</option>
                  <option value="ttl">TTL (1..255)</option>
                  <option value="ipopt">ipopt (IPv4)</option>
                  <option value="md5">md5</option>
                </select>
              </label>

              {parsedDecoy.drop === "ttl" && (
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  TTL
                  <input
                    type="number"
                    min={1}
                    max={255}
                    value={parsedDecoy.ttl}
                    onChange={(e) =>
                      updateDecoy({
                        ttl: Math.min(255, Math.max(1, Number(e.target.value) || 1)),
                      })
                    }
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
              )}
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-[var(--text-secondary)]">
              {parsedDecoy.method === "hex"
                ? t("editor.decoyHexLabel")
                : t("editor.decoySniLabel")}
              <input
                type="text"
                value={parsedDecoy.target}
                onChange={(e) => updateDecoy({ target: e.target.value })}
                placeholder={
                  parsedDecoy.method === "hex" ? "160301000501..." : "chatgpt.com"
                }
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                className="c2ray-input mt-1 font-mono text-xs"
              />
            </label>

            {parsedDecoy.method !== "hex" && (
              <div className="flex flex-wrap gap-1.5">
                {DECOY_SNI_CHIPS.map((sniHost) => (
                  <button
                    key={sniHost}
                    type="button"
                    onClick={() => updateDecoy({ target: sniHost })}
                    className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[10px] text-[var(--text-secondary)] hover:border-cyan-500/40 hover:text-[var(--brand-primary)]"
                  >
                    {sniHost}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Contextual Warnings */}
      {unsupportedOS && (
        <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
          <span>{t("editor.decoyLinuxOnlyWarn", { os: hostOS || "" })}</span>
        </div>
      )}

      {needsPatternihaCore && (
        <div className="flex items-start gap-2 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-[11px] text-[var(--text-secondary)]">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--brand-primary)]" />
          <span>{t("editor.dialModePatternihaCoreNote")}</span>
        </div>
      )}

      {isDecoy && network === "kcp" && (
        <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
          <span>{t("editor.decoyTcpOnlyWarn")}</span>
        </div>
      )}

      {isDecoy && security === "none" && network !== "kcp" && (
        <div className="flex items-start gap-2 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-[11px] text-[var(--text-secondary)]">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--brand-primary)]" />
          <span>{t("editor.decoyTlsNote")}</span>
        </div>
      )}

      {isDecoy && hasDialerProxy && (
        <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
          <span>{t("editor.decoyDialerProxyWarn")}</span>
        </div>
      )}

      {hasFragmentMask && (
        <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
          <span>{t("editor.decoyFragmentMaskWarn")}</span>
        </div>
      )}

      {sockoptConflicts && (
        <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
          <span>{t("editor.decoyTfoMptcpWarn")}</span>
        </div>
      )}
    </div>
  );
}
