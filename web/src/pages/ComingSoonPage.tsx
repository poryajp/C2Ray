import { Check, Cpu, Route, Rss, Sparkles, Terminal } from "lucide-react";
import { motion } from "motion/react";

interface ComingSoonPageProps {
  section: "subscriptions" | "routing" | "core" | "logs";
}

const SECTION_META = {
  core: {
    phase: "Phase 1",
    title: "Xray Core & Geo Updater",
    subtitle:
      "Install, update, downgrade, and monitor Xray-core + Iran-v2ray-rules directly from the web UI.",
    icon: Cpu,
    features: [
      "Fetch XTLS/Xray-core releases (linux-arm64-v8a / windows-64) with SHA verification",
      "Download via c2ray's own SOCKS proxy or mirror for restricted networks",
      "Update geoip.dat & geosite.dat from chocolate4u/Iran-v2ray-rules",
      "Real-time gRPC Stats API throughput & subprocess crash recovery",
    ],
  },
  subscriptions: {
    phase: "Phase 2",
    title: "Subscriptions & Link Importer",
    subtitle:
      "Manage multi-tab server groups, share links, QR codes, and scheduled refreshes.",
    icon: Rss,
    features: [
      "Full VLESS (Reality, XHTTP, WS, gRPC, Vision), VMess, Trojan, SS & WireGuard parser",
      "Subscription-Userinfo parsing for remaining traffic & expiry countdown",
      "Regex include/exclude filters, deduplication, and test-result preservation",
      "Batch import via clipboard, text file, or QR image upload",
    ],
  },
  logs: {
    phase: "Phase 3",
    title: "Live Telemetry & Logs",
    subtitle:
      "Stream real-time Xray-core and c2ray control-plane logs over WebSocket.",
    icon: Terminal,
    features: [
      "Zero-reload WebSocket log stream with ring buffer history",
      "Filter by severity level (debug, info, warning, error)",
      "Pause stream, search keywords, and copy diagnostic bundles",
      "Protected behind Argon2id password authentication",
    ],
  },
  routing: {
    phase: "Phase 5",
    title: "Routing, DNS, Fragment & Mux",
    subtitle:
      "v2rayN-grade routing modes, Iran bypass presets, custom DNS, and censorship circumvention.",
    icon: Route,
    features: [
      "Global, Rule, and Direct modes with drag-and-drop rule ordering",
      "One-click Bypass Iran preset (geosite:ir, geoip:ir, geoip:private)",
      "Split DoH/DoT/UDP DNS for proxy vs direct traffic",
      "TLS Fragment (sockopt.dialerProxy), Mux & final Xray JSON inspector",
    ],
  },
} as const;

export function ComingSoonPage({ section }: ComingSoonPageProps) {
  const meta = SECTION_META[section];
  const Icon = meta.icon;

  return (
    <motion.div
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
      className="glass-elevated relative overflow-hidden rounded-3xl p-6 sm:p-8"
    >
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-20 right-0 h-56 w-56 rounded-full bg-indigo-500/15 blur-3xl"
      />
      <div className="relative z-10 max-w-2xl space-y-6">
        <div className="flex items-center gap-3">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-cyan-500/20 to-indigo-500/20 text-[var(--brand-primary)] ring-1 ring-cyan-500/30">
            <Icon className="h-6 w-6" />
          </div>
          <div>
            <span className="inline-flex items-center gap-1 rounded-full bg-cyan-500/12 px-2.5 py-0.5 text-[11px] font-semibold text-[var(--brand-primary)]">
              <Sparkles className="h-3 w-3" />
              Scheduled for {meta.phase}
            </span>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-[var(--text-primary)]">
              {meta.title}
            </h1>
          </div>
        </div>

        <p className="text-sm leading-relaxed text-[var(--text-secondary)]">
          {meta.subtitle}
        </p>

        <ul className="space-y-3">
          {meta.features.map((feat, idx) => (
            <motion.li
              key={feat}
              initial={{ opacity: 0, x: -10 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ duration: 0.3, delay: 0.06 * idx }}
              className="flex items-start gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] p-3.5 text-sm text-[var(--text-primary)]"
            >
              <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-500/15 text-[var(--brand-primary)]">
                <Check className="h-3.5 w-3.5" />
              </span>
              <span>{feat}</span>
            </motion.li>
          ))}
        </ul>
      </div>
    </motion.div>
  );
}
