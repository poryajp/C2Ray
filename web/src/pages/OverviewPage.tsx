import {
  ArrowUpRight,
  CheckCircle2,
  Database,
  Globe,
  Layers,
  Radio,
  Shield,
  Sparkles,
  Wifi,
} from "lucide-react";
import { motion } from "motion/react";
import type { BootstrapResponse, HealthResponse, NavSection } from "../lib/types";

interface OverviewPageProps {
  bootstrap: BootstrapResponse | null;
  health: HealthResponse | null;
  onNavigate: (section: NavSection) => void;
}

const ROADMAP = [
  { phase: 0, title: "Foundation & Shell", desc: "Go + SQLite WAL + React UI + ARM64 Docker", status: "ready" as const },
  { phase: 1, title: "Xray Engine & Updater", desc: "Subprocess runner, gRPC stats & Geo updater", status: "next" as const },
  { phase: 2, title: "Profiles & Subscriptions", desc: "VLESS, VMess, Trojan, SS, QR & Regex filters", status: "planned" as const },
  { phase: 3, title: "Full Server Table & Auth", desc: "Virtual table, password lock & live logs", status: "planned" as const },
  { phase: 4, title: "Health & Speed Tests", desc: "TCPing, Real Delay & Cloudflare speed test", status: "planned" as const },
  { phase: 5, title: "Routing, DNS, Fragment & Mux", desc: "Iran bypass rules, DoH/DoT & Fragment", status: "planned" as const },
  { phase: 6, title: "Failover & Balancers", desc: "Auto-switch, Xray observatory & scheduler", status: "planned" as const },
  { phase: 7, title: "Docker ARM64 Hardening", desc: "Multi-arch Buildx, auto-bootstrap & GHCR", status: "planned" as const },
  { phase: 8, title: "Container TUN Mode", desc: "Native TUN + policy routing inside Docker", status: "planned" as const },
  { phase: 9, title: "Polish & Extras", desc: "Backup/restore, shortcuts & API tokens", status: "planned" as const },
];

export function OverviewPage({
  bootstrap,
  health,
  onNavigate,
}: OverviewPageProps) {
  const inbounds = bootstrap?.settings.inbounds;
  const geo = bootstrap?.settings.geo;
  const ver = bootstrap?.version;

  const cards = [
    {
      title: "SOCKS5 Inbound",
      value: `:${inbounds?.socks_port ?? 1088}`,
      subtitle: `${inbounds?.socks_udp ? "TCP + UDP enabled" : "TCP only"} · ${inbounds?.socks_auth ? "Auth required" : "No password"}`,
      badge: "tun2socks ready",
      icon: Radio,
      accent: "from-cyan-500/20 to-sky-500/5 text-[var(--brand-primary)]",
    },
    {
      title: "HTTP Proxy Inbound",
      value: `:${inbounds?.http_port ?? 1089}`,
      subtitle: `${inbounds?.allow_lan ? "Allow LAN (0.0.0.0)" : "Localhost only"} · Sniffing ${inbounds?.sniffing_enabled ? "On" : "Off"}`,
      badge: "Active config",
      icon: Wifi,
      accent: "from-indigo-500/20 to-violet-500/5 text-[var(--brand-secondary)]",
    },
    {
      title: "Geo Rules Source",
      value: "Iran-v2ray-rules",
      subtitle: geo?.source ?? "chocolate4u/Iran-v2ray-rules",
      badge: "Default preset",
      icon: Globe,
      accent: "from-emerald-500/20 to-teal-500/5 text-[var(--status-success)]",
    },
    {
      title: "Storage & Runtime",
      value: health?.db === "ok" ? "SQLite WAL" : "Connecting...",
      subtitle: ver ? `${ver.go_version} · ${ver.os}/${ver.arch}` : "Loading platform...",
      badge: ver ? `v${ver.version}` : "v0.1.0",
      icon: Database,
      accent: "from-amber-500/20 to-orange-500/5 text-[var(--status-warning)]",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Hero telemetry banner */}
      <motion.section
        initial={{ opacity: 0, y: 14 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
        className="glass-elevated relative overflow-hidden rounded-3xl p-6 sm:p-8"
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-24 -right-24 h-64 w-64 rounded-full bg-cyan-500/15 blur-3xl"
        />
        <div className="relative z-10 flex flex-col justify-between gap-6 lg:flex-row lg:items-center">
          <div className="max-w-2xl space-y-3">
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/25 bg-cyan-500/10 px-3 py-1 text-xs font-semibold text-[var(--brand-primary)]">
              <Sparkles className="h-3.5 w-3.5" />
              <span>Phase 0 Foundation Ready · Built for Raspberry Pi ARM64</span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)] sm:text-3xl">
              c2ray Control Plane
            </h1>
            <p className="text-sm leading-relaxed text-[var(--text-secondary)]">
              A lightweight Go + Xray-core web workspace engineered as a modern
              Docker-native alternative to v2rayN. Persisted in pure-Go SQLite
              with preconfigured{" "}
              <span className="font-semibold text-[var(--text-primary)]">
                SOCKS5 UDP (:1088)
              </span>{" "}
              for <code className="rounded bg-[var(--bg-muted)] px-1.5 py-0.5 text-xs">tun2socks</code>{" "}
              and{" "}
              <span className="font-semibold text-[var(--text-primary)]">
                HTTP (:1089)
              </span>{" "}
              inbounds.
            </p>
          </div>

          <div className="flex flex-wrap gap-3">
            <motion.button
              type="button"
              whileHover={{ y: -2 }}
              whileTap={{ scale: 0.98 }}
              onClick={() => onNavigate("settings")}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 transition-opacity hover:opacity-95"
            >
              <span>Inspect Seeded Settings</span>
              <ArrowUpRight className="h-4 w-4" />
            </motion.button>
            <motion.button
              type="button"
              whileHover={{ y: -2 }}
              whileTap={{ scale: 0.98 }}
              onClick={() => onNavigate("core")}
              className="inline-flex items-center gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-muted)] px-4 py-2.5 text-sm font-semibold text-[var(--text-primary)] transition-colors hover:border-cyan-500/40"
            >
              <Shield className="h-4 w-4 text-[var(--brand-primary)]" />
              <span>Phase 1 Preview</span>
            </motion.button>
          </div>
        </div>
      </motion.section>

      {/* Staggered KPI grid */}
      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((card, idx) => {
          const Icon = card.icon;
          return (
            <motion.div
              key={card.title}
              initial={{ opacity: 0, y: 16 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{
                duration: 0.4,
                delay: 0.06 * idx,
                ease: [0.22, 1, 0.36, 1],
              }}
              whileHover={{ y: -3 }}
              className="glass-surface group relative overflow-hidden rounded-2xl p-5 transition-colors hover:border-[var(--border-strong)]"
            >
              <div className="flex items-start justify-between gap-3">
                <div
                  className={`flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br ${card.accent} ring-1 ring-inset ring-[var(--border-subtle)]`}
                >
                  <Icon className="h-5 w-5" />
                </div>
                <span className="rounded-lg bg-[var(--bg-muted)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)]">
                  {card.badge}
                </span>
              </div>
              <div className="mt-4 space-y-1">
                <p className="text-xs font-medium text-[var(--text-muted)]">
                  {card.title}
                </p>
                <p className="tabular-nums text-xl font-bold tracking-tight text-[var(--text-primary)]">
                  {card.value}
                </p>
                <p className="truncate text-xs text-[var(--text-secondary)]">
                  {card.subtitle}
                </p>
              </div>
            </motion.div>
          );
        })}
      </section>

      {/* Build Roadmap */}
      <motion.section
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, delay: 0.2 }}
        className="glass-surface rounded-3xl p-6"
      >
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Layers className="h-5 w-5 text-[var(--brand-primary)]" />
            <div>
              <h2 className="text-base font-semibold text-[var(--text-primary)]">
                Incremental Build Roadmap
              </h2>
              <p className="text-xs text-[var(--text-muted)]">
                Each milestone ships testable backend + UI capabilities
              </p>
            </div>
          </div>
          <span className="tabular-nums rounded-full border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-3 py-1 text-xs font-medium text-[var(--text-secondary)]">
            1 / 10 Complete
          </span>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          {ROADMAP.map((item, idx) => {
            const isReady = item.status === "ready";
            const isNext = item.status === "next";
            return (
              <motion.div
                key={item.phase}
                initial={{ opacity: 0, x: -8 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ duration: 0.3, delay: 0.03 * idx }}
                className={`flex items-start gap-3.5 rounded-2xl border p-3.5 transition-colors ${
                  isReady
                    ? "border-emerald-500/35 bg-emerald-500/8"
                    : isNext
                      ? "border-cyan-500/40 bg-cyan-500/8"
                      : "border-[var(--border-subtle)] bg-[var(--bg-muted)]"
                }`}
              >
                <div
                  className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-xs font-bold tabular-nums ${
                    isReady
                      ? "bg-emerald-500/20 text-[var(--status-success)]"
                      : isNext
                        ? "bg-cyan-500/20 text-[var(--brand-primary)]"
                        : "bg-[var(--bg-surface)] text-[var(--text-muted)]"
                  }`}
                >
                  {isReady ? <CheckCircle2 className="h-4 w-4" /> : `P${item.phase}`}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="truncate text-sm font-semibold text-[var(--text-primary)]">
                      {item.title}
                    </h3>
                    {isReady && (
                      <span className="rounded-md bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-[var(--status-success)]">
                        Active
                      </span>
                    )}
                    {isNext && (
                      <span className="rounded-md bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-[var(--brand-primary)]">
                        Up Next
                      </span>
                    )}
                  </div>
                  <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                    {item.desc}
                  </p>
                </div>
              </motion.div>
            );
          })}
        </div>
      </motion.section>
    </div>
  );
}
