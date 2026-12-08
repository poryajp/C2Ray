import type { Profile } from "./types";

export type CoreId =
  | "xray"
  | "aether"
  | "psiphon"
  | "hysteria"
  | "dnstunnel"
  | "firefoxvpn";

export type CoreAccentId = CoreId | "geo";

export interface CoreThemeTokens {
  id: CoreAccentId;
  colorName: string;
  accentHex: string;
  progressClass: string;
  topBar: string;
  iconBox: string;
  iconBoxActive: string;
  iconColor: string;
  badge: string;
  badgeSolid: string;
  selectedCard: string;
  hoverBorder: string;
  buttonGradient: string;
  outlineButton: string;
  rowActiveBg: string;
  tabAccentVar: string;
  logBadge: string;
  dot: string;
}

export const CORE_THEME: Record<CoreAccentId, CoreThemeTokens> = {
  xray: {
    id: "xray",
    colorName: "Cyan",
    accentHex: "#06b6d4",
    progressClass: "c2ray-progress-xray",
    topBar: "bg-gradient-to-r from-cyan-500 via-sky-500 to-cyan-400",
    iconBox:
      "bg-cyan-500/12 text-cyan-700 ring-1 ring-cyan-500/25 dark:bg-cyan-500/12 dark:text-cyan-300 dark:ring-cyan-400/25",
    iconBoxActive:
      "bg-cyan-500/20 text-cyan-700 ring-1 ring-cyan-500/40 dark:bg-cyan-500/18 dark:text-cyan-300 dark:ring-cyan-400/40",
    iconColor: "text-cyan-600 dark:text-cyan-400",
    badge:
      "bg-cyan-500/15 text-cyan-800 ring-1 ring-cyan-500/25 dark:bg-cyan-500/15 dark:text-cyan-300 dark:ring-cyan-400/25",
    badgeSolid:
      "bg-cyan-500/22 text-cyan-900 ring-1 ring-cyan-500/35 dark:bg-cyan-500/22 dark:text-cyan-200 dark:ring-cyan-400/35",
    selectedCard:
      "border-cyan-500/85 bg-cyan-500/12 shadow-xl shadow-cyan-500/20 ring-2 ring-cyan-500/45 dark:border-cyan-400/80 dark:bg-cyan-500/16 dark:ring-cyan-400/45 dark:shadow-cyan-500/25",
    hoverBorder: "hover:border-cyan-500/55 dark:hover:border-cyan-400/55",
    buttonGradient:
      "bg-gradient-to-r from-cyan-500 to-sky-500 text-white shadow-md shadow-cyan-500/20",
    outlineButton:
      "border-cyan-500/40 bg-cyan-500/12 text-cyan-800 hover:bg-cyan-500/20 dark:border-cyan-400/35 dark:bg-cyan-500/10 dark:text-cyan-300",
    rowActiveBg: "bg-cyan-500/8",
    tabAccentVar: "#06b6d4",
    logBadge: "bg-cyan-500/25 text-cyan-300 ring-1 ring-cyan-500/30",
    dot: "bg-cyan-500",
  },
  aether: {
    id: "aether",
    colorName: "Violet",
    accentHex: "#8b5cf6",
    progressClass: "c2ray-progress-aether",
    topBar: "bg-gradient-to-r from-violet-500 via-purple-500 to-indigo-500",
    iconBox:
      "bg-violet-500/12 text-violet-700 ring-1 ring-violet-500/25 dark:bg-violet-500/12 dark:text-violet-300 dark:ring-violet-400/25",
    iconBoxActive:
      "bg-violet-500/20 text-violet-700 ring-1 ring-violet-500/40 dark:bg-violet-500/18 dark:text-violet-300 dark:ring-violet-400/40",
    iconColor: "text-violet-600 dark:text-violet-400",
    badge:
      "bg-violet-500/15 text-violet-800 ring-1 ring-violet-500/25 dark:bg-violet-500/15 dark:text-violet-300 dark:ring-violet-400/25",
    badgeSolid:
      "bg-violet-500/22 text-violet-900 ring-1 ring-violet-500/35 dark:bg-violet-500/22 dark:text-violet-200 dark:ring-violet-400/35",
    selectedCard:
      "border-violet-500/85 bg-violet-500/12 shadow-xl shadow-violet-500/20 ring-2 ring-violet-500/45 dark:border-violet-400/80 dark:bg-violet-500/16 dark:ring-violet-400/45 dark:shadow-violet-500/25",
    hoverBorder: "hover:border-violet-500/55 dark:hover:border-violet-400/55",
    buttonGradient:
      "bg-gradient-to-r from-violet-500 to-purple-600 text-white shadow-md shadow-violet-500/20",
    outlineButton:
      "border-violet-500/40 bg-violet-500/12 text-violet-800 hover:bg-violet-500/20 dark:border-violet-400/35 dark:bg-violet-500/10 dark:text-violet-300",
    rowActiveBg: "bg-violet-500/8",
    tabAccentVar: "#8b5cf6",
    logBadge: "bg-violet-500/25 text-violet-300 ring-1 ring-violet-500/30",
    dot: "bg-violet-500",
  },
  psiphon: {
    id: "psiphon",
    colorName: "Pink",
    accentHex: "#ec4899",
    progressClass: "c2ray-progress-psiphon",
    topBar: "bg-gradient-to-r from-pink-500 via-fuchsia-500 to-rose-500",
    iconBox:
      "bg-pink-500/12 text-pink-700 ring-1 ring-pink-500/25 dark:bg-pink-500/12 dark:text-pink-300 dark:ring-pink-400/25",
    iconBoxActive:
      "bg-pink-500/20 text-pink-700 ring-1 ring-pink-500/40 dark:bg-pink-500/18 dark:text-pink-300 dark:ring-pink-400/40",
    iconColor: "text-pink-600 dark:text-pink-400",
    badge:
      "bg-pink-500/15 text-pink-800 ring-1 ring-pink-500/25 dark:bg-pink-500/15 dark:text-pink-300 dark:ring-pink-400/25",
    badgeSolid:
      "bg-pink-500/22 text-pink-900 ring-1 ring-pink-500/35 dark:bg-pink-500/22 dark:text-pink-200 dark:ring-pink-400/35",
    selectedCard:
      "border-pink-500/85 bg-pink-500/12 shadow-xl shadow-pink-500/20 ring-2 ring-pink-500/45 dark:border-pink-400/80 dark:bg-pink-500/16 dark:ring-pink-400/45 dark:shadow-pink-500/25",
    hoverBorder: "hover:border-pink-500/55 dark:hover:border-pink-400/55",
    buttonGradient:
      "bg-gradient-to-r from-pink-500 to-fuchsia-600 text-white shadow-md shadow-pink-500/20",
    outlineButton:
      "border-pink-500/40 bg-pink-500/12 text-pink-800 hover:bg-pink-500/20 dark:border-pink-400/35 dark:bg-pink-500/10 dark:text-pink-300",
    rowActiveBg: "bg-pink-500/8",
    tabAccentVar: "#ec4899",
    logBadge: "bg-pink-500/25 text-pink-300 ring-1 ring-pink-500/30",
    dot: "bg-pink-500",
  },
  hysteria: {
    id: "hysteria",
    colorName: "Amber",
    accentHex: "#f59e0b",
    progressClass: "c2ray-progress-hysteria",
    topBar: "bg-gradient-to-r from-amber-500 via-yellow-500 to-amber-400",
    iconBox:
      "bg-amber-500/14 text-amber-800 ring-1 ring-amber-500/30 dark:bg-amber-500/12 dark:text-amber-300 dark:ring-amber-400/25",
    iconBoxActive:
      "bg-amber-500/22 text-amber-800 ring-1 ring-amber-500/45 dark:bg-amber-500/20 dark:text-amber-300 dark:ring-amber-400/40",
    iconColor: "text-amber-600 dark:text-amber-400",
    badge:
      "bg-amber-500/18 text-amber-900 ring-1 ring-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300 dark:ring-amber-400/25",
    badgeSolid:
      "bg-amber-500/24 text-amber-950 ring-1 ring-amber-500/40 dark:bg-amber-500/22 dark:text-amber-200 dark:ring-amber-400/35",
    selectedCard:
      "border-amber-500/85 bg-amber-500/12 shadow-xl shadow-amber-500/20 ring-2 ring-amber-500/45 dark:border-amber-400/80 dark:bg-amber-500/16 dark:ring-amber-400/45 dark:shadow-amber-500/25",
    hoverBorder: "hover:border-amber-500/55 dark:hover:border-amber-400/55",
    buttonGradient:
      "bg-gradient-to-r from-amber-500 to-yellow-500 text-white shadow-md shadow-amber-500/20",
    outlineButton:
      "border-amber-500/45 bg-amber-500/12 text-amber-900 hover:bg-amber-500/22 dark:border-amber-400/35 dark:bg-amber-500/10 dark:text-amber-300",
    rowActiveBg: "bg-amber-500/8",
    tabAccentVar: "#f59e0b",
    logBadge: "bg-amber-500/25 text-amber-300 ring-1 ring-amber-500/30",
    dot: "bg-amber-500",
  },
  dnstunnel: {
    id: "dnstunnel",
    colorName: "Blue",
    accentHex: "#3b82f6",
    progressClass: "c2ray-progress-dnstunnel",
    topBar: "bg-gradient-to-r from-blue-500 via-indigo-500 to-blue-400",
    iconBox:
      "bg-blue-500/12 text-blue-700 ring-1 ring-blue-500/25 dark:bg-blue-500/12 dark:text-blue-300 dark:ring-blue-400/25",
    iconBoxActive:
      "bg-blue-500/20 text-blue-700 ring-1 ring-blue-500/40 dark:bg-blue-500/18 dark:text-blue-300 dark:ring-blue-400/40",
    iconColor: "text-blue-600 dark:text-blue-400",
    badge:
      "bg-blue-500/15 text-blue-800 ring-1 ring-blue-500/25 dark:bg-blue-500/15 dark:text-blue-300 dark:ring-blue-400/25",
    badgeSolid:
      "bg-blue-500/22 text-blue-900 ring-1 ring-blue-500/35 dark:bg-blue-500/22 dark:text-blue-200 dark:ring-blue-400/35",
    selectedCard:
      "border-blue-500/85 bg-blue-500/12 shadow-xl shadow-blue-500/20 ring-2 ring-blue-500/45 dark:border-blue-400/80 dark:bg-blue-500/16 dark:ring-blue-400/45 dark:shadow-blue-500/25",
    hoverBorder: "hover:border-blue-500/55 dark:hover:border-blue-400/55",
    buttonGradient:
      "bg-gradient-to-r from-blue-500 to-indigo-500 text-white shadow-md shadow-blue-500/20",
    outlineButton:
      "border-blue-500/40 bg-blue-500/12 text-blue-800 hover:bg-blue-500/20 dark:border-blue-400/35 dark:bg-blue-500/10 dark:text-blue-300",
    rowActiveBg: "bg-blue-500/8",
    tabAccentVar: "#3b82f6",
    logBadge: "bg-blue-500/25 text-blue-300 ring-1 ring-blue-500/30",
    dot: "bg-blue-500",
  },
  firefoxvpn: {
    id: "firefoxvpn",
    colorName: "Orange",
    accentHex: "#f97316",
    progressClass: "c2ray-progress-firefoxvpn",
    topBar: "bg-gradient-to-r from-orange-500 via-red-500 to-orange-400",
    iconBox:
      "bg-orange-500/12 text-orange-700 ring-1 ring-orange-500/25 dark:bg-orange-500/12 dark:text-orange-300 dark:ring-orange-400/25",
    iconBoxActive:
      "bg-orange-500/20 text-orange-700 ring-1 ring-orange-500/40 dark:bg-orange-500/18 dark:text-orange-300 dark:ring-orange-400/40",
    iconColor: "text-orange-600 dark:text-orange-400",
    badge:
      "bg-orange-500/15 text-orange-800 ring-1 ring-orange-500/25 dark:bg-orange-500/15 dark:text-orange-300 dark:ring-orange-400/25",
    badgeSolid:
      "bg-orange-500/22 text-orange-900 ring-1 ring-orange-500/35 dark:bg-orange-500/22 dark:text-orange-200 dark:ring-orange-400/35",
    selectedCard:
      "border-orange-500/85 bg-orange-500/12 shadow-xl shadow-orange-500/20 ring-2 ring-orange-500/45 dark:border-orange-400/80 dark:bg-orange-500/16 dark:ring-orange-400/45 dark:shadow-orange-500/25",
    hoverBorder: "hover:border-orange-500/55 dark:hover:border-orange-400/55",
    buttonGradient:
      "bg-gradient-to-r from-orange-500 to-rose-500 text-white shadow-md shadow-orange-500/20",
    outlineButton:
      "border-orange-500/40 bg-orange-500/12 text-orange-800 hover:bg-orange-500/20 dark:border-orange-400/35 dark:bg-orange-500/10 dark:text-orange-300",
    rowActiveBg: "bg-orange-500/8",
    tabAccentVar: "#f97316",
    logBadge: "bg-orange-500/25 text-orange-300 ring-1 ring-orange-500/30",
    dot: "bg-orange-500",
  },
  geo: {
    id: "geo",
    colorName: "Emerald",
    accentHex: "#10b981",
    progressClass: "c2ray-progress-geo",
    topBar: "bg-gradient-to-r from-emerald-500 via-teal-500 to-emerald-400",
    iconBox:
      "bg-emerald-500/12 text-emerald-700 ring-1 ring-emerald-500/25 dark:bg-emerald-500/12 dark:text-emerald-300 dark:ring-emerald-400/25",
    iconBoxActive:
      "bg-emerald-500/20 text-emerald-700 ring-1 ring-emerald-500/40 dark:bg-emerald-500/18 dark:text-emerald-300 dark:ring-emerald-400/40",
    iconColor: "text-emerald-600 dark:text-emerald-400",
    badge:
      "bg-emerald-500/15 text-emerald-800 ring-1 ring-emerald-500/25 dark:bg-emerald-500/15 dark:text-emerald-300 dark:ring-emerald-400/25",
    badgeSolid:
      "bg-emerald-500/22 text-emerald-900 ring-1 ring-emerald-500/35 dark:bg-emerald-500/22 dark:text-emerald-200 dark:ring-emerald-400/35",
    selectedCard:
      "border-emerald-500/85 bg-emerald-500/12 shadow-xl shadow-emerald-500/20 ring-2 ring-emerald-500/45 dark:border-emerald-400/80 dark:bg-emerald-500/16 dark:ring-emerald-400/45 dark:shadow-emerald-500/25",
    hoverBorder: "hover:border-emerald-500/55 dark:hover:border-emerald-400/55",
    buttonGradient:
      "bg-gradient-to-r from-emerald-500 to-teal-500 text-white shadow-md shadow-emerald-500/20",
    outlineButton:
      "border-emerald-500/40 bg-emerald-500/12 text-emerald-800 hover:bg-emerald-500/20 dark:border-emerald-400/35 dark:bg-emerald-500/10 dark:text-emerald-300",
    rowActiveBg: "bg-emerald-500/8",
    tabAccentVar: "#10b981",
    logBadge: "bg-emerald-500/25 text-emerald-300 ring-1 ring-emerald-500/30",
    dot: "bg-emerald-500",
  },
};

export function getProfileCoreId(
  profile: Pick<Profile, "protocol"> & { settings?: { hy_core?: string } },
): CoreId {
  const proto = (profile.protocol || "").toLowerCase();
  if (proto === "aether") return "aether";
  if (proto === "psiphon") return "psiphon";
  if (proto === "dnstunnel" || proto === "dns-tunnel") return "dnstunnel";
  if (proto === "firefoxvpn") return "firefoxvpn";
  if (proto === "hysteria2" && profile.settings?.hy_core === "hysteria") {
    return "hysteria";
  }
  return "xray";
}

export function getLogSourceCoreId(source: string): CoreId | null {
  switch ((source || "").toLowerCase()) {
    case "xray":
      return "xray";
    case "aether":
      return "aether";
    case "psiphon":
      return "psiphon";
    case "hysteria":
      return "hysteria";
    case "dnstunnel":
      return "dnstunnel";
    case "firefoxvpn":
      return "firefoxvpn";
    default:
      return null;
  }
}
