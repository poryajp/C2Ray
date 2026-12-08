import { useEffect, useState } from "react";

export type ThemePreference = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

const STORAGE_KEY = "color-scheme";

function getSystemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || !window.matchMedia) {
    return "dark";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

function readStoredPreference(): ThemePreference {
  try {
    const val = localStorage.getItem(STORAGE_KEY);
    if (val === "light" || val === "dark") {
      return val;
    }
  } catch {
    // Ignore storage access errors in restricted contexts.
  }
  return "system";
}

function applyDarkClass(pref: ThemePreference): void {
  if (typeof document === "undefined") {
    return;
  }
  const resolved = resolveTheme(pref, getSystemTheme());
  document.documentElement.classList.toggle("dark", resolved === "dark");
}

function syncMetaTag(pref: ThemePreference): void {
  if (typeof document !== "undefined") {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      meta.setAttribute("content", pref === "system" ? "light dark" : pref);
    }
  }
  applyDarkClass(pref);
}

// Ensure .dark class matches stored/system preference on module initialization.
syncMetaTag(readStoredPreference());

export function resolveTheme(
  pref: ThemePreference,
  systemTheme: ResolvedTheme,
): ResolvedTheme {
  return pref === "system" ? systemTheme : pref;
}

/**
 * Three-state setter used in Settings (System / Light / Dark).
 */
export function setThemePreference(pref: ThemePreference): void {
  try {
    if (pref === "system") {
      localStorage.removeItem(STORAGE_KEY);
    } else {
      localStorage.setItem(STORAGE_KEY, pref);
    }
  } catch {
    // Still update document meta even when storage is blocked.
  }
  syncMetaTag(pref);
  window.dispatchEvent(new CustomEvent("c2ray-theme-change"));
}

/**
 * Two-state quick toggle per dark-mode-toggle guidance:
 * target = opposite of currently rendered scheme;
 * store target only when it differs from OS preference, otherwise remove stored override.
 */
export function toggleRenderedTheme(): void {
  const systemTheme = getSystemTheme();
  const currentPref = readStoredPreference();
  const rendered = resolveTheme(currentPref, systemTheme);
  const target: ResolvedTheme = rendered === "dark" ? "light" : "dark";

  if (target !== systemTheme) {
    setThemePreference(target);
  } else {
    setThemePreference("system");
  }
}

export function useTheme() {
  const [preference, setPreference] = useState<ThemePreference>(() =>
    readStoredPreference(),
  );
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(() =>
    getSystemTheme(),
  );

  useEffect(() => {
    const mql = window.matchMedia("(prefers-color-scheme: dark)");

    const handleMediaChange = () => {
      // Do NOT remove stored preference when OS theme changes to match it.
      setSystemTheme(mql.matches ? "dark" : "light");
      applyDarkClass(readStoredPreference());
    };

    const handleSync = () => {
      const nextPref = readStoredPreference();
      setPreference(nextPref);
      syncMetaTag(nextPref);
    };

    mql.addEventListener("change", handleMediaChange);
    window.addEventListener("storage", handleSync);
    window.addEventListener("c2ray-theme-change", handleSync);

    return () => {
      mql.removeEventListener("change", handleMediaChange);
      window.removeEventListener("storage", handleSync);
      window.removeEventListener("c2ray-theme-change", handleSync);
    };
  }, []);

  const resolved = resolveTheme(preference, systemTheme);

  return {
    preference,
    systemTheme,
    resolved,
    setPreference: setThemePreference,
    toggle: toggleRenderedTheme,
  };
}
