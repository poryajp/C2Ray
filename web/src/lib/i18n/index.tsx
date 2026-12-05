import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { en, type TranslationKey } from "./en";
import { fa } from "./fa";
import { ru } from "./ru";
import { zh } from "./zh";

export type Locale = "en" | "fa" | "ru" | "zh";

export interface LocaleOption {
  id: Locale;
  label: string;
  nativeLabel: string;
}

export const LOCALE_OPTIONS: LocaleOption[] = [
  { id: "en", label: "English", nativeLabel: "English" },
  { id: "fa", label: "Persian", nativeLabel: "فارسی" },
  { id: "ru", label: "Russian", nativeLabel: "Русский" },
  { id: "zh", label: "Chinese", nativeLabel: "中文" },
];

const STORAGE_KEY = "c2ray_locale";

const LRM = "\u200E";
const RLI = "\u2067";
const FSI = "\u2068";
const PDI = "\u2069";
const RTL_LOCALES = new Set<Locale>(["fa"]);
const HAS_RTL_RE =
  /[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]/;
const FREEFORM_VAR_KEYS = new Set([
  "remark",
  "name",
  "endpoint",
  "file",
  "warning",
  "error",
]);

function anchorLtrTokensForRtl(text: string): string {
  // Anchor CLI flags (--fragment, --h2-peer) so "--" stays on the left of the flag name.
  text = text.replace(/(^|[\s(«"'،؛])(--[A-Za-z0-9])/g, `$1${LRM}$2`);
  // Anchor trailing URI schemes (aether://) when followed by non-alphanumeric punctuation/space.
  text = text.replace(/([A-Za-z][A-Za-z0-9+.-]*:\/\/)(?![A-Za-z0-9])/g, `$1${LRM}`);
  // Anchor version "+" suffixes (v26+) when followed by non-alphanumeric punctuation/space.
  text = text.replace(/([A-Za-z][A-Za-z0-9._-]*\+)(?![A-Za-z0-9])/g, `$1${LRM}`);
  // Anchor leading port/count prefixes (:1088, +5) inside RTL text.
  text = text.replace(/(^|[\s(«"'،؛])([:+]\d)/g, `$1${LRM}$2`);
  return text;
}

const DICTIONARIES: Record<Locale, Record<TranslationKey, string>> = {
  en,
  fa,
  ru,
  zh,
};

function isValidLocale(val: string | null): val is Locale {
  return val === "en" || val === "fa" || val === "ru" || val === "zh";
}

function readInitialLocale(): Locale {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (isValidLocale(saved)) {
      return saved;
    }
  } catch {
    // Ignore storage access errors in restricted contexts.
  }
  return "en";
}

interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: (
    key: TranslationKey,
    vars?: Record<string, string | number>,
  ) => string;
}

const I18nContext = createContext<I18nContextValue>({
  locale: "en",
  setLocale: () => {},
  t: (key) => en[key],
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(readInitialLocale);

  useEffect(() => {
    document.documentElement.lang = locale;
    // Keep layout strictly LTR across all languages (including Persian) per UX preference.
    document.documentElement.dir = "ltr";
    try {
      localStorage.setItem(STORAGE_KEY, locale);
    } catch {
      // ignore
    }
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
  }, []);

  const t = useCallback(
    (key: TranslationKey, vars?: Record<string, string | number>) => {
      const dict = DICTIONARIES[locale] ?? en;
      const isRtl = RTL_LOCALES.has(locale);
      let text = dict[key] ?? en[key] ?? key;
      if (vars) {
        for (const [k, v] of Object.entries(vars)) {
          const val =
            isRtl && FREEFORM_VAR_KEYS.has(k)
              ? `${FSI}${String(v)}${PDI}`
              : String(v);
          text = text.replaceAll(`{${k}}`, val);
        }
      }
      if (isRtl && HAS_RTL_RE.test(text)) {
        return `${RLI}${anchorLtrTokensForRtl(text)}${PDI}`;
      }
      return text;
    },
    [locale],
  );

  const value = useMemo(
    () => ({ locale, setLocale, t }),
    [locale, setLocale, t],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}

export type { TranslationKey };
