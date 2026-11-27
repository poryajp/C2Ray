import * as FLAG_ICONS from "country-flag-icons/react/3x2";
import { Fragment, type ComponentType, type SVGAttributes } from "react";

type FlagSVGComponent = ComponentType<SVGAttributes<SVGElement>>;
type FlagModuleShape = Record<string, FlagSVGComponent | undefined> & {
  default?: Record<string, FlagSVGComponent | undefined>;
};

const FLAG_MAP = FLAG_ICONS as unknown as FlagModuleShape;

function resolveFlagComponent(code: string): FlagSVGComponent | null {
  const norm = code.toUpperCase().replace("-", "_");
  const direct = FLAG_MAP[norm];
  if (typeof direct === "function") return direct;
  const nested = FLAG_MAP.default?.[norm];
  if (typeof nested === "function") return nested;
  return null;
}

const SUBDIVISION_FLAGS: Record<string, string> = {
  "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}": "GB_ENG",
  "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}": "GB_SCT",
  "\u{1F3F4}\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}": "GB_WLS",
};

// Matches ISO 3166-1 Regional Indicator pairs (with optional VS16 \uFE0F) and UK subdivision flags.
const FLAG_EMOJI_RE =
  /(\u{1F3F4}\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073})\u{E007F}|[\u{1F1E6}-\u{1F1FF}]\uFE0F?[\u{1F1E6}-\u{1F1FF}]\uFE0F?)/gu;

function emojiToCountryCode(emoji: string): string | null {
  if (SUBDIVISION_FLAGS[emoji]) return SUBDIVISION_FLAGS[emoji];
  const cps = Array.from(emoji)
    .map((ch) => ch.codePointAt(0) ?? 0)
    .filter((cp) => cp !== 0xfe0f);
  if (
    cps.length === 2 &&
    cps[0] >= 0x1f1e6 &&
    cps[0] <= 0x1f1ff &&
    cps[1] >= 0x1f1e6 &&
    cps[1] <= 0x1f1ff
  ) {
    return (
      String.fromCharCode(cps[0] - 0x1f1e6 + 65) +
      String.fromCharCode(cps[1] - 0x1f1e6 + 65)
    );
  }
  return null;
}

/**
 * Renders a crisp synchronous offline 3:2 inline SVG flag icon for an ISO 3166-1 alpha-2 country code.
 */
export function CountryFlag({
  code,
  emoji,
  className = "",
}: {
  code: string;
  emoji?: string;
  className?: string;
}) {
  const FlagComponent = resolveFlagComponent(code);
  if (!FlagComponent) {
    return <span>{emoji ?? code}</span>;
  }
  return (
    <FlagComponent
      role="img"
      aria-label={emoji ?? code}
      focusable="false"
      className={`inline-block h-[0.95em] w-[1.42em] shrink-0 rounded-[2px] align-[-0.14em] shadow-xs ring-1 ring-black/15 dark:ring-white/15 ${className}`}
    />
  );
}

/**
 * Renders text while replacing Regional Indicator country flag emojis (like 🇪🇪) with
 * crisp synchronous offline inline SVG flags so Windows browsers never degrade them to "EE".
 */
export function FlagText({ text }: { text: string }) {
  if (!text) return null;

  const parts = text.split(FLAG_EMOJI_RE);
  if (parts.length === 1) {
    return <bdi dir="auto">{text}</bdi>;
  }

  return (
    <bdi dir="auto">
      {parts.map((part, idx) => {
        if (!part) return null;
        const code = emojiToCountryCode(part);
        if (code) {
          return (
            <CountryFlag
              key={`${idx}-${code}`}
              code={code}
              emoji={part}
              className="mx-[1px]"
            />
          );
        }
        return <Fragment key={idx}>{part}</Fragment>;
      })}
    </bdi>
  );
}
