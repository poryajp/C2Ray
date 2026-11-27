import { motion } from "motion/react";
import { useI18n } from "../lib/i18n";

interface BrandLogoProps {
  compact?: boolean;
  arch?: string;
}

export function BrandLogo({ compact = false, arch }: BrandLogoProps) {
  const { t } = useI18n();
  return (
    <motion.div
      className="flex items-center gap-3 select-none"
      whileHover={{ scale: 1.02 }}
      transition={{ type: "spring", stiffness: 380, damping: 26 }}
    >
      <img
        src="/icon-192.png"
        alt={compact ? "c2ray" : ""}
        width={40}
        height={40}
        decoding="async"
        className="h-10 w-10 shrink-0 rounded-xl shadow-lg shadow-cyan-500/15"
      />
      {!compact && (
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-base font-bold tracking-tight text-[var(--text-primary)]">
              c2ray
            </span>
            {arch && (
              <span className="rounded-md bg-cyan-500/12 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-[var(--brand-primary)] ring-1 ring-cyan-500/25">
                {arch}
              </span>
            )}
          </div>
          <p className="truncate text-[11px] font-medium text-[var(--text-muted)]">
            {t("nav.brandSubtitle")}
          </p>
        </div>
      )}
    </motion.div>
  );
}
