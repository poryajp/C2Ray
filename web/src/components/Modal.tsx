import { X } from "lucide-react";
import { useEffect, useId, useRef, type ReactNode } from "react";
import { useI18n } from "../lib/i18n";

interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: string;
  children: ReactNode;
  maxWidthClass?: string;
  dialogClassName?: string;
  bodyClassName?: string;
  accentBarClass?: string;
  headerExtra?: ReactNode;
}

/**
 * Native <dialog> modal following modern-web-guidance (showModal, closedby="any" + pointer fallback).
 */
export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  maxWidthClass = "max-w-2xl",
  dialogClassName,
  bodyClassName,
  accentBarClass,
  headerExtra,
}: ModalProps) {
  const { t } = useI18n();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const handleClose = () => {
      dialog.returnValue = "";
      onCloseRef.current();
    };
    dialog.addEventListener("close", handleClose);

    // Light-dismiss fallback for browsers without native dialog closedby="any"
    let cleanFallback = () => {};
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e: PointerEvent) => {
        const r = dialog.getBoundingClientRect();
        return (
          e.clientX < r.left ||
          e.clientX > r.right ||
          e.clientY < r.top ||
          e.clientY > r.bottom
        );
      };
      let pressedOutside = false;
      const onDown = (e: PointerEvent) => {
        pressedOutside = outside(e);
      };
      const onUp = (e: PointerEvent) => {
        if (pressedOutside && outside(e) && dialog.open) {
          dialog.close();
        }
      };
      dialog.addEventListener("pointerdown", onDown);
      dialog.addEventListener("pointerup", onUp);
      cleanFallback = () => {
        dialog.removeEventListener("pointerdown", onDown);
        dialog.removeEventListener("pointerup", onUp);
      };
    }

    return () => {
      dialog.removeEventListener("close", handleClose);
      cleanFallback();
    };
  }, []);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className={`c2ray-dialog ${maxWidthClass} ${dialogClassName ?? ""}`}
      {...({ closedby: "any" } as Record<string, string>)}
    >
      {accentBarClass && (
        <div
          aria-hidden="true"
          className={`h-[3px] w-full shrink-0 transition-all duration-300 ${accentBarClass}`}
        />
      )}
      <div className="flex items-start justify-between gap-4 border-b border-[var(--border-subtle)] px-6 py-4">
        <div className="min-w-0">
          <h1
            id={titleId}
            className="truncate text-lg font-bold tracking-tight text-[var(--text-primary)]"
          >
            {title}
          </h1>
          {subtitle && (
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              {subtitle}
            </p>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-2.5">
          {headerExtra}
          <button
            type="button"
            onClick={() => dialogRef.current?.close()}
            aria-label={t("common.closeDialog")}
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      <div
        className={
          bodyClassName ?? "custom-scroll flex-1 overflow-y-auto px-6 py-5"
        }
      >
        {children}
      </div>
    </dialog>
  );
}
