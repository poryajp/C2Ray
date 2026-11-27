import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App.tsx";
import "./index.css";
import { I18nProvider } from "./lib/i18n";

// Load native HTML switch polyfill only when the browser lacks input[switch].
if (typeof HTMLInputElement !== "undefined" && !("switch" in HTMLInputElement.prototype)) {
  void import("input-switch-polyfill");
}

// Load interestfor polyfill only when native Interest Invokers are missing.
if (
  typeof HTMLButtonElement !== "undefined" &&
  !("interestForElement" in HTMLButtonElement.prototype)
) {
  void import("interestfor");
}

// Upgrade popover="hint" toggletips to "auto" in browsers that support popover but not "hint".
if (
  typeof document !== "undefined" &&
  typeof HTMLElement !== "undefined" &&
  Object.hasOwn(HTMLElement.prototype, "popover")
) {
  const probe = document.createElement("div");
  probe.popover = "hint";
  if (probe.popover !== "hint") {
    document.addEventListener(
      "beforetoggle",
      (ev) => {
        const target = ev.target as HTMLElement | null;
        const toggleEv = ev as ToggleEvent;
        if (
          toggleEv.newState === "open" &&
          target &&
          target.getAttribute("popover") === "hint" &&
          target.id &&
          document.querySelector(`[popovertarget="${CSS.escape(target.id)}"]`)
        ) {
          target.popover = "auto";
        }
      },
      true,
    );
  }
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <App />
    </I18nProvider>
  </StrictMode>,
);
