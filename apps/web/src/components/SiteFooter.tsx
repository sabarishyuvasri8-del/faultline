import { useEffect, useState } from "react";
import { ChevronDown } from "lucide-react";

type NavTarget = "overview" | "foundry" | "evals" | "flywheel" | "hitl";

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

function apiHref(path: string): string {
  return API_BASE ? `${API_BASE}${path}` : path;
}

function readCurrentScheme(): "system" | "light" | "dark" {
  try {
    const saved = localStorage.getItem("color-scheme");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    /* ignore */
  }
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta?.content === "light" || meta?.content === "dark") return meta.content;
  return "system";
}

function applySchemeChoice(choice: "system" | "light" | "dark") {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  try {
    if (choice === "system") {
      localStorage.removeItem("color-scheme");
      if (meta) meta.content = "light dark";
    } else {
      localStorage.setItem("color-scheme", choice);
      if (meta) meta.content = choice;
    }
  } catch {
    if (meta) meta.content = choice === "system" ? "light dark" : choice;
  }
  window.dispatchEvent(new CustomEvent("faultline-scheme-change", { detail: choice }));
}

export function SiteFooter({ onNavigate }: { onNavigate: (tab: NavTarget) => void }) {
  const [scheme, setScheme] = useState<"system" | "light" | "dark">(readCurrentScheme);

  useEffect(() => {
    const sync = () => setScheme(readCurrentScheme());
    window.addEventListener("storage", sync);
    window.addEventListener("faultline-scheme-change", sync);
    return () => {
      window.removeEventListener("storage", sync);
      window.removeEventListener("faultline-scheme-change", sync);
    };
  }, []);

  const handleScheme = (next: "system" | "light" | "dark") => {
    setScheme(next);
    applySchemeChoice(next);
  };

  return (
    <footer
      className="relative w-full overflow-hidden text-white"
      style={{ background: "var(--footer-surface)" }}
    >
      {/* Soft side radial washes + lower bloom for velvet-smooth depth */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 bottom-[-10%] h-[68%]"
        style={{
          background:
            "radial-gradient(65% 75% at 50% 68%, var(--footer-bloom) 0%, transparent 72%), radial-gradient(50% 55% at 15% 85%, rgba(255, 145, 72, 0.24) 0%, transparent 70%), radial-gradient(50% 55% at 85% 85%, rgba(255, 110, 32, 0.26) 0%, transparent 70%)",
          filter: "blur(40px)",
        }}
      />

      <div className="relative mx-auto max-w-[1280px] px-6 pt-48 sm:px-10 sm:pt-64">
        <div className="grid gap-12 lg:grid-cols-[260px_minmax(0,1fr)] lg:gap-16">
          <div className="space-y-7">
            <button
              type="button"
              onClick={() => onNavigate("overview")}
              className="flex items-center gap-2.5 text-left transition-opacity hover:opacity-85 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
            >
              <img src="/favicon.svg" alt="" className="h-6 w-6 shrink-0 rounded-[5px]" />
              <span className="font-display text-[19px] font-medium text-white">FAULTLINE</span>
            </button>

            <div className="space-y-2 text-[12px] text-white/85">
              <label htmlFor="footer-appearance" className="block">
                Appearance
              </label>
              <div className="relative w-full max-w-[200px]">
                <select
                  id="footer-appearance"
                  value={scheme}
                  onChange={(e) => handleScheme(e.target.value as "system" | "light" | "dark")}
                  className="h-10 w-full cursor-pointer appearance-none rounded-[4px] border border-white/30 bg-black/25 pl-3 pr-9 text-[13px] text-white backdrop-blur-md transition-colors hover:border-white/50 hover:bg-black/35 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
                >
                  <option value="dark" className="bg-[#2a1106] text-white">
                    Dark
                  </option>
                  <option value="light" className="bg-[#2a1106] text-white">
                    Light
                  </option>
                  <option value="system" className="bg-[#2a1106] text-white">
                    System
                  </option>
                </select>
                <ChevronDown
                  aria-hidden="true"
                  className="pointer-events-none absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 text-white/80"
                  strokeWidth={1.7}
                />
              </div>
            </div>

            <p className="max-w-[220px] text-[13px] leading-relaxed text-white/85">
              Built for testing AI apps safely before they go live.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-x-8 gap-y-10 sm:grid-cols-4">
            <div className="space-y-3">
              <div className="font-mono-tab text-[11px] font-medium text-white/80">Product</div>
              <ul className="space-y-2.5 text-[14px]">
                {(
                  [
                    ["Home", "overview"],
                    ["Test Lab", "foundry"],
                    ["Results", "evals"],
                    ["AI Training", "flywheel"],
                    ["Reviews", "hitl"],
                  ] as const
                ).map(([label, tab]) => (
                  <li key={label}>
                    <button
                      type="button"
                      onClick={() => onNavigate(tab)}
                      className="text-white transition-opacity hover:underline"
                    >
                      {label}
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-3">
              <div className="font-mono-tab text-[11px] font-medium text-white/80">Tests</div>
              <ul className="space-y-2.5 text-[14px]">
                {["3 attacks at once", "100x money bug", "Private link attack", "Server overload", "Normal payment"].map(
                  (label) => (
                    <li key={label}>
                      <button
                        type="button"
                        onClick={() => onNavigate("foundry")}
                        className="text-left text-white transition-opacity hover:underline"
                      >
                        {label}
                      </button>
                    </li>
                  )
                )}
              </ul>
            </div>

            <div className="space-y-3">
              <div className="font-mono-tab text-[11px] font-medium text-white/80">Safety checks</div>
              <ul className="space-y-2.5 text-[14px]">
                {["Hidden tricks", "Changed tools", "Blank replies", "Broken formats", "Repeat loops"].map((label) => (
                  <li key={label}>
                    <button
                      type="button"
                      onClick={() => onNavigate("evals")}
                      className="text-left text-white transition-opacity hover:underline"
                    >
                      {label}
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-3">
              <div className="font-mono-tab text-[11px] font-medium text-white/80">Technical</div>
              <ul className="space-y-2.5 text-[14px]">
                <li>
                  <button
                    type="button"
                    onClick={() => onNavigate("evals")}
                    className="text-white transition-opacity hover:underline"
                  >
                    Benchmark notes
                  </button>
                </li>
                <li>
                  <a href={apiHref("/api/evals/latest")} target="_blank" rel="noreferrer" className="text-white hover:underline">
                    Results JSON
                  </a>
                </li>
                <li>
                  <a href={apiHref("/api/status")} target="_blank" rel="noreferrer" className="text-white hover:underline">
                    System status
                  </a>
                </li>
                <li>
                  <a href={apiHref("/healthz")} target="_blank" rel="noreferrer" className="text-white hover:underline">
                    API health
                  </a>
                </li>
              </ul>
            </div>
          </div>
        </div>
      </div>

      {/* Massive edge-to-edge bottom wordmark */}
      <div className="relative mx-auto mt-16 max-w-[1440px] select-none overflow-hidden px-4 pb-6 sm:mt-24 sm:px-8 sm:pb-10">
        <div
          className="font-display whitespace-nowrap text-center leading-[0.84]"
          style={{
            fontSize: "clamp(2.5rem, 14.8vw, 14.5rem)",
            fontWeight: 500,
            letterSpacing: "-0.045em",
            color: "#fff0e5",
          }}
        >
          FAULTLINE
        </div>
      </div>
    </footer>
  );
}
