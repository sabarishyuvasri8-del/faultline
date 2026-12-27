import { useState } from "react";
import { X } from "lucide-react";

const CONSENT_KEY = "faultline_cookie_consent";

interface CookiePrefs {
  essential: true;
  analytics: boolean;
  savedAt: string;
}

function hasSavedConsent(): boolean {
  try {
    return Boolean(localStorage.getItem(CONSENT_KEY));
  } catch {
    return false;
  }
}

function saveConsent(analytics: boolean): void {
  const payload: CookiePrefs = {
    essential: true,
    analytics,
    savedAt: new Date().toISOString(),
  };
  try {
    localStorage.setItem(CONSENT_KEY, JSON.stringify(payload));
  } catch {
    /* ignore */
  }
}

export function CookieConsent() {
  const [open, setOpen] = useState(() => !hasSavedConsent());
  const [showPrefs, setShowPrefs] = useState(false);
  const [analytics, setAnalytics] = useState(false);

  if (!open) return null;

  const acceptAll = () => {
    saveConsent(true);
    setOpen(false);
  };

  const saveSelected = () => {
    saveConsent(analytics);
    setOpen(false);
  };

  const dismiss = () => {
    saveConsent(false);
    setOpen(false);
  };

  return (
    <div
      role="dialog"
      aria-label="Cookies Settings"
      className="fixed bottom-4 left-4 right-4 z-40 sm:left-auto sm:right-6 sm:bottom-6 sm:w-full sm:max-w-[380px]"
    >
      <div
        className="apple-card p-5 sm:p-6"
        style={{
          boxShadow: "0 18px 42px -18px rgba(0, 0, 0, 0.35)",
        }}
      >
        <div className="flex items-start justify-between gap-3">
          <h2
            className="font-display text-[19px] font-semibold leading-tight"
            style={{ color: "var(--text)", letterSpacing: "-0.02em" }}
          >
            Cookies Settings
          </h2>
          <button
            type="button"
            onClick={dismiss}
            aria-label="Close cookies settings"
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[4px] transition-opacity hover:opacity-70"
            style={{ color: "var(--text-secondary)" }}
          >
            <X className="h-4 w-4" strokeWidth={1.8} />
          </button>
        </div>

        <p className="mt-2.5 text-[13px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
          We use essential cookies and local storage to keep your theme, sign-in session, and MCP workspace working smoothly.
        </p>

        {showPrefs && (
          <div
            className="mt-4 space-y-2.5 rounded-[4px] border p-3 text-[12px]"
            style={{ background: "var(--surface-subtle)", borderColor: "var(--border)" }}
          >
            <label className="flex items-center justify-between gap-3" style={{ color: "var(--text)" }}>
              <span>
                <span className="font-medium">Essential</span>
                <span className="block text-[11px]" style={{ color: "var(--text-muted)" }}>
                  Required for auth and theme settings
                </span>
              </span>
              <input type="checkbox" checked disabled className="h-4 w-4" />
            </label>
            <label className="flex cursor-pointer items-center justify-between gap-3" style={{ color: "var(--text)" }}>
              <span>
                <span className="font-medium">Usage preferences</span>
                <span className="block text-[11px]" style={{ color: "var(--text-muted)" }}>
                  Optional local diagnostics preferences
                </span>
              </span>
              <input
                type="checkbox"
                checked={analytics}
                onChange={(e) => setAnalytics(e.target.checked)}
                className="h-4 w-4 cursor-pointer"
              />
            </label>
          </div>
        )}

        <div className="mt-5 grid grid-cols-2 gap-2.5">
          {showPrefs ? (
            <>
              <button
                type="button"
                onClick={saveSelected}
                className="apple-btn-primary h-10 w-full text-[13px] font-medium"
              >
                Save choices
              </button>
              <button
                type="button"
                onClick={() => setShowPrefs(false)}
                className="apple-btn-secondary h-10 w-full text-[13px] font-medium"
              >
                Back
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={acceptAll}
                className="apple-btn-primary h-10 w-full text-[13px] font-medium"
              >
                Accept
              </button>
              <button
                type="button"
                onClick={() => setShowPrefs(true)}
                className="apple-btn-secondary h-10 w-full text-[13px] font-medium"
              >
                Preferences
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
