import { useEffect, useState } from "react";
import { AuthenticateWithRedirectCallback, useSignIn, useSignUp } from "@clerk/react";
import { ArrowLeft, Loader2 } from "lucide-react";
import { SegmentedControl } from "./SegmentedControl";

export interface AuthUser {
  id?: string;
  name: string;
  email: string;
  imageUrl?: string;
}

export type LocalUser = AuthUser;

type OAuthStrategy = "oauth_google" | "oauth_apple" | "oauth_github";

const AUTH_TABS = [
  { id: "signin", label: "Sign in" },
  { id: "signup", label: "Sign up" },
] as const;

const PROVIDERS: Array<{ id: OAuthStrategy; label: string }> = [
  { id: "oauth_google", label: "Continue with Google" },
  { id: "oauth_apple", label: "Continue with Apple" },
  { id: "oauth_github", label: "Continue with GitHub" },
];

export function loadActiveUser(): AuthUser | null {
  return null;
}

export function clearActiveUser(): void {
  try {
    localStorage.removeItem("faultline_active_user");
  } catch {
    /* ignore */
  }
}

function ProviderIcon({ id }: { id: OAuthStrategy }) {
  if (id === "oauth_google") {
    return (
      <svg aria-hidden="true" viewBox="0 0 24 24" className="h-[18px] w-[18px] shrink-0">
        <path
          fill="#4285F4"
          d="M23.5 12.27c0-.85-.08-1.67-.22-2.45H12v4.64h6.45a5.52 5.52 0 0 1-2.39 3.62v3.01h3.87c2.26-2.08 3.57-5.15 3.57-8.82Z"
        />
        <path
          fill="#34A853"
          d="M12 24c3.24 0 5.95-1.07 7.93-2.91l-3.87-3.01c-1.07.72-2.45 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.95H1.29v3.1A12 12 0 0 0 12 24Z"
        />
        <path
          fill="#FBBC05"
          d="M5.28 14.28A7.21 7.21 0 0 1 4.9 12c0-.79.14-1.56.38-2.28v-3.1H1.29A12 12 0 0 0 0 12c0 1.94.46 3.77 1.29 5.38l3.99-3.1Z"
        />
        <path
          fill="#EA4335"
          d="M12 4.77c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.29 6.62l3.99 3.1C6.23 6.88 8.88 4.77 12 4.77Z"
        />
      </svg>
    );
  }
  if (id === "oauth_apple") {
    return (
      <svg aria-hidden="true" viewBox="0 0 24 24" className="h-[18px] w-[18px] shrink-0 fill-current">
        <path d="M17.05 20.28c-.98.95-2.05.8-3.08.35-1.09-.46-2.09-.48-3.24 0-1.44.62-2.2.44-3.06-.35C2.79 15.25 3.51 7.59 9.05 7.31c1.35.07 2.29.74 3.08.8 1.18-.24 2.31-.93 3.57-.84 1.51.12 2.65.72 3.4 1.8-3.12 1.87-2.38 5.98.48 7.13-.57 1.5-1.31 2.99-2.54 4.09zM12.03 7.25c-.15-2.23 1.66-4.07 3.74-4.25.29 2.58-2.34 4.5-3.74 4.25z" />
      </svg>
    );
  }
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" className="h-[18px] w-[18px] shrink-0 fill-current">
      <path d="M12 .5C5.65.5.5 5.65.5 12a11.5 11.5 0 0 0 7.86 10.92c.58.11.79-.25.79-.55v-2.16c-3.2.7-3.87-1.36-3.87-1.36-.52-1.33-1.28-1.68-1.28-1.68-1.04-.71.08-.7.08-.7 1.15.08 1.76 1.18 1.76 1.18 1.03 1.76 2.69 1.25 3.35.96.1-.74.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.18-3.09-.12-.29-.51-1.46.11-3.05 0 0 .97-.31 3.16 1.18a10.9 10.9 0 0 1 5.76 0c2.2-1.49 3.16-1.18 3.16-1.18.62 1.59.23 2.76.11 3.05.74.81 1.18 1.83 1.18 3.09 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.14v3.18c0 .31.21.67.8.55A11.5 11.5 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z" />
    </svg>
  );
}

function ClerkAuthButtons({
  mode,
  onError,
}: {
  mode: "signin" | "signup";
  onError: (msg: string) => void;
}) {
  const { signIn } = useSignIn();
  const { signUp } = useSignUp();
  const [busyProvider, setBusyProvider] = useState<OAuthStrategy | null>(null);

  const handleOAuth = async (strategy: OAuthStrategy) => {
    onError("");
    setBusyProvider(strategy);
    try {
      if (mode === "signup") {
        const res = await signUp.sso({
          strategy,
          redirectUrl: "/connect",
          redirectCallbackUrl: "/sso-callback",
        });
        if (res.error) {
          onError(res.error.message || "Could not start sign up. Please try again.");
          setBusyProvider(null);
        }
      } else {
        const res = await signIn.sso({
          strategy,
          redirectUrl: "/connect",
          redirectCallbackUrl: "/sso-callback",
        });
        if (res.error) {
          onError(res.error.message || "Could not start sign in. Please try again.");
          setBusyProvider(null);
        }
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : "OAuth sign-in failed. Please try again.");
      setBusyProvider(null);
    }
  };

  return (
    <div className="space-y-3">
      {PROVIDERS.map((p) => {
        const isBusy = busyProvider === p.id;
        return (
          <button
            key={p.id}
            type="button"
            disabled={busyProvider !== null}
            onClick={() => void handleOAuth(p.id)}
            className="apple-btn-secondary h-11 w-full justify-center gap-3 text-[14px] font-medium"
          >
            {isBusy ? (
              <Loader2 className="h-[18px] w-[18px] animate-spin" strokeWidth={1.8} />
            ) : (
              <ProviderIcon id={p.id} />
            )}
            <span>{p.label}</span>
          </button>
        );
      })}
    </div>
  );
}

export function SSOCallbackView({ clerkEnabled }: { clerkEnabled: boolean }) {
  if (!clerkEnabled) {
    return (
      <div className="mx-auto flex min-h-[60dvh] max-w-[440px] items-center justify-center px-4 text-center text-[14px]" style={{ color: "var(--text-secondary)" }}>
        Clerk is not configured. Add <code>VITE_CLERK_PUBLISHABLE_KEY</code> to <code>apps/web/.env.local</code>.
      </div>
    );
  }
  return (
    <div className="mx-auto flex min-h-[60dvh] max-w-[440px] flex-col items-center justify-center gap-3 px-4 text-center">
      <Loader2 className="h-6 w-6 animate-spin" style={{ color: "var(--accent)" }} strokeWidth={1.8} />
      <p className="text-[14px]" style={{ color: "var(--text-secondary)" }}>
        Completing sign-in...
      </p>
      <AuthenticateWithRedirectCallback />
    </div>
  );
}

export function AuthPage({
  clerkEnabled,
  initialMode = "signin",
  onModeChange,
  onBackHome,
}: {
  clerkEnabled: boolean;
  initialMode?: "signin" | "signup";
  onModeChange: (mode: "signin" | "signup") => void;
  onBackHome: () => void;
}) {
  const [mode, setMode] = useState<"signin" | "signup">(initialMode);
  const [error, setError] = useState("");

  useEffect(() => {
    setMode(initialMode);
    setError("");
  }, [initialMode]);

  const switchMode = (next: "signin" | "signup") => {
    setMode(next);
    setError("");
    onModeChange(next);
  };

  return (
    <div className="relative mx-auto flex min-h-[calc(100dvh-110px)] max-w-[1180px] items-center justify-center px-4 py-10 sm:py-14">
      <div aria-hidden="true" className="giga-blueprint-bg pointer-events-none absolute inset-0" />

      <div className="relative z-10 w-full max-w-[420px]">
        <button
          type="button"
          onClick={onBackHome}
          className="mb-6 inline-flex items-center gap-1.5 text-[13px] transition-colors hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.7} />
          Back to Home
        </button>

        <div className="apple-card giga-frame p-6 sm:p-10">
          <div className="flex flex-col items-center text-center">
            <img src="/favicon.svg" alt="" className="h-11 w-11 rounded-[10px]" />
            <h1
              className="font-display mt-5 text-[26px] font-medium leading-tight"
              style={{ color: "var(--text)", letterSpacing: "-0.025em" }}
            >
              {mode === "signin" ? "Welcome back" : "Create your account"}
            </h1>
            <p className="mt-2 text-[14px]" style={{ color: "var(--text-secondary)" }}>
              {mode === "signin"
                ? "Sign in with Google, Apple, or GitHub."
                : "Sign up with Google, Apple, or GitHub."}
            </p>
          </div>

          <div className="mt-7 flex justify-center">
            <SegmentedControl
              options={AUTH_TABS}
              value={mode}
              onChange={switchMode}
              ariaLabel="Sign in or sign up"
              idPrefix="auth"
            />
          </div>

          <div className="mt-7">
            {clerkEnabled ? (
              <ClerkAuthButtons mode={mode} onError={setError} />
            ) : (
              <div className="space-y-3">
                {PROVIDERS.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() =>
                      setError(
                        "Clerk is not configured yet. Add VITE_CLERK_PUBLISHABLE_KEY to apps/web/.env.local and enable Google, Apple, and GitHub in your Clerk Dashboard."
                      )
                    }
                    className="apple-btn-secondary h-11 w-full justify-center gap-3 text-[14px] font-medium"
                  >
                    <ProviderIcon id={p.id} />
                    <span>{p.label}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {error && (
            <div
              role="alert"
              className="mt-5 rounded-[4px] border px-3.5 py-2.5 text-[13px] leading-relaxed"
              style={{
                background: "var(--danger-soft)",
                borderColor: "var(--danger-border)",
                color: "var(--danger)",
              }}
            >
              {error}
            </div>
          )}

          <p className="mt-6 text-center text-[12px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
            Secured by Clerk · Google, Apple, and GitHub only. Your data is saved in your browser&apos;s cache, not on any cloud server.
          </p>
        </div>
      </div>
    </div>
  );
}
