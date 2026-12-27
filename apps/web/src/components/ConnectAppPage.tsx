import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Globe,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Trash2,
  WifiOff,
  Wrench,
} from "lucide-react";
import type { LocalUser } from "./AuthPage";
import { getSessionId } from "../lib/api";

export type AppTool = string | { name: string; description?: string };

export interface ConnectedApp {
  id: string;
  name: string;
  endpoint: string;
  status: string;
  last_latency_ms: number | null;
  tools_count: number;
  tools: AppTool[];
  last_error: string | null;
  last_checked_at: string | null;
  created_at: string;
  targetId?: "payouts_disputes" | "ops_sql_analytics";
}

export interface ConnectionProbe {
  ok: boolean;
  status: string;
  http_status: number | null;
  latency_ms: number | null;
  tools_count: number;
  tools: AppTool[];
  error: string | null;
  protocol: string | null;
}

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") ?? "";

function appsCacheKey(): string {
  return `faultline_apps_cache_${getSessionId()}`;
}

function readCachedApps(): ConnectedApp[] {
  try {
    const raw = localStorage.getItem(appsCacheKey());
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as ConnectedApp[]) : [];
  } catch {
    return [];
  }
}

function writeCachedApps(list: ConnectedApp[]): void {
  try {
    localStorage.setItem(appsCacheKey(), JSON.stringify(list));
  } catch {
    /* ignore */
  }
}

async function appsFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      "X-Session-Id": getSessionId(),
      ...(init?.headers ?? {}),
    },
  });
  if (!resp.ok) {
    let message = `Request failed (${resp.status})`;
    try {
      const text = await resp.text();
      if (text) {
        try {
          const parsed = JSON.parse(text) as { detail?: unknown; error?: unknown; message?: unknown };
          const detail = parsed.detail ?? parsed.error ?? parsed.message;
          message = typeof detail === "string" ? detail : text.slice(0, 240);
        } catch {
          message = text.slice(0, 240);
        }
      }
    } catch {
      /* keep default message */
    }
    throw new Error(message);
  }
  return (await resp.json()) as T;
}

function getToolName(tool: AppTool): string {
  return typeof tool === "string" ? tool : tool.name;
}

function validateEndpointSyntax(raw: string): string | null {
  const clean = raw.trim();
  if (!clean) {
    return "Enter your app's server URL, like https://api.yourapp.com/mcp";
  }
  try {
    const parsed = new URL(clean);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return "Use an https:// or http:// server URL.";
    }
  } catch {
    return "Enter a valid server URL, like https://api.yourapp.com/mcp";
  }
  return null;
}

function formatCheckedAt(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

function statusMeta(status: string): {
  label: string;
  dot: string;
  bg: string;
  border: string;
  text: string;
} {
  if (status === "connected") {
    return {
      label: "Connected",
      dot: "var(--ok)",
      bg: "var(--ok-soft)",
      border: "var(--ok-border)",
      text: "var(--ok)",
    };
  }
  if (status === "reachable") {
    return {
      label: "Reachable",
      dot: "var(--warn)",
      bg: "var(--warn-soft)",
      border: "var(--warn-border)",
      text: "var(--warn)",
    };
  }
  if (status === "blocked") {
    return {
      label: "Blocked for safety",
      dot: "var(--danger)",
      bg: "var(--danger-soft)",
      border: "var(--danger-border)",
      text: "var(--danger)",
    };
  }
  return {
    label: "Could not connect",
    dot: "var(--danger)",
    bg: "var(--danger-soft)",
    border: "var(--danger-border)",
    text: "var(--danger)",
  };
}

function ProbeResultCard({ probe, endpoint }: { probe: ConnectionProbe; endpoint?: string }) {
  const meta = statusMeta(probe.status);
  const latencyText =
    probe.latency_ms !== null && probe.latency_ms !== undefined
      ? `${Math.round(probe.latency_ms)} ms`
      : null;
  const tools = Array.isArray(probe.tools) ? probe.tools : [];
  const toolsCount = typeof probe.tools_count === "number" ? probe.tools_count : tools.length;

  let badgeLine = meta.label;
  if (probe.status === "connected") {
    badgeLine = `Connected · ${toolsCount} ${toolsCount === 1 ? "tool" : "tools"}${
      latencyText ? ` · ${latencyText}` : ""
    }`;
  } else if (probe.status === "reachable") {
    const httpPart = probe.http_status ? ` · ${probe.http_status}` : "";
    badgeLine = `Reachable over HTTP${httpPart}${latencyText ? ` · ${latencyText}` : ""}`;
  } else if (probe.status === "blocked") {
    badgeLine = "Blocked for safety";
  } else {
    badgeLine = "Could not connect";
  }

  const Icon =
    probe.status === "connected"
      ? CheckCircle2
      : probe.status === "reachable"
        ? AlertTriangle
        : probe.status === "blocked"
          ? ShieldAlert
          : WifiOff;

  return (
    <div
      role="status"
      aria-live="polite"
      className="rounded-[4px] border p-4 text-[13px]"
      style={{
        background: meta.bg,
        borderColor: meta.border,
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-medium" style={{ color: meta.text }}>
          <Icon className="h-4 w-4 shrink-0" strokeWidth={1.8} />
          <span className="font-mono-tab">{badgeLine}</span>
        </div>
        {probe.protocol && (
          <span
            className="rounded-[3px] border px-2 py-0.5 font-mono-tab text-[11px]"
            style={{
              background: "var(--surface)",
              borderColor: meta.border,
              color: "var(--text-secondary)",
            }}
          >
            {probe.protocol}
          </span>
        )}
      </div>

      {endpoint && (
        <div
          className="mt-1.5 truncate font-mono-tab text-[12px]"
          style={{ color: "var(--text-secondary)" }}
          title={endpoint}
        >
          {endpoint}
        </div>
      )}

      {probe.status === "connected" && (
        <p className="mt-2 leading-relaxed" style={{ color: "var(--text)" }}>
          {toolsCount > 0
            ? "Live MCP handshake succeeded. Discovered tools are listed below."
            : "Live handshake succeeded, and the server returned zero tools."}
        </p>
      )}

      {probe.status === "reachable" && (
        <p className="mt-2 leading-relaxed" style={{ color: "var(--text)" }}>
          {probe.error ||
            "Your server responded over HTTP, but it did not return an MCP tool list at this URL."}
        </p>
      )}

      {(probe.status === "blocked" || probe.status === "unreachable") && (
        <p className="mt-2 leading-relaxed" style={{ color: "var(--text)" }}>
          {probe.error ||
            (probe.status === "blocked"
              ? "This URL was blocked by FAULTLINE's outbound safety policy."
              : "No response came back from that server URL. Double-check the address and make sure the server is running.")}
        </p>
      )}

      {tools.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {tools.slice(0, 12).map((tool, idx) => {
            const label = getToolName(tool);
            return (
              <span
                key={`${label}-${idx}`}
                className="inline-flex items-center gap-1 rounded-[3px] border px-2 py-0.5 font-mono-tab text-[11px]"
                style={{
                  background: "var(--surface)",
                  borderColor: "var(--border-strong)",
                  color: "var(--text)",
                }}
              >
                <Wrench className="h-3 w-3 shrink-0" style={{ color: "var(--text-muted)" }} strokeWidth={1.6} />
                {label}
              </span>
            );
          })}
          {tools.length > 12 && (
            <span
              className="inline-flex items-center rounded-[3px] px-2 py-0.5 font-mono-tab text-[11px]"
              style={{ color: "var(--text-secondary)" }}
            >
              +{tools.length - 12} more
            </span>
          )}
        </div>
      )}
    </div>
  );
}

export function ConnectAppPage({
  user,
  onConnected,
}: {
  user: LocalUser;
  onConnected: (app: ConnectedApp) => void;
  onSkipToLab?: () => void;
}) {
  const [appName, setAppName] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [nameError, setNameError] = useState("");
  const [urlError, setUrlError] = useState("");
  const [actionError, setActionError] = useState("");
  const [testing, setTesting] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [probeState, setProbeState] = useState<{ endpoint: string; probe: ConnectionProbe } | null>(null);

  const [apps, setApps] = useState<ConnectedApp[]>([]);
  const [loadingApps, setLoadingApps] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [retestingId, setRetestingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const nameInputRef = useRef<HTMLInputElement | null>(null);
  const urlInputRef = useRef<HTMLInputElement | null>(null);

  const firstName = user.name.trim().split(/\s+/)[0] || "there";

  const fetchApps = useCallback(async (signal?: AbortSignal) => {
    setLoadingApps(true);
    setLoadError("");
    const cached = readCachedApps();
    if (cached.length > 0) setApps(cached);
    try {
      const data = await appsFetch<{ apps: ConnectedApp[] }>("/api/apps", { signal });
      const list = Array.isArray(data.apps) ? data.apps : [];
      setApps(list);
      writeCachedApps(list);
    } catch (err) {
      if (signal?.aborted) return;
      const msg = err instanceof Error ? err.message : "";
      // On Vercel static hosting (no FastAPI /api/apps), silently rely on browser cache.
      if (!msg.includes("NOT_FOUND") && !msg.includes("404") && cached.length === 0) {
        setLoadError(msg || "Could not load connected apps.");
      }
    } finally {
      if (!signal?.aborted) setLoadingApps(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void fetchApps(controller.signal);
    return () => controller.abort();
  }, [fetchApps]);

  const handleTestConnection = async () => {
    setActionError("");
    setNameError("");
    const syntaxErr = validateEndpointSyntax(endpoint);
    if (syntaxErr) {
      setUrlError(syntaxErr);
      urlInputRef.current?.focus();
      return;
    }
    setUrlError("");
    const cleanUrl = endpoint.trim();
    setTesting(true);
    try {
      let probe: ConnectionProbe;
      try {
        probe = await appsFetch<ConnectionProbe>("/api/apps/test-connection", {
          method: "POST",
          body: JSON.stringify({ endpoint: cleanUrl }),
        });
      } catch {
        probe = await appsFetch<ConnectionProbe>("/api/mcp?action=probe", {
          method: "POST",
          body: JSON.stringify({ endpoint: cleanUrl }),
        });
      }
      setProbeState({ endpoint: cleanUrl, probe });
    } catch (err) {
      setProbeState(null);
      setActionError(err instanceof Error ? err.message : "Could not test this connection right now.");
    } finally {
      setTesting(false);
    }
  };

  const handleConnectApp = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionError("");
    const cleanName = appName.trim();
    const cleanUrl = endpoint.trim();
    const syntaxErr = validateEndpointSyntax(cleanUrl);

    setNameError(cleanName ? "" : "Give your app a short name.");
    setUrlError(syntaxErr ?? "");

    if (!cleanName) {
      nameInputRef.current?.focus();
      return;
    }
    if (syntaxErr) {
      urlInputRef.current?.focus();
      return;
    }

    setConnecting(true);
    try {
      let res: { app: ConnectedApp; probe: ConnectionProbe };
      try {
        res = await appsFetch<{ app: ConnectedApp; probe: ConnectionProbe }>("/api/apps", {
          method: "POST",
          body: JSON.stringify({ name: cleanName, endpoint: cleanUrl }),
        });
      } catch {
        const probe = await appsFetch<ConnectionProbe>("/api/mcp?action=probe", {
          method: "POST",
          body: JSON.stringify({ endpoint: cleanUrl }),
        });
        if (probe.status === "blocked") {
          throw new Error(probe.error || "Endpoint blocked by safety guard.");
        }
        const now = new Date().toISOString();
        const localApp: ConnectedApp = {
          id: `app_${Math.random().toString(36).slice(2, 10)}`,
          name: cleanName,
          endpoint: cleanUrl,
          status: probe.status,
          last_latency_ms: probe.latency_ms,
          tools_count: probe.tools_count,
          tools: probe.tools,
          last_error: probe.error,
          last_checked_at: now,
          created_at: now,
        };
        res = { app: localApp, probe };
      }
      setApps((prev) => {
        const next = [res.app, ...prev.filter((item) => item.id !== res.app.id)];
        writeCachedApps(next);
        return next;
      });
      setProbeState({ endpoint: res.app.endpoint, probe: res.probe });
      setAppName("");
      setEndpoint("");
      setLoadError("");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Could not connect this app.");
    } finally {
      setConnecting(false);
    }
  };

  const handleRetest = async (id: string) => {
    setRetestingId(id);
    setActionError("");
    const target = apps.find((item) => item.id === id);
    try {
      let updated: ConnectedApp;
      let probe: ConnectionProbe;
      try {
        const res = await appsFetch<{ app: ConnectedApp; probe: ConnectionProbe }>(
          `/api/apps/${encodeURIComponent(id)}/retest`,
          { method: "POST" }
        );
        updated = res.app;
        probe = res.probe;
      } catch {
        if (!target) throw new Error("App not found.");
        probe = await appsFetch<ConnectionProbe>("/api/mcp?action=probe", {
          method: "POST",
          body: JSON.stringify({ endpoint: target.endpoint }),
        });
        updated = {
          ...target,
          status: probe.status,
          last_latency_ms: probe.latency_ms,
          tools_count: probe.tools_count,
          tools: probe.tools,
          last_error: probe.error,
          last_checked_at: new Date().toISOString(),
        };
      }
      setApps((prev) => {
        const next = prev.map((item) => (item.id === id ? updated : item));
        writeCachedApps(next);
        return next;
      });
      setProbeState({ endpoint: updated.endpoint, probe });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Could not retest this app.");
    } finally {
      setRetestingId(null);
    }
  };

  const handleRemove = async (id: string) => {
    setDeletingId(id);
    setActionError("");
    const target = apps.find((item) => item.id === id);
    try {
      try {
        await appsFetch<{ deleted: boolean; id: string }>(`/api/apps/${encodeURIComponent(id)}`, {
          method: "DELETE",
        });
      } catch {
        /* static Vercel host stores apps in browser cache only */
      }
      setApps((prev) => {
        const next = prev.filter((item) => item.id !== id);
        writeCachedApps(next);
        return next;
      });
      if (target && probeState?.endpoint === target.endpoint) {
        setProbeState(null);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Could not remove this app.");
    } finally {
      setDeletingId(null);
    }
  };

  const busy = testing || connecting;

  return (
    <div className="relative mx-auto flex min-h-[calc(100dvh-110px)] max-w-[780px] flex-col justify-center px-4 py-10 sm:py-16">
      <div aria-hidden="true" className="giga-blueprint-bg pointer-events-none absolute inset-0" />

      <div className="relative z-10 space-y-8">
        {/* Welcome Header */}
        <div className="text-center">
          <h1
            className="font-display text-[32px] font-normal leading-[1.12] sm:text-[44px]"
            style={{ color: "var(--text)", letterSpacing: "-0.03em" }}
          >
            Hi {firstName}, connect your app.
          </h1>
          <p
            className="mx-auto mt-3.5 max-w-[490px] text-[15px] leading-[1.65] sm:text-[16px]"
            style={{ color: "var(--text-secondary)" }}
          >
            Enter your app&apos;s server URL. We&apos;ll test the connection live right now.
          </p>
        </div>

        {/* Real-time Connect Form Card */}
        <form
          onSubmit={(e) => void handleConnectApp(e)}
          className="apple-card giga-frame space-y-5 p-6 sm:p-9"
          noValidate
        >
          <div className="space-y-1.5">
            <label htmlFor="connect-app-name" className="block text-[13px]" style={{ color: "var(--text-secondary)" }}>
              App name
            </label>
            <input
              ref={nameInputRef}
              id="connect-app-name"
              name="appName"
              type="text"
              required
              autoComplete="off"
              aria-invalid={Boolean(nameError)}
              aria-describedby={nameError ? "connect-app-name-err" : undefined}
              placeholder="Billing Assistant"
              value={appName}
              onChange={(e) => {
                setAppName(e.target.value);
                if (nameError) setNameError("");
              }}
              className="apple-select h-11 w-full px-3.5 text-[16px] sm:text-[14px]"
            />
            {nameError && (
              <p id="connect-app-name-err" role="alert" className="text-[12px]" style={{ color: "var(--danger)" }}>
                {nameError}
              </p>
            )}
          </div>

          <div className="space-y-1.5">
            <label htmlFor="connect-app-url" className="block text-[13px]" style={{ color: "var(--text-secondary)" }}>
              App server URL
            </label>
            <div className="relative">
              <Globe
                aria-hidden="true"
                className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
                style={{ color: "var(--text-muted)" }}
                strokeWidth={1.6}
              />
              <input
                ref={urlInputRef}
                id="connect-app-url"
                name="endpoint"
                type="url"
                required
                autoComplete="url"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                aria-invalid={Boolean(urlError)}
                aria-describedby={urlError ? "connect-app-url-err connect-app-url-hint" : "connect-app-url-hint"}
                placeholder="https://api.yourapp.com/mcp"
                value={endpoint}
                onChange={(e) => {
                  setEndpoint(e.target.value);
                  if (urlError) setUrlError("");
                }}
                className="apple-select h-11 w-full pl-10 pr-3.5 font-mono-tab text-[13px]"
              />
            </div>
            <p id="connect-app-url-hint" className="text-[12px]" style={{ color: "var(--text-muted)" }}>
              Use an https:// MCP endpoint (or http://localhost for local testing).
            </p>
            {urlError && (
              <p id="connect-app-url-err" role="alert" className="text-[12px]" style={{ color: "var(--danger)" }}>
                {urlError}
              </p>
            )}
          </div>

          {actionError && (
            <div
              role="alert"
              className="rounded-[4px] border px-3.5 py-2.5 text-[13px]"
              style={{
                background: "var(--danger-soft)",
                borderColor: "var(--danger-border)",
                color: "var(--danger)",
              }}
            >
              {actionError}
            </div>
          )}

          <div className="grid gap-3 pt-1 sm:grid-cols-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleTestConnection()}
              className="apple-btn-secondary h-11 w-full text-[14px]"
            >
              {testing ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.8} />
                  Testing...
                </>
              ) : (
                "Test connection"
              )}
            </button>
            <button
              type="submit"
              disabled={busy}
              className="apple-btn-primary h-11 w-full text-[14px]"
            >
              {connecting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.8} />
                  Connecting...
                </>
              ) : (
                <>
                  Connect app
                  <ArrowRight className="h-4 w-4" strokeWidth={1.75} />
                </>
              )}
            </button>
          </div>

          {probeState && <ProbeResultCard probe={probeState.probe} endpoint={probeState.endpoint} />}
        </form>

        {/* Live Connected Apps List */}
        <section aria-labelledby="connected-apps-heading" className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2
              id="connected-apps-heading"
              className="font-mono-tab text-[12px] font-medium"
              style={{ color: "var(--text-muted)" }}
            >
              Connected apps{apps.length > 0 ? ` (${apps.length})` : ""}
            </h2>
            {loadError && (
              <button
                type="button"
                onClick={() => void fetchApps()}
                className="text-[12px] font-medium hover:underline"
                style={{ color: "var(--accent)" }}
              >
                Retry
              </button>
            )}
          </div>

          {loadingApps ? (
            <div
              className="apple-card flex items-center gap-2 px-5 py-5 text-[13px]"
              style={{ color: "var(--text-secondary)" }}
            >
              <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.6} />
              Loading connected apps...
            </div>
          ) : loadError ? (
            <div
              role="alert"
              className="rounded-[4px] border px-4 py-3 text-[13px]"
              style={{
                background: "var(--danger-soft)",
                borderColor: "var(--danger-border)",
                color: "var(--danger)",
              }}
            >
              {loadError}
            </div>
          ) : apps.length === 0 ? (
            <div
              className="apple-card px-5 py-5 text-[13px]"
              style={{ color: "var(--text-secondary)" }}
            >
              No apps connected yet. Enter your server URL above to test and save one.
            </div>
          ) : (
            <div className="apple-card overflow-hidden">
              {apps.map((app) => {
                const meta = statusMeta(app.status);
                const tools = Array.isArray(app.tools) ? app.tools : [];
                const toolsCount = typeof app.tools_count === "number" ? app.tools_count : tools.length;
                const checkedAt = formatCheckedAt(app.last_checked_at);
                const isRetesting = retestingId === app.id;
                const isDeleting = deletingId === app.id;

                return (
                  <div
                    key={app.id}
                    className="flex flex-col gap-3 border-b px-5 py-4 last:border-b-0 sm:flex-row sm:items-center sm:justify-between"
                    style={{ borderColor: "var(--border)" }}
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          aria-hidden="true"
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{ background: meta.dot }}
                        />
                        <span className="truncate text-[14px] font-medium" style={{ color: "var(--text)" }}>
                          {app.name}
                        </span>
                        <span
                          className="rounded-[3px] border px-1.5 py-0.5 font-mono-tab text-[11px]"
                          style={{
                            background: meta.bg,
                            borderColor: meta.border,
                            color: meta.text,
                          }}
                        >
                          {meta.label}
                        </span>
                      </div>

                      <div
                        className="truncate font-mono-tab text-[12px]"
                        style={{ color: "var(--text-muted)" }}
                        title={app.endpoint}
                      >
                        {app.endpoint}
                      </div>

                      <div
                        className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono-tab text-[11px]"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        <span>
                          {toolsCount} {toolsCount === 1 ? "tool" : "tools"}
                        </span>
                        {app.last_latency_ms !== null && app.last_latency_ms !== undefined && (
                          <span>{Math.round(app.last_latency_ms)} ms</span>
                        )}
                        {checkedAt && <span>Checked {checkedAt}</span>}
                      </div>

                      {app.last_error && app.status !== "connected" && (
                        <p className="text-[12px] leading-snug" style={{ color: meta.text }}>
                          {app.last_error}
                        </p>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 sm:shrink-0">
                      <button
                        type="button"
                        disabled={isRetesting || isDeleting}
                        onClick={() => void handleRetest(app.id)}
                        className="apple-btn-secondary h-8 px-3 text-[12px]"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${isRetesting ? "animate-spin" : ""}`}
                          strokeWidth={1.6}
                        />
                        {isRetesting ? "Testing..." : "Test again"}
                      </button>
                      <button
                        type="button"
                        onClick={() => onConnected(app)}
                        className="apple-btn-secondary h-8 px-3 text-[12px]"
                      >
                        Open Test Lab
                        <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.7} />
                      </button>
                      <button
                        type="button"
                        disabled={isDeleting || isRetesting}
                        aria-label={`Remove ${app.name}`}
                        onClick={() => void handleRemove(app.id)}
                        className="flex h-8 w-8 cursor-pointer items-center justify-center rounded-[4px] border border-[var(--border-strong)] text-[var(--text-muted)] transition-colors hover:border-[var(--danger)] hover:text-[var(--danger)] disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {isDeleting ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.6} />
                        ) : (
                          <Trash2 className="h-3.5 w-3.5" strokeWidth={1.6} />
                        )}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
