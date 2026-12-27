import type {
  ApprovalItem,
  ConnectedAppRecord,
  DLQItem,
  InspectedAppResponse,
  LatestEvals,
  RunDetail,
  RunDiff,
  RunRecord,
  Scenario,
  SystemStatus,
  ToolCallResponse,
} from "./types";

const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") ?? "";

let fallbackSessionId: string | null = null;
let activeAuthSessionId: string | null = null;

interface DemoWorkspaceData {
  status: SystemStatus;
  scenarios: { scenarios: Scenario[]; available_faults: string[]; postures: string[] };
  runs: RunRecord[];
  run_details: Record<string, RunDetail>;
  approvals: ApprovalItem[];
  dlq: DLQItem[];
}

let cachedWorkspacePromise: Promise<DemoWorkspaceData> | null = null;

function loadDemoWorkspace(): Promise<DemoWorkspaceData> {
  if (!cachedWorkspacePromise) {
    cachedWorkspacePromise = fetch("/demo-workspace.json").then(async (resp) => {
      if (!resp.ok) throw new Error("Could not load static demo workspace");
      return (await resp.json()) as DemoWorkspaceData;
    });
  }
  return cachedWorkspacePromise;
}

function randomHex(len: number): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID().replace(/-/g, "").slice(0, len);
  }
  const bytes = new Uint8Array(Math.ceil(len / 2));
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("").slice(0, len);
  }
  return Math.random().toString(16).slice(2).padEnd(len, "0").slice(0, len);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function setActiveSessionUserId(userId: string | null): void {
  activeAuthSessionId = userId ? `clerk_${userId.replace(/[^A-Za-z0-9._-]/g, "").slice(0, 56)}` : null;
}

export function getSessionId(): string {
  if (activeAuthSessionId) {
    return activeAuthSessionId;
  }
  const key = "faultline_session_id";
  try {
    let sid = localStorage.getItem(key);
    if (!sid) {
      sid = `judge_${randomHex(14)}`;
      localStorage.setItem(key, sid);
    }
    return sid;
  } catch {
    if (!fallbackSessionId) {
      fallbackSessionId = `judge_${randomHex(14)}`;
    }
    return fallbackSessionId;
  }
}

function readCachedAppsForCurrentSession(): ConnectedAppRecord[] {
  try {
    const raw = localStorage.getItem(`faultline_apps_cache_${getSessionId()}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as ConnectedAppRecord[]) : [];
  } catch {
    return [];
  }
}

function estimateTokens(obj: unknown): number {
  const s = JSON.stringify(obj);
  return Math.max(1, Math.ceil(s.length / 4));
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${BASE}${path}`, {
    ...init,
    headers: {
      ...(init?.body !== undefined ? { "Content-Type": "application/json" } : {}),
      "X-Session-Id": getSessionId(),
      ...(init?.headers ?? {}),
    },
  });
  if (!resp.ok) {
    const contentType = resp.headers.get("content-type") ?? "";
    const body = await resp.text();
    let message = body.trim().slice(0, 240) || resp.statusText || "Request failed";
    if (contentType.includes("application/json") && body) {
      try {
        const parsed = JSON.parse(body) as { detail?: unknown; error?: unknown; message?: unknown };
        const extracted = parsed.detail ?? parsed.error ?? parsed.message;
        if (typeof extracted === "string" && extracted.trim()) {
          message = extracted.trim();
        }
      } catch {
        /* keep fallback message */
      }
    }
    throw new ApiError(resp.status, `${resp.status}: ${message}`);
  }
  if (resp.status === 204 || resp.headers.get("content-length") === "0") {
    return undefined as T;
  }
  const text = await resp.text();
  if (!text.trim()) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

export const api = {
  status: async (): Promise<SystemStatus> => {
    try {
      return await req<SystemStatus>("/api/status");
    } catch {
      return (await loadDemoWorkspace()).status;
    }
  },
  scenarios: async (): Promise<{ scenarios: Scenario[]; available_faults: string[]; postures: string[] }> => {
    try {
      return await req<{ scenarios: Scenario[]; available_faults: string[]; postures: string[] }>("/api/scenarios");
    } catch {
      return (await loadDemoWorkspace()).scenarios;
    }
  },
  runs: async (): Promise<{ runs: RunRecord[] }> => {
    try {
      return await req<{ runs: RunRecord[] }>("/api/runs");
    } catch {
      return { runs: (await loadDemoWorkspace()).runs };
    }
  },
  runDetail: async (id: string): Promise<RunDetail> => {
    try {
      return await req<RunDetail>(`/api/runs/${encodeURIComponent(id)}`);
    } catch (err) {
      const ws = await loadDemoWorkspace();
      const found = ws.run_details[id];
      if (found) return found;
      throw err;
    }
  },
  createRun: (payload: {
    scenario_id: string;
    posture: string;
    target_id?: string;
    custom_faults?: string[];
  }) =>
    req<{ run: RunRecord }>("/api/runs", {
      method: "POST",
      headers: { "Idempotency-Key": `ui_${randomHex(24)}` },
      body: JSON.stringify(payload),
    }),
  forkReplay: (runId: string, forkNodeKey: string, posture: string) =>
    req<{ run: RunRecord; diff: RunDiff }>(`/api/runs/${encodeURIComponent(runId)}/fork-replay`, {
      method: "POST",
      body: JSON.stringify({ fork_node_key: forkNodeKey, posture }),
    }),
  approvals: async (): Promise<{ approvals: ApprovalItem[] }> => {
    try {
      return await req<{ approvals: ApprovalItem[] }>("/api/approvals");
    } catch {
      return { approvals: (await loadDemoWorkspace()).approvals };
    }
  },
  decideApproval: (id: string, decision: "approved" | "rejected", reason: string) =>
    req<{ approval_id: string; status: string; saga_results: unknown[] }>(
      `/api/approvals/${encodeURIComponent(id)}/decide`,
      { method: "POST", body: JSON.stringify({ decision, reason, decided_by: "judge-console" }) }
    ),
  dlq: async (): Promise<{ items: DLQItem[] }> => {
    try {
      return await req<{ items: DLQItem[] }>("/api/dlq");
    } catch {
      return { items: (await loadDemoWorkspace()).dlq };
    }
  },
  ackDlq: (id: string) =>
    req<{ id: string; status: string; replay_count: number }>(`/api/dlq/${encodeURIComponent(id)}/ack`, {
      method: "POST",
    }),
  latestEvals: async (): Promise<LatestEvals> => {
    try {
      return await req<LatestEvals>("/api/evals/latest");
    } catch {
      const resp = await fetch("/evals-latest.json");
      if (!resp.ok) throw new Error("Could not load evaluation results");
      const data = (await resp.json()) as Record<string, unknown>;
      return { available: true, ...data } as LatestEvals;
    }
  },
  exportDataset: async (fmt: "dpo" | "sft" | "hf" | "blueprint"): Promise<Record<string, unknown>> => {
    try {
      return await req<Record<string, unknown>>(`/api/datasets/export?fmt=${fmt}`);
    } catch {
      const resp = await fetch("/demo-datasets.json");
      if (!resp.ok) throw new Error("Could not load dataset export");
      const all = (await resp.json()) as Record<string, Record<string, unknown>>;
      return all[fmt] ?? { format: fmt, count: 0 };
    }
  },
  exportDownloadUrl: (fmt: "dpo" | "sft" | "hf") =>
    `${BASE}/api/datasets/export?fmt=${fmt}&download=true`,
  apps: async (): Promise<{ apps: ConnectedAppRecord[] }> => {
    try {
      return await req<{ apps: ConnectedAppRecord[] }>("/api/apps");
    } catch {
      return { apps: readCachedAppsForCurrentSession() };
    }
  },
  inspectApp: async (appId: string): Promise<InspectedAppResponse> => {
    try {
      return await req<InspectedAppResponse>(`/api/apps/${encodeURIComponent(appId)}/inspect`);
    } catch {
      const app = readCachedAppsForCurrentSession().find((a) => a.id === appId);
      if (!app) throw new Error("Connected app not found in browser cache.");
      const probe = await req<{
        ok: boolean;
        status: string;
        latency_ms: number;
        tools_count: number;
        tools: string[];
        tool_specs?: Array<{
          name: string;
          description?: string;
          inputSchema?: Record<string, unknown>;
          annotations?: Record<string, unknown>;
        }>;
        protocol_version?: string | null;
        server_info?: { name?: string; version?: string } | null;
        security_headers?: Record<string, unknown>;
        protocol_log?: Array<{
          method: string;
          http_status: number;
          latency_ms: number;
          format: string;
          ok: boolean;
        }>;
        error: string | null;
        protocol: string;
      }>("/api/mcp?action=probe", {
        method: "POST",
        body: JSON.stringify({ endpoint: app.endpoint }),
      });
      const specs = probe.tool_specs ?? [];
      let totalTokens = 0;
      const enriched = specs.map((raw) => {
        const tok = estimateTokens(raw);
        totalTokens += tok;
        const schema = (raw.inputSchema ?? {}) as Record<string, unknown>;
        const props = (schema.properties ?? {}) as Record<string, unknown>;
        return {
          name: raw.name,
          description: raw.description ?? "",
          inputSchema: schema,
          annotations: raw.annotations ?? {},
          param_count: Object.keys(props).length,
          estimated_tokens: tok,
          sha256_pin: "live-browser-probe",
        };
      });
      return {
        app: {
          ...app,
          status: (probe.status as ConnectedAppRecord["status"]) || app.status,
          last_latency_ms: probe.latency_ms,
          tools_count: enriched.length,
          tools: enriched.map((t) => t.name),
          last_error: probe.error,
          last_checked_at: new Date().toISOString(),
        },
        status: probe.status,
        protocol: probe.protocol,
        protocol_version: probe.protocol_version ?? null,
        server_info: probe.server_info ?? null,
        latency_ms: probe.latency_ms,
        tools: enriched,
        tools_count: enriched.length,
        total_tokens: totalTokens,
        prompts: [],
        prompts_count: 0,
        resources: [],
        resources_count: 0,
        security_headers: probe.security_headers ?? {},
        protocol_log: probe.protocol_log ?? [],
        error: probe.error,
      };
    }
  },
  callAppTool: async (appId: string, toolName: string, args: Record<string, unknown>): Promise<ToolCallResponse> => {
    try {
      return await req<ToolCallResponse>(`/api/apps/${encodeURIComponent(appId)}/call-tool`, {
        method: "POST",
        body: JSON.stringify({ tool_name: toolName, arguments: args }),
      });
    } catch {
      const app = readCachedAppsForCurrentSession().find((a) => a.id === appId);
      if (!app) throw new Error("Connected app not found in browser cache.");
      return await req<ToolCallResponse>("/api/mcp?action=call", {
        method: "POST",
        body: JSON.stringify({ endpoint: app.endpoint, tool_name: toolName, arguments: args }),
      });
    }
  },
  auditApp: (appId: string, payload: { posture: string; custom_faults?: string[] }) =>
    req<{ run: RunRecord; app: ConnectedAppRecord }>(`/api/apps/${encodeURIComponent(appId)}/audit`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  pushAdaption: async () => {
    try {
      return await req<{ pushed: boolean; reason?: string; status_code?: number; endpoint?: string; response_excerpt?: string }>(
        "/api/datasets/push-adaption",
        { method: "POST" }
      );
    } catch {
      return {
        pushed: false,
        reason: "ADAPTION_API_KEY not configured on static host; local JSONL export is ready for upload.",
      };
    }
  },
};
