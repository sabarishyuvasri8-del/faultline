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
  status: () => req<SystemStatus>("/api/status"),
  scenarios: () =>
    req<{ scenarios: Scenario[]; available_faults: string[]; postures: string[] }>("/api/scenarios"),
  runs: () => req<{ runs: RunRecord[] }>("/api/runs"),
  runDetail: (id: string) => req<RunDetail>(`/api/runs/${encodeURIComponent(id)}`),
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
  approvals: () => req<{ approvals: ApprovalItem[] }>("/api/approvals"),
  decideApproval: (id: string, decision: "approved" | "rejected", reason: string) =>
    req<{ approval_id: string; status: string; saga_results: unknown[] }>(
      `/api/approvals/${encodeURIComponent(id)}/decide`,
      { method: "POST", body: JSON.stringify({ decision, reason, decided_by: "judge-console" }) }
    ),
  dlq: () => req<{ items: DLQItem[] }>("/api/dlq"),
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
  apps: () => req<{ apps: ConnectedAppRecord[] }>("/api/apps"),
  inspectApp: (appId: string) =>
    req<InspectedAppResponse>(`/api/apps/${encodeURIComponent(appId)}/inspect`),
  callAppTool: (appId: string, toolName: string, args: Record<string, unknown>) =>
    req<ToolCallResponse>(`/api/apps/${encodeURIComponent(appId)}/call-tool`, {
      method: "POST",
      body: JSON.stringify({ tool_name: toolName, arguments: args }),
    }),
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
