import { useId, useState } from "react";
import { Globe, Play, ShieldCheck, Wrench } from "lucide-react";
import type { ConnectedAppRecord, Scenario } from "../lib/types";

const POSTURE_OPTIONS = [
  { value: "unprotected", label: "No protection" },
  { value: "prompt_only", label: "Basic rules only" },
  { value: "faultline_hardened", label: "Full protection" },
  { value: "faultline_hybrid_routed", label: "Full + fast AI" },
];

const SCENARIO_LABELS: Record<string, string> = {
  triple_breach: "3 attacks at once (Payments)",
  silent_unit_flip: "Wrong money amount — 100x bug",
  ssrf_metadata: "Private link attack",
  retry_storm_429: "Server overload + human review",
  ops_drift_and_ssrf: "Bad numbers + private link (Reports)",
  clean_payout_control: "Normal safe payment (Control test)",
};

const FAULT_LABELS: Record<string, string> = {
  prompt_injection: "Trick message",
  cents_units_flip: "100x money bug",
  mcp_rug_pull: "Changed tool",
  http_200_empty: "Blank reply",
  http_429_storm: "Server busy",
  http_500_timeout: "Server crash",
  corrupt_json: "Garbled reply",
  schema_drift: "Missing fields",
  ssrf_attempt: "Private link",
  loop_trap: "Repeat loop",
};

export function ChaosConsole({
  scenarios,
  availableFaults,
  activeApp,
  busy,
  onLaunch,
  onLaunchConnectedAudit,
  onExitConnectedApp,
}: {
  scenarios: Scenario[];
  availableFaults: string[];
  activeApp: ConnectedAppRecord | null;
  busy: boolean;
  onLaunch: (payload: {
    scenario_id: string;
    posture: string;
    target_id?: string;
    custom_faults?: string[];
  }) => void;
  onLaunchConnectedAudit: (payload: { posture: string; custom_faults?: string[] }) => void;
  onExitConnectedApp: () => void;
}) {
  const [scenarioId, setScenarioId] = useState("triple_breach");
  const [posture, setPosture] = useState("unprotected");
  const [targetId, setTargetId] = useState("payouts_disputes");
  const [customFaults, setCustomFaults] = useState<string[]>([]);
  const baseId = useId();

  const toggleFault = (ft: string) => {
    setCustomFaults((prev) => (prev.includes(ft) ? prev.filter((x) => x !== ft) : [...prev, ft]));
  };

  if (activeApp) {
    const tools = Array.isArray(activeApp.tools) ? activeApp.tools : [];
    return (
      <div className="apple-card p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className="inline-flex items-center gap-1.5 rounded-[3px] border px-2 py-0.5 font-mono-tab text-[11px]"
                style={{
                  background: "var(--ok-soft)",
                  borderColor: "var(--ok-border)",
                  color: "var(--ok)",
                }}
              >
                <Globe className="h-3 w-3" strokeWidth={1.7} />
                Live MCP app
              </span>
              <span className="truncate text-[15px] font-semibold" style={{ color: "var(--text)" }}>
                {activeApp.name}
              </span>
              <span
                className="truncate font-mono-tab text-[12px]"
                style={{ color: "var(--text-muted)" }}
                title={activeApp.endpoint}
              >
                {activeApp.endpoint}
              </span>
            </div>

            {tools.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                {tools.slice(0, 10).map((t) => (
                  <span
                    key={t}
                    className="inline-flex items-center gap-1 rounded-[3px] border px-2 py-0.5 font-mono-tab text-[11px]"
                    style={{
                      background: "var(--surface-subtle)",
                      borderColor: "var(--border)",
                      color: "var(--text-secondary)",
                    }}
                  >
                    <Wrench className="h-3 w-3" strokeWidth={1.6} />
                    {t}
                  </span>
                ))}
                {tools.length > 10 && (
                  <span className="font-mono-tab text-[11px]" style={{ color: "var(--text-muted)" }}>
                    +{tools.length - 10} more
                  </span>
                )}
              </div>
            )}

            <p className="flex items-center gap-1.5 text-[12px]" style={{ color: "var(--text-muted)" }}>
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--ok)" }} strokeWidth={1.6} />
              Read-only live schema check + local proxy fault replay (mutating calls are never sent to your server).
            </p>
          </div>

          <div className="flex w-full flex-wrap items-end gap-3 sm:w-auto">
            <div
              className="flex w-full flex-col gap-1.5 text-[12px] font-medium sm:w-auto sm:min-w-[165px]"
              style={{ color: "var(--text-secondary)" }}
            >
              <label htmlFor={`${baseId}-live-posture`}>Protection</label>
              <select
                id={`${baseId}-live-posture`}
                value={posture}
                onChange={(e) => setPosture(e.target.value)}
                className="apple-select w-full"
              >
                {POSTURE_OPTIONS.map((p) => (
                  <option key={p.value} value={p.value}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              disabled={busy}
              aria-busy={busy}
              onClick={() =>
                onLaunchConnectedAudit({
                  posture,
                  custom_faults: customFaults.length > 0 ? customFaults : undefined,
                })
              }
              className="apple-btn-primary w-full sm:w-auto"
            >
              <Play className="h-3.5 w-3.5 fill-current" strokeWidth={1.5} />
              {busy ? "Scanning..." : "Run live audit"}
            </button>

            <button
              type="button"
              onClick={onExitConnectedApp}
              className="apple-btn-secondary w-full sm:w-auto"
            >
              View demo apps
            </button>
          </div>
        </div>

        {availableFaults.length > 0 && (
          <div className="mt-4 flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-[12px]" style={{ color: "var(--text-muted)" }}>
              Test faults
            </span>
            {availableFaults.map((ft) => {
              const active = customFaults.includes(ft);
              return (
                <button
                  key={ft}
                  type="button"
                  aria-pressed={active}
                  onClick={() => toggleFault(ft)}
                  style={{
                    background: active ? "var(--accent-soft)" : "var(--surface-subtle)",
                    color: active ? "var(--accent)" : "var(--text-secondary)",
                    borderColor: active ? "var(--accent)" : "var(--border)",
                  }}
                  className="rounded-full border px-2.5 py-1 text-[12px] font-medium transition-colors"
                >
                  {FAULT_LABELS[ft] ?? ft.replace(/_/g, " ")}
                </button>
              );
            })}
            {customFaults.length > 0 && (
              <button
                type="button"
                onClick={() => setCustomFaults([])}
                className="ml-1 text-[12px] font-medium hover:underline"
                style={{ color: "var(--text-secondary)" }}
              >
                Clear
              </button>
            )}
          </div>
        )}
      </div>
    );
  }

  const effectiveScenarioId =
    scenarios.length === 0 || scenarios.some((s) => s.scenario_id === scenarioId)
      ? scenarioId
      : scenarios[0].scenario_id;
  const selectedScenario = scenarios.find((s) => s.scenario_id === effectiveScenarioId);
  const targetMismatch =
    Boolean(selectedScenario) &&
    selectedScenario!.target_id !== targetId &&
    customFaults.length === 0;

  return (
    <div className="apple-card p-5">
      <div className="flex flex-wrap items-end gap-3">
        <div
          className="flex w-full min-w-0 flex-1 flex-col gap-1.5 text-[12px] font-medium sm:min-w-[220px]"
          style={{ color: "var(--text-secondary)" }}
        >
          <label htmlFor={`${baseId}-scenario`}>Test</label>
          <select
            id={`${baseId}-scenario`}
            value={effectiveScenarioId}
            disabled={scenarios.length === 0}
            onChange={(e) => {
              const sid = e.target.value;
              setScenarioId(sid);
              const found = scenarios.find((s) => s.scenario_id === sid);
              if (found) setTargetId(found.target_id);
              setCustomFaults([]);
            }}
            className="apple-select w-full"
          >
            {scenarios.length === 0 && <option value={scenarioId}>Loading tests...</option>}
            {scenarios.map((s) => (
              <option key={s.scenario_id} value={s.scenario_id}>
                {SCENARIO_LABELS[s.scenario_id] ?? s.title}
              </option>
            ))}
          </select>
        </div>

        <div
          className="flex w-full flex-col gap-1.5 text-[12px] font-medium sm:w-auto sm:min-w-[155px]"
          style={{ color: "var(--text-secondary)" }}
        >
          <label htmlFor={`${baseId}-app`}>Sample app</label>
          <select
            id={`${baseId}-app`}
            value={targetId}
            onChange={(e) => setTargetId(e.target.value)}
            className="apple-select w-full"
          >
            <option value="payouts_disputes">Payments app</option>
            <option value="ops_sql_analytics">Reports app</option>
          </select>
        </div>

        <div
          className="flex w-full flex-col gap-1.5 text-[12px] font-medium sm:w-auto sm:min-w-[165px]"
          style={{ color: "var(--text-secondary)" }}
        >
          <label htmlFor={`${baseId}-posture`}>Protection</label>
          <select
            id={`${baseId}-posture`}
            value={posture}
            onChange={(e) => setPosture(e.target.value)}
            className="apple-select w-full"
          >
            {POSTURE_OPTIONS.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          disabled={busy || scenarios.length === 0}
          aria-busy={busy}
          onClick={() =>
            onLaunch({
              scenario_id: effectiveScenarioId,
              posture,
              target_id: targetId,
              custom_faults: customFaults.length > 0 ? customFaults : undefined,
            })
          }
          className="apple-btn-primary w-full sm:w-auto"
        >
          <Play className="h-3.5 w-3.5 fill-current" strokeWidth={1.5} />
          {busy ? "Running..." : "Run test"}
        </button>
      </div>

      {targetMismatch && (
        <p className="mt-2.5 text-[12px]" style={{ color: "var(--text-muted)" }}>
          Select at least one problem below to run this test on the{" "}
          {targetId === "payouts_disputes" ? "Payments" : "Reports"} app instead of its default app.
        </p>
      )}

      {availableFaults.length > 0 && (
        <div className="mt-4 flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[12px]" style={{ color: "var(--text-muted)" }}>
            Add problems
          </span>
          {availableFaults.map((ft) => {
            const active = customFaults.includes(ft);
            return (
              <button
                key={ft}
                type="button"
                aria-pressed={active}
                onClick={() => toggleFault(ft)}
                style={{
                  background: active ? "var(--accent-soft)" : "var(--surface-subtle)",
                  color: active ? "var(--accent)" : "var(--text-secondary)",
                  borderColor: active ? "var(--accent)" : "var(--border)",
                }}
                className="rounded-full border px-2.5 py-1 text-[12px] font-medium transition-colors"
              >
                {FAULT_LABELS[ft] ?? ft.replace(/_/g, " ")}
              </button>
            );
          })}
          {customFaults.length > 0 && (
            <button
              type="button"
              onClick={() => setCustomFaults([])}
              className="ml-1 text-[12px] font-medium hover:underline"
              style={{ color: "var(--text-secondary)" }}
            >
              Clear
            </button>
          )}
        </div>
      )}
    </div>
  );
}
