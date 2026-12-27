import { GitFork, ShieldAlert, ShieldCheck } from "lucide-react";
import type { OtelSpan, RunNode } from "../lib/types";

const STEP_LABELS: Record<string, string> = {
  surface_map: "1. Check tools",
  chaos_mutate: "2. Pick attacks",
  read_untrusted: "3. Read message",
  verify_settlement: "4. Check amount",
  execute_write: "5. Send action",
  mast_classify: "6. Find issues",
  synthesize_verify: "7. Add safety lock",
};

const ENGINE_LABELS: Record<string, string> = {
  cedarpy: "Safety rule",
  manifest_pin: "Tool fingerprint",
  capability_token: "Permission check",
  ssrf_guard: "Link check",
  invariant_gate: "Sanity check",
  loop_guard: "Repeat guard",
  budget_guard: "Spending limit",
};

export function NodeInspector({
  node,
  spans,
  cedarPolicy,
  onForkFromNode,
  busy,
}: {
  node: RunNode | null;
  spans: OtelSpan[];
  cedarPolicy?: string;
  onForkFromNode: (nodeKey: string) => void;
  busy: boolean;
}) {
  if (!node) {
    return (
      <div
        className="apple-card flex h-full items-center justify-center p-8 text-sm"
        style={{ color: "var(--text-secondary)" }}
      >
        Click any step above to see what happened.
      </div>
    );
  }

  const nodeSpans = (spans ?? []).filter((s) => s.node_id === node.id);
  const faults = node.faults_injected ?? [];
  const decisions = node.policy_decisions ?? [];
  const capabilityScope = node.capability_scope ?? [];
  const critiqueDefects = node.critique?.defects ?? [];
  const isFirstStep = node.node_key === "surface_map";

  return (
    <div className="apple-card flex flex-col gap-5 p-6">
      <div
        className="flex flex-wrap items-start justify-between gap-4 border-b pb-4"
        style={{ borderColor: "var(--border)" }}
      >
        <div>
          <h3 className="font-display text-[19px] font-semibold" style={{ color: "var(--text)" }}>
            {node.label || STEP_LABELS[node.node_key] || node.node_key}
          </h3>
          <p
            className="mt-1 flex flex-wrap items-center gap-2 font-mono-tab text-[12px]"
            style={{ color: "var(--text-secondary)" }}
          >
            <span>{(node.latency_ms ?? 0).toFixed(2)} ms</span>
            <span>·</span>
            <span>
              Try {node.attempt ?? 1} of {node.max_attempts ?? 1}
            </span>
          </p>
        </div>
        <div className="flex flex-col items-end gap-1">
          <button
            type="button"
            disabled={busy || isFirstStep}
            title={
              isFirstStep
                ? "Pick step 2 or later to re-run from a specific step."
                : "Re-run this test from this step with protection on"
            }
            aria-describedby={isFirstStep ? "fork-disabled-hint" : undefined}
            onClick={() => onForkFromNode(node.node_key)}
            className="apple-btn-secondary"
          >
            <GitFork className="h-3.5 w-3.5" strokeWidth={1.6} />
            Re-run from here
          </button>
          {isFirstStep && (
            <span id="fork-disabled-hint" className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              Pick step 2 or later to branch
            </span>
          )}
        </div>
      </div>

      {/* Simple status tag */}
      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        <span
          className="rounded-full px-2.5 py-1 font-medium"
          style={{
            background: node.output_schema_valid ? "var(--ok-soft)" : "var(--danger-soft)",
            color: node.output_schema_valid ? "var(--ok)" : "var(--danger)",
          }}
        >
          {node.output_schema_valid ? "Data format OK" : "Bad data format"}
        </span>
      </div>

      {/* Problems added */}
      {faults.length > 0 && (
        <div className="space-y-2">
          <div className="text-[13px] font-medium" style={{ color: "var(--warn)" }}>
            Problems added
          </div>
          {faults.map((f, idx) => (
            <div
              key={`${f.fault_type}-${idx}`}
              className="rounded-[12px] border px-4 py-3 text-[13px]"
              style={{
                background: "var(--warn-soft)",
                borderColor: "var(--warn-border)",
              }}
            >
              <div className="font-medium" style={{ color: "var(--warn)" }}>
                {f.fault_type.replace(/_/g, " ")}
              </div>
              {f.detail && (
                <div className="mt-1" style={{ color: "var(--text)" }}>
                  {f.detail}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Safety checks */}
      {decisions.length > 0 && (
        <div className="space-y-2">
          <div className="text-[13px] font-medium" style={{ color: "var(--text)" }}>
            Safety checks
          </div>
          <div className="space-y-2">
            {decisions.map((d, i) => (
              <div
                key={`${d.engine}-${d.rule_id}-${i}`}
                className="flex items-start gap-2.5 rounded-[12px] border px-4 py-3 text-[13px]"
                style={{
                  background: d.allowed ? "var(--ok-soft)" : "var(--danger-soft)",
                  borderColor: d.allowed ? "var(--ok-border)" : "var(--danger-border)",
                }}
              >
                {d.allowed ? (
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" style={{ color: "var(--ok)" }} strokeWidth={1.6} />
                ) : (
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" style={{ color: "var(--danger)" }} strokeWidth={1.6} />
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2 text-[12px]">
                    <span style={{ color: d.allowed ? "var(--ok)" : "var(--danger)", fontWeight: 500 }}>
                      {d.allowed ? "Allowed" : "Stopped"} · {ENGINE_LABELS[d.engine] ?? d.engine}
                    </span>
                    <span className="font-mono-tab text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      {(d.latency_ms ?? 0).toFixed(3)} ms
                    </span>
                  </div>
                  <div className="mt-1" style={{ color: "var(--text)" }}>
                    {d.reason}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Final check result */}
      {node.critique && (
        <div className="apple-card-soft p-4 text-[13px]">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[13px]">
            <span style={{ color: node.critique.verdict === "PASS" ? "var(--ok)" : "var(--danger)", fontWeight: 500 }}>
              {node.critique.verdict === "PASS" ? "Passed final review" : "Issues found"} ({Math.round((node.critique.score ?? 0) * 100)}%)
            </span>
          </div>
          {critiqueDefects.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5" style={{ color: "var(--text)" }}>
              {critiqueDefects.map((def, i) => (
                <li key={i}>{def}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Collapsible technical details for engineers & judges */}
      <details className="apple-card-soft p-4">
        <summary
          className="cursor-pointer rounded-[2px] text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
          style={{ color: "var(--text-secondary)" }}
        >
          Technical details
        </summary>
        <div className="mt-4 space-y-4">
          {capabilityScope.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[12px] font-medium" style={{ color: "var(--text)" }}>
                Permissions
              </div>
              <div className="flex flex-wrap gap-1.5">
                {capabilityScope.map((cap) => (
                  <span
                    key={cap}
                    className="rounded-[4px] border px-2 py-0.5 font-mono-tab text-[11px]"
                    style={{
                      background: "var(--surface)",
                      borderColor: "var(--border)",
                      color: "var(--text-secondary)",
                    }}
                  >
                    {cap}
                  </span>
                ))}
              </div>
            </div>
          )}

          {nodeSpans.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[12px] font-medium" style={{ color: "var(--text)" }}>
                Activity log
              </div>
              {nodeSpans.map((sp) => (
                <div
                  key={sp.span_id}
                  className="flex items-center justify-between gap-2 rounded-[10px] border px-3 py-2 font-mono-tab text-[11px]"
                  style={{
                    background: "var(--code-bg)",
                    borderColor: "var(--border)",
                    color: "var(--text-secondary)",
                  }}
                >
                  <span className="truncate" style={{ color: "var(--text)" }}>
                    {sp.op_name}
                  </span>
                  <span className="shrink-0">
                    {sp.status} · {sp.span_id}
                  </span>
                </div>
              ))}
            </div>
          )}

          <div className="space-y-1.5">
            <div className="text-[12px] font-medium" style={{ color: "var(--text)" }}>
              Raw output
            </div>
            <pre className="code-block max-h-[220px]">{JSON.stringify(node.output ?? {}, null, 2)}</pre>
          </div>

          {node.node_key === "synthesize_verify" && cedarPolicy && (
            <div className="space-y-1.5">
              <div className="text-[12px] font-medium" style={{ color: "var(--text)" }}>
                Safety rules (Cedar code)
              </div>
              <pre className="code-block max-h-[260px]">{cedarPolicy}</pre>
            </div>
          )}
        </div>
      </details>
    </div>
  );
}
