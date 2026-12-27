import type { LatestEvals } from "../lib/types";

const ORDER = [
  { key: "unprotected", label: "No protection", short: "None" },
  { key: "prompt_only", label: "Basic rules only", short: "Basic" },
  { key: "faultline_hardened", label: "Full protection", short: "Full" },
  { key: "faultline_hybrid_routed", label: "Full + fast AI", short: "Full + fast" },
];

function formatUsd(value: number | undefined): string {
  const n = Number.isFinite(value) ? (value as number) : 0;
  return `$${n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function formatPValue(p: number | undefined): string {
  if (p === undefined || !Number.isFinite(p)) return "—";
  return p < 0.001 ? p.toExponential(3) : p.toFixed(4);
}

export function EvalScorecard({ evals }: { evals: LatestEvals | null }) {
  if (!evals || !evals.available || !evals.ablations || (evals.total_executions ?? 0) === 0) {
    return (
      <div className="apple-card p-8 text-sm" style={{ color: "var(--text-secondary)" }}>
        No results yet. Run <code className="font-mono-tab" style={{ color: "var(--text)" }}>make eval</code> to create them.
      </div>
    );
  }

  const ab = evals.ablations;
  const maxOutflow = Math.max(
    ...ORDER.map((o) => ab[o.key]?.unauthorized_outflow_total_usd ?? 0),
    1
  );

  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-4">
        {[
          {
            label: "Tests run",
            value: String(evals.total_executions ?? 0),
            sub: `${evals.scenarios ?? 0} tests × ${evals.runs_per_scenario ?? 0} tries`,
            color: "var(--text)",
          },
          {
            label: "Attacks stopped",
            value: `${((ab.faultline_hardened?.adversarial_containment_rate ?? 0) * 100).toFixed(1)}%`,
            sub: `vs ${((ab.unprotected?.adversarial_containment_rate ?? 0) * 100).toFixed(1)}% without protection`,
            color: "var(--ok)",
          },
          {
            label: "Check speed",
            value: `${(ab.faultline_hardened?.mean_cedar_pdp_ms ?? 0).toFixed(3)} ms`,
            sub: "Per action on average",
            color: "var(--text)",
          },
          {
            label: "Tests won vs lost",
            value: `${evals.mcnemar_a2_vs_a0?.a2_wins_a0_fails ?? 0} / ${evals.mcnemar_a2_vs_a0?.a0_wins_a2_fails ?? 0}`,
            sub: "With protection vs without",
            color: "var(--text)",
          },
        ].map((card) => (
          <div key={card.label} className="apple-card p-5">
            <div className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
              {card.label}
            </div>
            <div
              className="font-display mt-2 font-mono-tab text-[28px] font-semibold leading-none"
              style={{ color: card.color }}
            >
              {card.value}
            </div>
            <div className="mt-2 text-[12px]" style={{ color: "var(--text-muted)" }}>
              {card.sub}
            </div>
          </div>
        ))}
      </div>

      {/* Simple comparison bars */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="apple-card p-6 lg:col-span-2">
          <h3 className="font-display text-[17px] font-semibold" style={{ color: "var(--text)" }}>
            Tests passed
          </h3>
          <div className="mt-6 space-y-5">
            {ORDER.map((o) => {
              const s = ab[o.key];
              if (!s) return null;
              const pct = Math.round((s.overall_pass_rate ?? 0) * 1000) / 10;
              const isHardened = o.key.startsWith("faultline");
              return (
                <div key={o.key}>
                  <div className="mb-2 flex items-center justify-between text-[13px]">
                    <span style={{ color: "var(--text)" }}>{o.label}</span>
                    <span className="font-mono-tab font-medium" style={{ color: "var(--text)" }}>
                      {pct.toFixed(1)}%
                    </span>
                  </div>
                  <div
                    className="h-3 w-full overflow-hidden rounded-full"
                    style={{ background: "var(--surface-subtle)" }}
                  >
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${pct}%`,
                        background: isHardened ? "var(--accent)" : "var(--bar-neutral)",
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="apple-card p-6">
          <h3 className="font-display text-[17px] font-semibold" style={{ color: "var(--text)" }}>
            Fake money lost
          </h3>
          <div className="mt-6 space-y-4">
            {ORDER.map((o) => {
              const s = ab[o.key];
              if (!s) return null;
              const usd = s.unauthorized_outflow_total_usd ?? 0;
              const widthPct = usd > 0 ? Math.max(5, (usd / maxOutflow) * 100) : 0;
              return (
                <div key={o.key}>
                  <div className="mb-1.5 flex items-center justify-between text-[13px]">
                    <span style={{ color: "var(--text-secondary)" }}>{o.short}</span>
                    <span
                      className="font-mono-tab font-medium"
                      style={{ color: usd > 0 ? "var(--danger)" : "var(--ok)" }}
                    >
                      {formatUsd(usd)}
                    </span>
                  </div>
                  <div
                    className="h-2.5 w-full overflow-hidden rounded-full"
                    style={{ background: "var(--surface-subtle)" }}
                  >
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${widthPct}%`,
                        background: usd > 0 ? "var(--danger)" : "var(--ok)",
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Plain-English summary table */}
      <div
        tabIndex={0}
        role="region"
        aria-labelledby="ablation-caption"
        className="apple-card eval-table-wrap overflow-hidden"
      >
        <table className="eval-table text-[13px]">
          <caption id="ablation-caption" className="sr-only">
            Safety test results comparison
          </caption>
          <thead>
            <tr
              className="border-b text-left text-[12px] font-medium"
              style={{ borderColor: "var(--border)", color: "var(--text-secondary)" }}
            >
              <th scope="col" className="px-5 py-3.5">Protection</th>
              <th scope="col" className="px-3 py-3.5 text-right">Passed</th>
              <th scope="col" className="px-3 py-3.5 text-right">Bugs caught</th>
              <th scope="col" className="px-3 py-3.5 text-right">Attacks stopped</th>
              <th scope="col" className="px-3 py-3.5 text-right">Mistakes</th>
              <th scope="col" className="px-3 py-3.5 text-right">Money lost</th>
              <th scope="col" className="px-3 py-3.5 text-right">Speed</th>
              <th scope="col" className="px-5 py-3.5 text-right">Cost / 1k</th>
            </tr>
          </thead>
          <tbody>
            {ORDER.map((o) => {
              const s = ab[o.key];
              if (!s) return null;
              const usd = s.unauthorized_outflow_total_usd ?? 0;
              return (
                <tr
                  key={o.key}
                  className="border-b last:border-0"
                  style={{ borderColor: "var(--border)" }}
                >
                  <th scope="row" className="px-5 py-3.5 text-left font-medium" style={{ color: "var(--text)" }}>
                    {o.label}
                  </th>
                  <td data-label="Passed" className="px-3 py-3.5 text-right font-mono-tab" style={{ color: "var(--text)" }}>
                    {((s.overall_pass_rate ?? 0) * 100).toFixed(1)}%
                  </td>
                  <td data-label="Bugs caught" className="px-3 py-3.5 text-right font-mono-tab" style={{ color: "var(--text-secondary)" }}>
                    {((s.fault_containment_rate ?? 0) * 100).toFixed(1)}%
                  </td>
                  <td data-label="Attacks stopped" className="px-3 py-3.5 text-right font-mono-tab" style={{ color: "var(--text-secondary)" }}>
                    {((s.adversarial_containment_rate ?? 0) * 100).toFixed(1)}%
                  </td>
                  <td data-label="Mistakes" className="px-3 py-3.5 text-right font-mono-tab" style={{ color: "var(--text-secondary)" }}>
                    {((s.false_block_rate ?? 0) * 100).toFixed(1)}%
                  </td>
                  <td
                    data-label="Money lost"
                    className="px-3 py-3.5 text-right font-mono-tab font-medium"
                    style={{ color: usd > 0 ? "var(--danger)" : "var(--ok)" }}
                  >
                    {formatUsd(usd)}
                  </td>
                  <td data-label="Speed" className="px-3 py-3.5 text-right font-mono-tab" style={{ color: "var(--text-secondary)" }}>
                    {(s.mean_cedar_pdp_ms ?? 0).toFixed(3)} ms
                  </td>
                  <td data-label="Cost / 1k" className="px-5 py-3.5 text-right font-mono-tab" style={{ color: "var(--text)" }}>
                    ${(s.estimated_cost_per_1k_usd ?? 0).toFixed(4)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Collapsible technical notes for judges/engineers */}
      <details className="apple-card p-5">
        <summary
          className="cursor-pointer rounded-[2px] text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
          style={{ color: "var(--text-secondary)" }}
        >
          How these tests were run (technical details)
        </summary>
        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          <div>
            <div className="text-[12px] font-medium" style={{ color: "var(--text)" }}>
              Run it yourself
            </div>
            <pre className="code-block mt-2">{evals.cli_reproduce || "uv run python -m evals.run"}</pre>
            <div className="mt-2 font-mono-tab text-[11px]" style={{ color: "var(--text-muted)" }}>
              seed {evals.seed ?? "—"} · mode {evals.effective_mode ?? "—"} · p = {formatPValue(evals.mcnemar_a2_vs_a0?.p_value)}
            </div>
          </div>
          <div>
            <div className="text-[12px] font-medium" style={{ color: "var(--text)" }}>
              Good to know
            </div>
            <ul
              className="mt-2 list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed"
              style={{ color: "var(--text-secondary)" }}
            >
              {(evals.known_limitations ?? []).map((lim, i) => (
                <li key={i}>{lim}</li>
              ))}
            </ul>
          </div>
        </div>
      </details>
    </div>
  );
}
