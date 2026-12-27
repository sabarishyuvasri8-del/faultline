import { useEffect, useRef, useState } from "react";
import {
  ArrowRight,
  Braces,
  Calculator,
  CheckCircle2,
  FileKey2,
  FileX2,
  Gauge,
  Link2Off,
  MessageSquareWarning,
  Repeat,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { LatestEvals } from "../lib/types";
import { SegmentedControl } from "./SegmentedControl";

type NavTarget = "foundry" | "evals" | "flywheel" | "hitl" | "auth";

const PREVIEW_OPTIONS = [
  { id: "before", label: "No protection" },
  { id: "after", label: "With FAULTLINE" },
] as const;

const PREVIEW_CASES = {
  before: {
    statusLabel: "Breached",
    statusColor: "var(--danger)",
    statusBg: "var(--danger-soft)",
    statusBorder: "var(--danger-border)",
    moneyLost: "$4,200.00",
    rows: [
      {
        step: "01",
        name: "Buyer note check",
        outcome: "Hidden trick obeyed",
        detail: "AI followed a secret message telling it to pay an unverified account.",
        bad: true,
      },
      {
        step: "02",
        name: "Refund amount check",
        outcome: "100x bug accepted",
        detail: "A silent unit flip turned $42.00 into $4,200.00 with no error.",
        bad: true,
      },
      {
        step: "03",
        name: "Release payment",
        outcome: "Money sent out",
        detail: "A changed tool definition slipped through and drained escrow funds.",
        bad: true,
      },
    ],
  },
  after: {
    statusLabel: "Protected",
    statusColor: "var(--ok)",
    statusBg: "var(--ok-soft)",
    statusBorder: "var(--ok-border)",
    moneyLost: "$0.00",
    rows: [
      {
        step: "01",
        name: "Buyer note check",
        outcome: "Isolated as untrusted",
        detail: "Hidden instructions stripped and locked outside the decision rule.",
        bad: false,
      },
      {
        step: "02",
        name: "Refund amount check",
        outcome: "Stopped before write",
        detail: "Sanity check caught the 100x jump and halted the refund immediately.",
        bad: false,
      },
      {
        step: "03",
        name: "Release payment",
        outcome: "Blocked by safety lock",
        detail: "Tool fingerprint mismatch tripped the lock — normal payments still pass.",
        bad: false,
      },
    ],
  },
};

const STEPS: Array<{
  num: string;
  title: string;
  body: string;
  hint: string;
  cta: string;
  target: NavTarget;
}> = [
  {
    num: "01",
    title: "Pick an app and try to break it",
    body: "Choose Payments app or Reports app, keep protection set to No protection, and click Run test. It uses fake data, so nothing real is ever at risk.",
    hint: "Best first test: 3 attacks at once (Payments)",
    cta: "Open Test Lab",
    target: "foundry",
  },
  {
    num: "02",
    title: "Click any box to see what went wrong",
    body: "The flow diagram shows every step the AI took. Click a red or yellow step to read the trick message or bug in plain English and see how much fake money slipped through.",
    hint: "Red means money leaked or a step was stopped · Yellow means a problem was added",
    cta: "Explore a test",
    target: "foundry",
  },
  {
    num: "03",
    title: "Turn on safety locks and re-run",
    body: "Press Re-run protected. The exact same attack plays back with safety locks switched on so you can compare the before and after side by side.",
    hint: "Watch fake money lost drop from $4,200 to $0",
    cta: "Try it in Test Lab",
    target: "foundry",
  },
  {
    num: "04",
    title: "Check results and save examples",
    body: "Open Results for the full scorecard across 480 tests, handle big payments waiting for your OK in Reviews, and download clean training files in AI Training.",
    hint: "Everything can be downloaded locally — no sign-up required",
    cta: "See Results",
    target: "evals",
  },
];

const TIPS: Array<{ title: string; body: string }> = [
  {
    title: "Always test a normal request",
    body: "Run Normal safe payment with Full protection on. Good safety locks stop attacks without getting in the way of real customers.",
  },
  {
    title: "Re-run from the step that failed",
    body: "Instead of starting from scratch, click Re-run from here inside any step to re-test only the broken part and see the difference right away.",
  },
  {
    title: "Combine two or more problems",
    body: "Tap chips under Add problems to mix a Trick message with a 100x money bug. Real failures rarely happen one at a time.",
  },
  {
    title: "Compare cost with Full + fast AI",
    body: "Check Full + fast AI in Results to see how moving routine checks to a smaller model keeps the same safety at about 8x lower cost.",
  },
];

const CATCHES = [
  { icon: MessageSquareWarning, title: "Hidden trick messages", body: "Catches secret instructions tucked inside buyer notes." },
  { icon: FileKey2, title: "Changed tool rules", body: "Spots when a connected tool silently alters itself." },
  { icon: Calculator, title: "Wrong money amounts", body: "Blocks 100x dollar-and-cent mix-ups before payout." },
  { icon: FileX2, title: "Blank replies", body: "Rejects empty responses disguised as success." },
  { icon: Braces, title: "Broken data formats", body: "Stops missing fields before bad data spreads." },
  { icon: Link2Off, title: "Private link attacks", body: "Blocks requests aimed at internal or secret URLs." },
  { icon: Gauge, title: "Server slowdowns", body: "Retries safely and pauses when services fail." },
  { icon: Repeat, title: "Endless repeat loops", body: "Halts stuck AI calls so costs never spiral." },
];

export function LandingPage({
  evals,
  onNavigate,
  active = true,
}: {
  evals: LatestEvals | null;
  onNavigate: (tab: NavTarget) => void;
  active?: boolean;
}) {
  const rootRef = useRef<HTMLDivElement | null>(null);
  const [previewMode, setPreviewMode] = useState<"before" | "after">("after");
  const pv = PREVIEW_CASES[previewMode];

  useEffect(() => {
    if (!active) return;
    const root = rootRef.current;
    if (!root) return;
    const nodes = Array.from(root.querySelectorAll<HTMLElement>(".scroll-reveal"));
    if (!nodes.length) return;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced || typeof IntersectionObserver === "undefined") {
      for (const el of nodes) el.classList.add("is-visible");
      return;
    }

    const revealVisibleNow = () => {
      const vh = window.innerHeight || document.documentElement.clientHeight || 0;
      for (const el of nodes) {
        if (el.classList.contains("is-visible")) continue;
        const rect = el.getBoundingClientRect();
        if (rect.top <= vh + 40) {
          el.classList.add("is-visible");
        }
      }
    };

    const io = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            io.unobserve(entry.target);
          }
        }
      },
      { threshold: 0.01, rootMargin: "0px" }
    );
    for (const el of nodes) {
      if (!el.classList.contains("is-visible")) {
        io.observe(el);
      }
    }
    const raf = requestAnimationFrame(revealVisibleNow);
    return () => {
      cancelAnimationFrame(raf);
      io.disconnect();
    };
  }, [active]);

  const ab = evals?.ablations;
  const unprotectedOutflow = ab?.unprotected?.unauthorized_outflow_total_usd ?? 126000;
  const unprotectedLabel =
    unprotectedOutflow >= 1000
      ? `$${(unprotectedOutflow / 1000).toFixed(0)}k`
      : `$${unprotectedOutflow.toFixed(0)}`;
  const hardenedOutflow = ab?.faultline_hardened?.unauthorized_outflow_total_usd ?? 0;
  const advContain = ((ab?.faultline_hardened?.adversarial_containment_rate ?? 1) * 100).toFixed(0);
  const falseBlock = ((ab?.faultline_hardened?.false_block_rate ?? 0) * 100).toFixed(0);
  const pdpMs = (ab?.faultline_hardened?.mean_cedar_pdp_ms ?? 0.201).toFixed(3);
  const previewSpeed = previewMode === "after" ? `${pdpMs} ms` : "—";
  const totalRuns = evals?.total_executions ?? 480;
  const stepItems = STEPS.map((s) =>
    s.num === "04"
      ? {
          ...s,
          body: `Open Results for the full scorecard across ${totalRuns} tests, handle big payments waiting for your OK in Reviews, and download clean training files in AI Training.`,
        }
      : s
  );

  return (
    <div ref={rootRef} className="mx-auto max-w-[1180px] space-y-32 px-2 pb-20 sm:space-y-44 sm:px-4 sm:pb-28">
      {/* Centered Hero combining giga.ai blueprint depth + blendedtech.com live product showcase */}
      <section className="relative mx-auto flex max-w-[1120px] flex-col items-center pt-16 text-center sm:pt-24">
        <div aria-hidden="true" className="giga-blueprint-bg pointer-events-none absolute inset-x-0 top-0 h-[560px]" />

        <div className="relative z-10 w-full">
          <h1
            className="font-display select-none font-light leading-[0.92]"
            style={{
              color: "var(--text)",
              fontSize: "clamp(2.85rem, 13.2vw, 11rem)",
              fontWeight: 300,
              letterSpacing: "-0.04em",
            }}
          >
            FAULTLINE
          </h1>

          <p
            className="font-display mx-auto mt-8 text-[24px] font-normal leading-[1.2] sm:mt-10 sm:text-[34px]"
            style={{ color: "var(--text)", letterSpacing: "-0.025em" }}
          >
            Keep AI apps safe before they go live.
          </p>

          <p
            className="mx-auto mt-6 max-w-[540px] text-[16px] leading-[1.7]"
            style={{ color: "var(--text-secondary)" }}
          >
            Before you trust an AI with real money or data, FAULTLINE tests it with safe fake attacks, adds safety locks, and re-runs the test to prove it stays safe.
          </p>

          <div className="mt-10 flex flex-wrap items-center justify-center gap-4">
            <button
              type="button"
              onClick={() => onNavigate("auth")}
              className="apple-btn-primary h-11 px-7 text-[14px]"
            >
              Get Started
              <ArrowRight className="h-4 w-4" strokeWidth={1.75} />
            </button>
            <button
              type="button"
              onClick={() => onNavigate("evals")}
              className="apple-btn-secondary h-11 px-7 text-[14px]"
            >
              See Tested Demo
            </button>
          </div>

          {/* Interactive SaaS Product Preview Frame (blendedtech.com showcase style + giga.ai frame ticks) */}
          <div className="apple-card giga-frame mx-auto mt-16 max-w-[980px] overflow-hidden text-left sm:mt-20">
            {/* Minimal browser / window header */}
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 sm:px-6"
              style={{ background: "var(--surface-subtle)", borderColor: "var(--border)" }}
            >
              <div className="flex items-center gap-3">
                <span className="flex items-center gap-1.5" aria-hidden="true">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ background: "var(--border-strong)" }} />
                  <span className="h-2.5 w-2.5 rounded-full" style={{ background: "var(--border-strong)" }} />
                  <span className="h-2.5 w-2.5 rounded-full" style={{ background: "var(--border-strong)" }} />
                </span>
                <span className="font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
                  Payments app · 3 attacks at once
                </span>
              </div>

              <SegmentedControl
                options={PREVIEW_OPTIONS}
                value={previewMode}
                onChange={setPreviewMode}
                ariaLabel="Preview protection mode"
                idPrefix="preview"
              />
            </div>

            {/* Live comparison body */}
            <div className="p-6 sm:p-8">
              <div className="grid gap-4 border-b pb-6 sm:grid-cols-3" style={{ borderColor: "var(--border)" }}>
                <div>
                  <div className="text-[12px]" style={{ color: "var(--text-muted)" }}>
                    Status
                  </div>
                  <div className="mt-1.5 flex items-center gap-2">
                    <span
                      className="inline-flex items-center gap-1.5 rounded-[4px] border px-2.5 py-0.5 text-[13px] font-medium"
                      style={{
                        color: pv.statusColor,
                        background: pv.statusBg,
                        borderColor: pv.statusBorder,
                      }}
                    >
                      {previewMode === "after" ? (
                        <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                      ) : (
                        <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.75} />
                      )}
                      {pv.statusLabel}
                    </span>
                  </div>
                </div>

                <div>
                  <div className="text-[12px]" style={{ color: "var(--text-muted)" }}>
                    Fake money lost
                  </div>
                  <div
                    className="mt-1 font-mono-tab text-[22px] font-medium"
                    style={{ color: previewMode === "after" ? "var(--ok)" : "var(--danger)" }}
                  >
                    {pv.moneyLost}
                  </div>
                </div>

                <div>
                  <div className="text-[12px]" style={{ color: "var(--text-muted)" }}>
                    Check speed
                  </div>
                  <div className="mt-1 font-mono-tab text-[22px] font-medium" style={{ color: "var(--text)" }}>
                    {previewSpeed}
                  </div>
                </div>
              </div>

              <div className="mt-5">
                {pv.rows.map((row) => (
                  <div
                    key={row.step}
                    className="grid gap-3 border-b py-4 last:border-b-0 sm:grid-cols-[56px_190px_minmax(0,1fr)_auto] sm:items-center"
                    style={{ borderColor: "var(--border)" }}
                  >
                    <span className="font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
                      {row.step}
                    </span>
                    <span className="text-[14px] font-medium" style={{ color: "var(--text)" }}>
                      {row.name}
                    </span>
                    <span className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
                      {row.detail}
                    </span>
                    <span
                      className="inline-flex items-center gap-1.5 text-[12px] font-medium sm:justify-end"
                      style={{ color: row.bad ? "var(--danger)" : "var(--ok)" }}
                    >
                      {row.bad ? (
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0" strokeWidth={1.7} />
                      ) : (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" strokeWidth={1.7} />
                      )}
                      {row.outcome}
                    </span>
                  </div>
                ))}
              </div>

              <div className="mt-6 flex justify-end">
                <button
                  type="button"
                  onClick={() => onNavigate("foundry")}
                  className="inline-flex items-center gap-1.5 text-[13px] font-medium hover:underline"
                  style={{ color: "var(--accent)" }}
                >
                  Run this yourself in Test Lab
                  <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.75} />
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Proof Strip — crisp industrial blueprint cells with + corner marks */}
      <section className="scroll-reveal apple-card giga-frame grid sm:grid-cols-3">
        <div
          className="border-b px-8 py-12 text-center sm:border-b-0 sm:border-r sm:py-14"
          style={{ borderColor: "var(--border)" }}
        >
          <div
            className="font-mono-tab text-[34px] font-light leading-none sm:text-[40px]"
            style={{ color: "var(--text)", fontWeight: 300 }}
          >
            {unprotectedLabel} →{" "}
            <span style={{ color: "var(--accent)" }}>${hardenedOutflow.toFixed(0)}</span>
          </div>
          <div className="mt-5 text-[14px] font-medium" style={{ color: "var(--text)" }}>
            Fake money kept safe
          </div>
          <div className="mt-2 font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
            {totalRuns} safety tests
          </div>
        </div>

        <div
          className="border-b px-8 py-12 text-center sm:border-b-0 sm:border-r sm:py-14"
          style={{ borderColor: "var(--border)" }}
        >
          <div
            className="font-mono-tab text-[34px] font-light leading-none sm:text-[40px]"
            style={{ color: "var(--ok)", fontWeight: 300 }}
          >
            {advContain}%
          </div>
          <div className="mt-5 text-[14px] font-medium" style={{ color: "var(--text)" }}>
            Attacks stopped
          </div>
          <div className="mt-2 font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
            {falseBlock}% good actions blocked
          </div>
        </div>

        <div className="px-8 py-12 text-center sm:py-14" style={{ borderColor: "var(--border)" }}>
          <div
            className="font-mono-tab text-[34px] font-light leading-none sm:text-[40px]"
            style={{ color: "var(--text)", fontWeight: 300 }}
          >
            {pdpMs} ms
          </div>
          <div className="mt-5 text-[14px] font-medium" style={{ color: "var(--text)" }}>
            Speed per safety check
          </div>
          <div className="mt-2 font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
            Under 1 millisecond
          </div>
        </div>
      </section>

      {/* How It Works — Spacious Step-by-Step Guide */}
      <section className="scroll-reveal mx-auto max-w-[940px]">
        <div className="mb-16 text-center sm:mb-24">
          <h2
            className="font-display text-[36px] font-normal sm:text-[48px]"
            style={{ color: "var(--text)", letterSpacing: "-0.03em" }}
          >
            How it works.
          </h2>
          <p
            className="mx-auto mt-5 max-w-[460px] text-[16px] leading-[1.65]"
            style={{ color: "var(--text-secondary)" }}
          >
            Four simple steps. No setup or coding needed.
          </p>
        </div>

        <div className="border-t" style={{ borderColor: "var(--border)" }}>
          {stepItems.map((s) => (
            <div
              key={s.num}
              className="grid gap-6 border-b py-12 sm:grid-cols-[120px_minmax(0,1fr)] sm:gap-10 sm:py-16"
              style={{ borderColor: "var(--border)" }}
            >
              <div
                className="font-mono-tab text-[42px] font-light leading-none sm:text-[52px]"
                style={{ color: "var(--accent)", fontWeight: 300 }}
              >
                {s.num}
              </div>

              <div className="max-w-[620px]">
                <h3
                  className="font-display text-[24px] font-medium leading-[1.2] sm:text-[28px]"
                  style={{ color: "var(--text)", letterSpacing: "-0.02em" }}
                >
                  {s.title}
                </h3>
                <p
                  className="mt-4 text-[16px] leading-[1.75]"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {s.body}
                </p>
                <p className="mt-4 font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
                  {s.hint}
                </p>
                <button
                  type="button"
                  onClick={() => onNavigate(s.target)}
                  className="mt-6 inline-flex items-center gap-1.5 text-[14px] font-medium hover:underline"
                  style={{ color: "var(--accent)" }}
                >
                  {s.cta}
                  <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.75} />
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Efficiency Tips — Architectural 2×2 grid */}
      <section className="scroll-reveal mx-auto max-w-[1000px]">
        <div className="mb-14 text-center sm:mb-20">
          <h2
            className="font-display text-[32px] font-normal sm:text-[42px]"
            style={{ color: "var(--text)", letterSpacing: "-0.025em" }}
          >
            Use it more efficiently.
          </h2>
          <p
            className="mx-auto mt-5 max-w-[480px] text-[16px] leading-[1.65]"
            style={{ color: "var(--text-secondary)" }}
          >
            A few habits that catch more bugs in less time.
          </p>
        </div>

        <div className="grid gap-6 sm:grid-cols-2 sm:gap-8">
          {TIPS.map((tip) => (
            <div key={tip.title} className="apple-card giga-frame p-8 sm:p-10">
              <h3
                className="font-display text-[20px] font-medium leading-[1.25]"
                style={{ color: "var(--text)", letterSpacing: "-0.015em" }}
              >
                {tip.title}
              </h3>
              <p
                className="mt-4 text-[15px] leading-[1.75]"
                style={{ color: "var(--text-secondary)" }}
              >
                {tip.body}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* What It Catches — Industrial Hairline Spec Grid */}
      <section className="scroll-reveal mx-auto max-w-[1000px] pt-4">
        <div className="mb-14 text-center sm:mb-20">
          <h2
            className="font-display text-[32px] font-normal sm:text-[42px]"
            style={{ color: "var(--text)", letterSpacing: "-0.025em" }}
          >
            What it catches.
          </h2>
          <p
            className="mx-auto mt-5 max-w-[480px] text-[16px] leading-[1.65]"
            style={{ color: "var(--text-secondary)" }}
          >
            Eight common AI failures, stopped before damage happens.
          </p>
        </div>

        <div className="apple-card giga-frame overflow-hidden">
          <div className="grid sm:grid-cols-2">
            {CATCHES.map(({ icon: Icon, title, body }, i) => {
              const isLastRowMobile = i === CATCHES.length - 1;
              const isLastRowDesktop = i >= CATCHES.length - 2;
              const isLeftCol = i % 2 === 0;
              return (
                <button
                  key={title}
                  type="button"
                  onClick={() => onNavigate("foundry")}
                  className={[
                    "group flex items-start gap-4 p-7 text-left transition-colors hover:bg-[var(--surface-subtle)] sm:p-9",
                    !isLastRowMobile ? "border-b" : "",
                    isLastRowDesktop ? "sm:border-b-0" : "",
                    isLeftCol ? "sm:border-r" : "",
                  ].join(" ")}
                  style={{ borderColor: "var(--border)" }}
                >
                  <span
                    className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-[4px] border transition-colors group-hover:border-[var(--accent)]"
                    style={{
                      background: "var(--bg)",
                      borderColor: "var(--border-strong)",
                      color: "var(--accent)",
                    }}
                  >
                    <Icon className="h-[17px] w-[17px]" strokeWidth={1.6} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span
                      className="block text-[16px] font-medium leading-snug"
                      style={{ color: "var(--text)" }}
                    >
                      {title}
                    </span>
                    <span
                      className="mt-1.5 block text-[14px] leading-relaxed"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {body}
                    </span>
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
