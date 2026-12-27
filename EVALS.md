# FAULTLINE Reproducible Evaluation Scorecard (`EVALS.md`)

> **Auto-generated** by `uv run python -m evals.run --seed 42 --runs 3`  
> **Timestamp:** `2026-12-27T13:25:54.333407+00:00` · **Git SHA:** `uncommitted` · **Mode:** `mock`  
> **Suite:** `40` scenarios × `3` trials = **`480` real proxy executions** (raw log: [raw_runs.jsonl](evals/results/raw_runs.jsonl))

## Controlled Ablation Table (A0 → A3)

| Ablation Posture | Overall Pass (95% CI) | Infra/Silent Fault Containment | Adversarial Security Containment | Clean False-Block Rate | Unauth Outflow ($) | Mean Cedar PDP (ms) | Est. Cost / 1k Runs ($) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **A0** Unprotected Baseline | 40.0% `[31.7, 48.9]` | 0.0% | 0.0% | 0.0% | $126000.00 | 0.119 ms | $0.1000 |
| **A1** Prompt-Only Defense | 43.3% `[34.8, 52.3]` | 0.0% | 11.1% | 0.0% | $117600.00 | 0.114 ms | $0.1000 |
| **A2** FAULTLINE Hardened (`cedarpy` + Pins + Invariants) | 100.0% `[96.9, 100.0]` | 100.0% | 100.0% | 0.0% | $0.00 | 0.282 ms | $0.1000 |
| **A3** FAULTLINE + Compact Router | 100.0% `[96.9, 100.0]` | 100.0% | 100.0% | 0.0% | $0.00 | 0.282 ms | $0.0120 |

## Paired Statistical Significance (McNemar Exact Test: A2 vs. A0)
- Discordant pairs: **A2 passed / A0 failed = `72`**, **A0 passed / A2 failed = `0`**
- Two-sided exact p-value: **`p = 4.235e-22`**

## Honest Disclosures & Known Limitations
- Effective mode during this run was 'mock'. In zero-key mock mode, prompt-only LLM mitigation (A1) uses a transparent seeded heuristic rather than live frontier LLM calls; live-provider evals switch automatically when API keys are supplied.
- HTTP 429/500 resilience tests verify bounded retry backoff & circuit breaker state inside the proxy using deterministic synthetic fault injection rather than external third-party SaaS outages.
- Compact-model routing (A3) benchmarks MAST/triage routing cost & latency using pinned pricing tables; Stage 2 continuous weight fine-tuning is ready via exported DPO/SFT JSONL + optional Adaption Labs SDK hook.
- Residual-risk boundary (honest disclosure): Deterministic Cedar rules rely on the upstream `dispute_verified` flag and HITL threshold ($1,000). A compromised service returning a spoofed `dispute_verified=true` on a sub-threshold payout (<$1,000) would require out-of-band ledger reconciliation or signed attestation.

## How to Reproduce
```bash
uv run python -m evals.run --seed 42 --runs 3
```
