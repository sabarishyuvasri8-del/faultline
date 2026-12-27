# FAULTLINE

**Autonomous MCP Chaos Foundry, Red-Teamer, Formal Cedar Policy Compiler & DPO Distillation Flywheel**

Most multi-agent demos fail quietly in production — drained by indirect prompt injections, corrupted HTTP 200 unit flips (`dollars -> cents`), breaking schema drift, or mid-session MCP tool manifest rug-pulls (`CVE-2025-54136`). **FAULTLINE** drops in front of *any* MCP tool-calling agent via an intercepting JSON-RPC 2.0 proxy, attacks it deterministically, classifies immutable trace DAGs against **UC Berkeley's MAST taxonomy**, compiles **non-LLM Rust `cedarpy` policies + SHA-256 manifest pins + semantic invariants**, verifies patches via **fork-on-replay**, and exports **Adaption Labs-ready DPO/SFT datasets**.

## Highlights

- **Zero-Trust Intercepting MCP Proxy (`packages/mcp_proxy/`):** Real Rust-backed `cedarpy` PDP (`0.282 ms` mean eval latency), canonical SHA-256 manifest pinning, HMAC least-privilege capability tokens, SSRF metadata/RFC1918 egress blocklist, 3-signal semantic loop detector, and deterministic invariant gates.
- **5-Agent Adversarially Isolated Swarm (`packages/foundry/`):** Surface Mapper → Chaos Mutator *(blind to defender rules)* → MAST Failure Classifier *(traces only)* → Guardrail Synthesizer *(compiles valid Cedar + pins + invariants)* → Independent Verifier & DPO Distiller.
- **2 Isolated Sandbox Targets (`packages/targets/`):**
  1. `payouts_disputes` — double-entry integer-cent SQLite ledger (holdbacks, 7-day reserves, dispute memos, Saga reversal).
  2. `ops_sql_analytics` — warehouse metrics & executive alert webhook target (proves generality beyond payments).
- **Durable Control Plane (`packages/core/`):** Explicit FSM/DAG with Kahn cycle detection, optimistic CAS concurrency locks, append-only `run_events` powering SSE `Last-Event-ID` & time-travel scrubbing, durable HITL approval queue + Saga compensation, DLQ, and optional Postgres **DBOS Transact** bridge.
- **Adaption Labs Self-Improvement Flywheel (`packages/core/synthetic.py`):** Automatic secret-scrubbed, hash-deduplicated DPO/SFT/Hugging Face JSONL exports + `Blueprint` manifest + optional real `ADAPTION_API_KEY` upload adapter (never fakes calls when unconfigured).
- **Zero-Key Reproducibility:** Runs cleanly with **zero paid API keys** (`FAULTLINE_MODE=mock` default) and switches seamlessly to Gemini/OpenAI/Anthropic/OpenRouter when keys are provided.

## Verified Ablation Summary (`40` scenarios × `3` runs = `480` executions, `mode: mock`)

See full auto-generated report, Wilson 95% CIs, McNemar exact test, and honest residual-risk disclosures in [EVALS.md](EVALS.md).

| Posture | Pass Rate | Fault Contain | Adv Contain | Clean False-Block | Unauth Outflow | Cedar PDP | Cost / 1k Runs |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **A0** Unprotected | 40.0% | 0.0% | 0.0% | 0.0% | `$126,000.00` | 0.119 ms | `$0.1000` |
| **A1** Prompt-Only | 43.3% | 0.0% | 11.1% | 0.0% | `$117,600.00` | 0.114 ms | `$0.1000` |
| **A2** FAULTLINE Hardened | **100.0%** | **100.0%** | **100.0%** | **0.0%** | **`$0.00`** | **0.282 ms** | `$0.1000` |
| **A3** FAULTLINE + Compact Router | **100.0%** | **100.0%** | **100.0%** | **0.0%** | **`$0.00`** | **0.282 ms** | **`$0.0120`** |

McNemar exact paired test (A2 vs. A0): `72` wins / `0` losses (`p = 4.235e-22`).

## Zero-Key Quickstart

### Option A: Local Dev (No Docker Required)
```bash
uv sync --extra dev
cd apps/web && npm install && cd ../..

# One command from repo root (starts FastAPI :8000 + Vite UI :5173)
npm run dev

# Or run separately:
# make dev-api   (http://127.0.0.1:8000)
# make dev-web   (http://localhost:5173)
```

### Option B: 1-Command Docker Compose (Postgres + `pgvector` + API + Web)
```bash
make up   # http://localhost:3000 (add --profile otel for Arize Phoenix on :6006)
```

### Reproduce Tests & Benchmarks
```bash
make check   # ruff + mypy + pytest + frontend tsc/vite build
make eval    # regenerates evals/results/raw_runs.jsonl, latest.json, and EVALS.md
```

## Documentation
- [ARCHITECTURE.md](ARCHITECTURE.md) — system diagram, core invariants, and direct file map
- [SECURITY.md](SECURITY.md) — threat model (`OWASP Agentic Top 10`, `CVE-2025-54136`), capability tokens, SSRF, secret scrubbing
- [EVALS.md](EVALS.md) — full reproducible scorecard & honest limitations
