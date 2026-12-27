# FAULTLINE Architecture Map

## System Topology

```mermaid
flowchart TB
    UI["Judge Control Room (Vite + React + @xyflow/react + Dagre)"]
    API["FastAPI Control Plane (REST Idempotency-Key + SSE Last-Event-ID)"]
    FSM["Durable Core (Explicit FSM/DAG + Kahn Sort + CAS Locks + DBOS Hook)"]
    SWARM["5-Agent Foundry (Mapper -> Mutator -> MAST -> Synth -> Verifier)"]
    PROXY["Intercepting MCP Proxy (SHA-256 Pin + HMAC Cap + SSRF + Loop + cedarpy + Invariants)"]
    T1["Target 1: payouts_disputes (SQLite Double-Entry Ledger)"]
    T2["Target 2: ops_sql_analytics (Warehouse + Alert Webhook)"]
    DB["PostgreSQL + pgvector (Prod / Compose) or SQLite WAL (Zero-Docker Dev)"]
    LOOP["DPO / SFT / Blueprint Flywheel (+ Optional Adaption Labs Adapter)"]

    UI <--> API
    API --> FSM
    FSM --> SWARM
    SWARM --> PROXY
    PROXY --> T1
    PROXY --> T2
    FSM <--> DB
    SWARM --> LOOP
```

## Direct Code Inspection Map (For Judges)

| Engineering Guarantee | File | Key Symbol / Mechanism |
| :--- | :--- | :--- |
| Explicit FSM, Kahn DAG cycle guard, optimistic CAS, fork-on-replay | `packages/core/fsm.py` | `validate_dag_topology`, `cas_transition_node`, `create_forked_run` |
| Error taxonomy, full-jitter backoff, circuit breaker, 3-signal loop guard | `packages/core/resilience.py` | `FaultlineError`, `full_jitter_backoff_s`, `CircuitBreaker`, `SemanticLoopDetector` |
| HMAC capability tokens, SSRF blocklist, Unicode strip, secret scrubber | `packages/core/security.py` | `mint_capability_token`, `check_ssrf_url`, `scan_prompt_injection`, `scrub_secrets` |
| In-process multi-provider router (no LiteLLM Proxy) + daily spend cap | `packages/core/router.py` | `ModelRouter`, `check_and_record_spend` |
| Real Rust-backed Cedar PDP & syntax validator | `packages/mcp_proxy/pdp.py` | `compile_cedar_policy`, `evaluate_cedar_policy`, `check_cedar_syntax` |
| Canonical SHA-256 MCP manifest pinning (`CVE-2025-54136`) | `packages/mcp_proxy/protocol.py` | `hash_tool_manifest`, `verify_manifest_pin` |
| Deterministic silent-failure invariants (200-empty, 100x cents flip, drift) | `packages/mcp_proxy/invariants.py` | `check_invariants` |
| Intercepting MCP JSON-RPC 2.0 proxy pipeline | `packages/mcp_proxy/proxy.py` | `InterceptingMCPProxy.call_tool` |
| UC Berkeley MAST taxonomy classifier | `packages/foundry/mast.py` | `classify_traces_mast` |
| End-to-end 7-node DAG + HITL + fork diff + DPO emission | `packages/foundry/engine.py` | `execute_foundry_run`, `fork_and_replay_hardened` |
| DLQ & Saga reverse-topological compensation | `packages/core/saga.py` | `enqueue_dlq`, `run_saga_compensation` |
| Optional DBOS Transact Postgres durability bridge | `packages/core/durable.py` | `maybe_launch_dbos` |
| Adaption Labs-aligned DPO / SFT / HF / Blueprint exporter | `packages/core/synthetic.py` | `record_dpo_triplet`, `export_examples`, `try_push_adaption_dataset` |
| Reproducible A0–A3 ablation benchmark + Wilson CIs + McNemar test | `evals/run.py` | `run_benchmark` |

## Deliberate Design Choices
- **No LiteLLM Proxy:** Uses a lightweight in-process `ModelRouter` directly calling provider REST endpoints to avoid running an extra internet-exposed proxy container with historical CVE/supply-chain risk.
- **No LangGraph / CrewAI bloat:** Explicit Python FSM + optional in-process DBOS makes every state transition, CAS lock, and policy check directly inspectable.
- **Dual-DB portability:** Identical SQLAlchemy 2.x schema runs on `sqlite+aiosqlite` (instant zero-Docker local verification) and `postgresql+psycopg` + `pgvector` (Neon Free prod & Docker Compose).
- **Zero-key Judge Guarantee:** Every fresh DB runs 4 genuine end-to-end snapshot executions on startup so judges inspect real traces immediately at `/` without logging in or supplying API keys.
