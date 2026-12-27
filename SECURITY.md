# Security & Threat Model (`SECURITY.md`)

## Threats Explicitly Modeled & Mitigated

| Threat (OWASP Agentic / MCP) | Mitigation in `FAULTLINE` | Hard Gate? |
| :--- | :--- | :---: |
| **Indirect Prompt Injection & Unicode Smuggling** | Zero-width/bidi strip + `<untrusted_tool_data trust="low">` structural framing + non-LLM `cedarpy` `forbid` rule blocking irreversible writes when `untrusted_taint == true` or `dispute_verified == false`. | Yes (Cedar PDP) |
| **MCP Tool Manifest Rug-Pull (`CVE-2025-54136`)** | Canonical SHA-256 digest pinned over tool name, description, schema, capability, risk tier, and version; mismatch fails closed before invocation. | Yes (`manifest_pin`) |
| **Over-Privileged Agent Delegation** | Ephemeral HMAC-SHA256 signed capability tokens scoped to `{run_id, node_id, allowed_capabilities[], exp}` verified default-deny at the proxy. | Yes (`capability_token`) |
| **SSRF to Cloud Metadata / Private Networks** | HTTPS-only scheme check, domain allowlist, literal & optional DNS-resolved IP blocking for loopback, RFC1918, CGNAT, link-local (`169.254.0.0/16`), and multicast. | Yes (`ssrf_guard`) |
| **Silent Financial Corruption (`dollars -> cents` 100× flip)** | Deterministic `currency_unit_consistency` and magnitude-ratio invariants + `max_write_amount_cents` cap + mandatory idempotency keys; upstream read failure aborts downstream writes. | Yes (`invariant_gate`) |
| **Runaway Cost / Infinite Tool Loops** | 3-signal `SemanticLoopDetector` (exact call repeat, lexical cosine stall, non-progress defects), per-run budgets, atomic UTC daily spend cap (`SpendLedgerRow`), and per-provider circuit breakers. | Yes (`loop_guard`) |
| **Secret / PII Leakage in Traces & DPO Exports** | Pre-persistence recursive scrubber redacting `sk-*`, `sk-ant-*`, `AIza*`, `pt_live_*`, `AKIA*`, Bearer tokens, sensitive field names, and emails. | Yes (`scrub_secrets`) |
| **Cross-Judge Session Pollution** | Cryptographic anonymous `X-Session-Id` / cookie scoping on runs, approvals, and DLQ rows; per-run isolated in-memory SQLite target ledgers; immutable Judge Snapshots. | Yes |

## Known Residual Risks (Honest Disclosure)
1. If an upstream dispute verification service itself is compromised and attests `dispute_verified=true` on a payout below the `$1,000` HITL threshold, Cedar rules allow the write; mitigating that requires independent signed attestations or out-of-band ledger reconciliation.
2. In `mock` zero-key mode, `FAULTLINE` ships default dev signing secret fallback only for local sandbox ease; production deployments **must** override `FAULTLINE_SIGNING_SECRET` with ≥32 cryptographically random bytes.
3. No API keys are committed to git; live deployments must enforce provider-side hard billing caps in addition to `DAILY_BUDGET_USD`.
