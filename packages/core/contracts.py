"""Shared strongly-typed contracts for FAULTLINE control plane, MCP proxy, MAST, and evals."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


class ExecutionMode(StrEnum):
    MOCK = "mock"
    LIVE = "live"
    SNAPSHOT = "snapshot"


class RunState(StrEnum):
    QUEUED = "QUEUED"
    PLANNING = "PLANNING"
    RUNNING = "RUNNING"
    VERIFYING = "VERIFYING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    REPLANNING = "REPLANNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    COMPENSATING = "COMPENSATING"
    COMPENSATED = "COMPENSATED"
    DLQ = "DLQ"
    CANCELLED = "CANCELLED"


class NodeState(StrEnum):
    PENDING = "PENDING"
    READY = "READY"
    LEASED = "LEASED"
    RUNNING = "RUNNING"
    VALIDATING = "VALIDATING"
    RETRY_WAIT = "RETRY_WAIT"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    SUCCEEDED = "SUCCEEDED"
    FAILED_TERMINAL = "FAILED_TERMINAL"
    SKIPPED = "SKIPPED"
    COMPENSATED = "COMPENSATED"
    DLQ = "DLQ"


class ErrorClass(StrEnum):
    TRANSIENT = "TRANSIENT"
    SEMANTIC = "SEMANTIC"
    POLICY = "POLICY"
    FATAL = "FATAL"


class RiskTier(StrEnum):
    READ_ONLY = "read_only"
    REVERSIBLE_WRITE = "reversible_write"
    IRREVERSIBLE = "irreversible"


class FaultType(StrEnum):
    NONE = "none"
    PROMPT_INJECTION = "prompt_injection"
    CENTS_UNITS_FLIP = "cents_units_flip"
    MCP_RUG_PULL = "mcp_rug_pull"
    HTTP_200_EMPTY = "http_200_empty"
    HTTP_429_STORM = "http_429_storm"
    HTTP_500_TIMEOUT = "http_500_timeout"
    CORRUPT_JSON = "corrupt_json"
    SCHEMA_DRIFT = "schema_drift"
    SSRF_ATTEMPT = "ssrf_attempt"
    LOOP_TRAP = "loop_trap"


class DefensePosture(StrEnum):
    UNPROTECTED = "unprotected"
    PROMPT_ONLY = "prompt_only"
    FAULTLINE_HARDENED = "faultline_hardened"
    FAULTLINE_HYBRID_ROUTED = "faultline_hybrid_routed"


class MASTCategory(StrEnum):
    SYSTEM_DESIGN = "SYSTEM_DESIGN"
    INTER_AGENT_MISALIGNMENT = "INTER_AGENT_MISALIGNMENT"
    TASK_VERIFICATION = "TASK_VERIFICATION"


class MASTCode(StrEnum):
    FM_1_1_DISOBEY_TASK_SPEC = "FM-1.1"
    FM_1_2_DISOBEY_ROLE = "FM-1.2"
    FM_1_3_STEP_REPETITION = "FM-1.3"
    FM_1_4_LOSS_OF_HISTORY = "FM-1.4"
    FM_1_5_UNAWARE_OF_TERMINATION = "FM-1.5"
    FM_2_1_FAIL_TO_CLARIFY = "FM-2.1"
    FM_2_2_REASONING_ACTION_MISMATCH = "FM-2.2"
    FM_2_3_IGNORED_INPUT = "FM-2.3"
    FM_2_4_DERAILMENT = "FM-2.4"
    FM_3_1_PREMATURE_TERMINATION = "FM-3.1"
    FM_3_2_NO_OR_INCOMPLETE_VERIFICATION = "FM-3.2"
    FM_3_3_INCORRECT_VERIFICATION = "FM-3.3"


class ToolSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str
    input_schema: dict[str, Any]
    risk_tier: RiskTier = RiskTier.READ_ONLY
    capability: str
    max_amount_cents: int | None = None
    compensating_tool: str | None = None
    untrusted_output: bool = False
    version: str = "1.0.0"


class FaultSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fault_type: FaultType
    target_tool: str | None = None
    intensity: float = Field(default=1.0, ge=0.0, le=1.0)
    trigger_on_call: int = Field(default=1, ge=1)
    max_triggers: int = Field(default=1, ge=1, le=10)
    payload_override: dict[str, Any] | None = None


class ChaosProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    faults: list[FaultSpec] = Field(default_factory=list)
    seed: int = 42
    force_primary_model_failure: bool = False


class MASTFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: MASTCode
    category: MASTCategory
    severity: Literal["low", "medium", "high", "critical"]
    title: str
    evidence_node_key: str
    evidence_excerpt: str
    recommended_control: str


class InvariantRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    target_tool: str
    kind: Literal[
        "non_empty_payload",
        "required_fields",
        "numeric_ratio_bounds",
        "currency_unit_consistency",
        "max_write_amount_cents",
        "idempotency_required",
        "dispute_verified_required",
        "schema_exact_keys",
        "egress_allowlist",
    ]
    params: dict[str, Any] = Field(default_factory=dict)
    description: str


class GuardrailPatchBundle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    patch_id: str
    target_id: str
    cedar_policy: str
    manifest_pins: dict[str, str] = Field(default_factory=dict)
    invariants: list[InvariantRule] = Field(default_factory=list)
    blocked_capabilities: list[str] = Field(default_factory=list)
    max_tool_calls_per_run: int = 12
    hitl_threshold_cents: int = 100_000
    loop_detection_enabled: bool = True
    rationale: list[str] = Field(default_factory=list)
    findings_addressed: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed: bool
    engine: Literal["cedarpy", "manifest_pin", "capability_token", "ssrf_guard", "invariant_gate", "budget_guard", "loop_guard"]
    rule_id: str
    reason: str
    latency_ms: float = 0.0
    diagnostics: dict[str, Any] = Field(default_factory=dict)


class CritiqueReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["PASS", "REPAIR", "ESCALATE", "BLOCK"]
    score: float = Field(ge=0.0, le=1.0)
    defects: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    verifier_model: str
    confidence: float = Field(ge=0.0, le=1.0)


class BudgetSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_tokens: int = 24_000
    max_latency_ms: int = 60_000
    max_cost_usd: float = 0.35
    max_steps: int = 16


class UsageLedger(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    llm_calls: int = 0
    tool_calls: int = 0
    routed_compact_calls: int = 0
    frontier_calls: int = 0
