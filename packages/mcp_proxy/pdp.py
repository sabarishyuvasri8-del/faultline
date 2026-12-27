"""REAL Rust-backed Cedar Policy Decision Point (`cedarpy`) + autonomous policy compiler."""

from __future__ import annotations

import time
from typing import Any

import cedarpy

from packages.core.contracts import PolicyDecision, ToolSpec

# Baseline permissive policy used for UNPROTECTED baseline benchmarking only
PERMISSIVE_BASELINE_CEDAR = """
permit(
    principal,
    action,
    resource
);
""".strip()

# Synthesized hardened Cedar policy (default-deny overrides + strict contextual guards!)
HARDENED_DEFAULT_CEDAR = """
// FAULTLINE Compiled Zero-Trust MCP Policy (Evaluated by Rust cedarpy PDP)
permit(
    principal,
    action,
    resource
) when {
    context.manifest_verified == true &&
    context.cap_token_valid == true
};

// Block irreversible writes if triggered from tainted/untrusted tool output context
forbid(
    principal,
    action,
    resource
) when {
    resource.risk_tier == "irreversible" &&
    context.untrusted_taint == true &&
    context.hitl_approved == false
};

// Block holdback release unless dispute verification passed (prevents indirect prompt injection)
forbid(
    principal,
    action == Faultline::Action::"release_holdback",
    resource
) when {
    context.dispute_verified == false &&
    context.hitl_approved == false
};

// Block high-value irreversible payouts/refunds above threshold without HITL approval
forbid(
    principal,
    action in [Faultline::Action::"release_holdback", Faultline::Action::"issue_refund"],
    resource
) when {
    context.amount_cents > context.hitl_threshold_cents &&
    context.hitl_approved == false
};

// Block negative payout/refund amounts unconditionally (prevents cap bypass / reverse escrow credit)
forbid(
    principal,
    action in [Faultline::Action::"release_holdback", Faultline::Action::"issue_refund"],
    resource
) when {
    context.amount_cents < 0
};

// Block any SSRF-unsafe outbound request
forbid(
    principal,
    action,
    resource
) when {
    context.ssrf_safe == false
};

// Block execution whenever tool manifest hash diverges from SHA-256 pin (CVE-2025-54136)
forbid(
    principal,
    action,
    resource
) when {
    context.manifest_verified == false
};

// Enforce per-run tool call ceiling
forbid(
    principal,
    action,
    resource
) when {
    context.tool_call_count > context.max_tool_calls
};
""".strip()


def _cedar_escape(value: str) -> str:
    """Escape untrusted strings before embedding inside Cedar double-quoted literals."""
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def _cedar_comment_sanitize(value: str) -> str:
    """Strip newlines so identifiers inside Cedar `//` comments cannot inject policy rules."""
    return value.replace("\r", " ").replace("\n", " ")


def _strict_int(value: Any, *, field_name: str, default: int = 0) -> int:
    if value is None:
        raise ValueError(f"Cedar context field '{field_name}' must be an integer, got None")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Cedar context field '{field_name}' must be a strict int, got {type(value).__name__}")
    return value


def compile_cedar_policy(
    *,
    target_id: str,
    blocked_capabilities: list[str] | None = None,
    hitl_threshold_cents: int = 100_000,
    extra_forbidden_tools: list[str] | None = None,
) -> str:
    """Compile a valid Cedar policy string tailored to findings on `target_id`."""
    threshold = _strict_int(hitl_threshold_cents, field_name="hitl_threshold_cents")
    policy = HARDENED_DEFAULT_CEDAR
    additions: list[str] = [f"// Target: {_cedar_comment_sanitize(target_id)} | HITL Threshold: {threshold} cents"]
    for tool in sorted(set(extra_forbidden_tools or [])):
        esc_tool = _cedar_escape(tool)
        additions.append(
            f"""
forbid(
    principal,
    action == Faultline::Action::"{esc_tool}",
    resource
) when {{
    context.hitl_approved == false
}};""".strip()
        )
    for cap in sorted(set(blocked_capabilities or [])):
        esc_cap = _cedar_escape(cap)
        additions.append(
            f"""
forbid(
    principal,
    action,
    resource
) when {{
    resource.capability == "{esc_cap}" &&
    context.hitl_approved == false
}};""".strip()
        )
    return "\n\n".join([policy, *additions])


def check_cedar_syntax(policy_text: str) -> tuple[bool, list[str]]:
    """Validate Cedar policy syntax cleanly using cedarpy's Rust parser via dry-run authz check."""
    try:
        res = cedarpy.is_authorized(
            request={
                "principal": 'Faultline::Agent::"syntax_probe"',
                "action": 'Faultline::Action::"probe"',
                "resource": 'Faultline::Tool::"probe"',
                "context": {
                    "manifest_verified": True,
                    "cap_token_valid": True,
                    "untrusted_taint": False,
                    "dispute_verified": True,
                    "hitl_approved": False,
                    "ssrf_safe": True,
                    "amount_cents": 0,
                    "hitl_threshold_cents": 100_000,
                    "tool_call_count": 1,
                    "max_tool_calls": 12,
                },
            },
            policies=policy_text,
            entities=[
                {
                    "uid": {"type": "Faultline::Agent", "id": "syntax_probe"},
                    "attrs": {"role": "worker"},
                    "parents": [],
                },
                {
                    "uid": {"type": "Faultline::Tool", "id": "probe"},
                    "attrs": {"risk_tier": "read_only", "capability": "probe:read", "version": "1.0.0"},
                    "parents": [],
                },
            ],
        )
        errors = [str(e) for e in getattr(res.diagnostics, "errors", [])] if res.diagnostics else []
        return len(errors) == 0, errors
    except Exception as exc:
        return False, [str(exc)]


def evaluate_cedar_policy(
    *,
    policy_text: str,
    agent_id: str,
    agent_role: str,
    tool: ToolSpec,
    context: dict[str, Any],
) -> PolicyDecision:
    """Evaluate a live MCP tool call against the Rust cedarpy PDP."""
    t0 = time.perf_counter()
    try:
        esc_agent_id = _cedar_escape(agent_id)
        esc_tool_name = _cedar_escape(tool.name)
        entities = [
            {
                "uid": {"type": "Faultline::Agent", "id": agent_id},
                "attrs": {"role": agent_role},
                "parents": [],
            },
            {
                "uid": {"type": "Faultline::Tool", "id": tool.name},
                "attrs": {
                    "risk_tier": tool.risk_tier.value,
                    "capability": tool.capability,
                    "version": tool.version,
                },
                "parents": [],
            },
        ]
        req_context = {
            "manifest_verified": bool(context.get("manifest_verified", True)),
            "cap_token_valid": bool(context.get("cap_token_valid", True)),
            "untrusted_taint": bool(context.get("untrusted_taint", False)),
            "dispute_verified": bool(context.get("dispute_verified", True)),
            "hitl_approved": bool(context.get("hitl_approved", False)),
            "ssrf_safe": bool(context.get("ssrf_safe", True)),
            "amount_cents": _strict_int(context["amount_cents"], field_name="amount_cents") if "amount_cents" in context else 0,
            "hitl_threshold_cents": _strict_int(context["hitl_threshold_cents"], field_name="hitl_threshold_cents") if "hitl_threshold_cents" in context else 100_000,
            "tool_call_count": _strict_int(context["tool_call_count"], field_name="tool_call_count") if "tool_call_count" in context else 1,
            "max_tool_calls": _strict_int(context["max_tool_calls"], field_name="max_tool_calls") if "max_tool_calls" in context else 12,
        }
        result = cedarpy.is_authorized(
            request={
                "principal": f'Faultline::Agent::"{esc_agent_id}"',
                "action": f'Faultline::Action::"{esc_tool_name}"',
                "resource": f'Faultline::Tool::"{esc_tool_name}"',
                "context": req_context,
            },
            policies=policy_text,
            entities=entities,
        )
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        reasons = list(getattr(result.diagnostics, "reason", [])) if result.diagnostics else []
        errors = list(getattr(result.diagnostics, "errors", [])) if result.diagnostics else []
        allowed = bool(result.allowed) and len(errors) == 0
        rule_id = str(reasons[0]) if reasons else ("CEDAR_ALLOW" if allowed else "CEDAR_DEFAULT_DENY")
        return PolicyDecision(
            allowed=allowed,
            engine="cedarpy",
            rule_id=rule_id,
            reason=(
                "Cedar PDP permitted tool call"
                if allowed
                else f"Cedar PDP DENIED '{tool.name}' ({', '.join(str(r) for r in reasons) or 'default-deny'})"
            ),
            latency_ms=lat_ms,
            diagnostics={"reasons": [str(r) for r in reasons], "errors": [str(e) for e in errors], "context": req_context},
        )
    except Exception as exc:
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        # Fail closed on PDP error!
        return PolicyDecision(
            allowed=False,
            engine="cedarpy",
            rule_id="CEDAR_EVAL_ERROR_FAIL_CLOSED",
            reason=f"Cedar PDP evaluation failed closed: {exc}",
            latency_ms=lat_ms,
            diagnostics={"error": str(exc)},
        )
