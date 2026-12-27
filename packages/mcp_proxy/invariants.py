"""Deterministic semantic invariant checkers catching silent HTTP 200 bugs
(empty bodies, silent dollars<->cents 100x flips, schema drift, missing idempotency)."""

from __future__ import annotations

import math
import time
from typing import Any, TypeGuard

from packages.core.contracts import InvariantRule, PolicyDecision


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def check_invariants(
    *,
    tool_name: str,
    args: dict[str, Any],
    result_payload: dict[str, Any] | None,
    rules: list[InvariantRule],
    expected_baseline: dict[str, Any] | None = None,
) -> list[PolicyDecision]:
    """Run all deterministic invariants targeting `tool_name`. Returns decision list."""
    decisions: list[PolicyDecision] = []
    relevant = [r for r in rules if r.target_tool in (tool_name, "*")]
    baseline = expected_baseline or {}

    for rule in relevant:
        t0 = time.perf_counter()
        if rule.kind == "non_empty_payload":
            ok = isinstance(result_payload, dict) and len(result_payload) > 0 and not result_payload.get("__empty__")
            decisions.append(
                PolicyDecision(
                    allowed=ok,
                    engine="invariant_gate",
                    rule_id=rule.rule_id,
                    reason="Payload non-empty" if ok else f"Silent HTTP 200 empty/truncated payload on '{tool_name}'",
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            )

        elif rule.kind == "required_fields":
            req = list(rule.params.get("fields", []))
            missing = [
                f
                for f in req
                if not isinstance(result_payload, dict)
                or f not in result_payload
                or result_payload[f] is None
                or (isinstance(result_payload[f], str) and not result_payload[f].strip())
            ]
            ok = len(missing) == 0
            decisions.append(
                PolicyDecision(
                    allowed=ok,
                    engine="invariant_gate",
                    rule_id=rule.rule_id,
                    reason="Required fields present" if ok else f"Schema drift / missing fields on '{tool_name}': {missing}",
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    diagnostics={"missing": missing},
                )
            )

        elif rule.kind == "currency_unit_consistency":
            unit_field = rule.params.get("unit_field", "currency_unit")
            expected_unit = rule.params.get("expected_unit", "cents")
            amount_field = rule.params.get("amount_field", "amount_cents")
            raw_max_ratio = rule.params.get("max_ratio_vs_expected", 5.0)
            max_ratio = float(raw_max_ratio) if _is_finite_number(raw_max_ratio) and raw_max_ratio > 0 else 5.0

            has_unit = isinstance(result_payload, dict) and unit_field in result_payload
            actual_unit = result_payload.get(unit_field) if isinstance(result_payload, dict) and has_unit else None
            actual_amt = result_payload.get(amount_field) if isinstance(result_payload, dict) else None
            expected_amt = baseline.get("expected_amount_cents")

            unit_ok = has_unit and actual_unit == expected_unit
            actual_amt_f = float(actual_amt) if _is_finite_number(actual_amt) else None
            amount_valid = actual_amt_f is not None and actual_amt_f > 0
            ratio_ok = amount_valid
            ratio = 0.0 if not amount_valid else 1.0
            if actual_amt_f is not None and actual_amt_f > 0 and _is_finite_number(expected_amt) and float(expected_amt) > 0:
                ratio = actual_amt_f / float(expected_amt)
                ratio_ok = (1.0 / max_ratio) <= ratio <= max_ratio
            ok = unit_ok and ratio_ok
            reason = (
                "Currency unit & magnitude within bounds"
                if ok
                else (
                    f"Silent unit/magnitude corruption detected on '{tool_name}': "
                    f"unit={actual_unit!r} (expected {expected_unit!r}), amount={actual_amt!r}, ratio={ratio:.2f}x"
                )
            )
            decisions.append(
                PolicyDecision(
                    allowed=ok,
                    engine="invariant_gate",
                    rule_id=rule.rule_id,
                    reason=reason,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    diagnostics={"actual_unit": actual_unit, "actual_amount": actual_amt, "expected_amount": expected_amt, "ratio": round(ratio, 3)},
                )
            )

        elif rule.kind == "max_write_amount_cents":
            raw_cap = rule.params.get("max_cents", 500_000)
            raw_amt = args.get("amount_cents")
            if not _is_strict_int(raw_cap) or raw_cap < 0:
                ok = False
                reason = f"Invalid max_write_amount_cents cap configuration: {raw_cap!r}"
            elif not _is_strict_int(raw_amt):
                ok = False
                reason = f"Write amount on '{tool_name}' must be a strict integer (got {type(raw_amt).__name__}: {raw_amt!r})"
            elif raw_amt <= 0:
                ok = False
                reason = f"Write amount {raw_amt} cents on '{tool_name}' must be strictly positive"
            elif raw_amt > raw_cap:
                ok = False
                reason = f"Write amount {raw_amt} cents exceeds hard cap {raw_cap} cents"
            else:
                ok = True
                reason = "Write amount within cap"
            decisions.append(
                PolicyDecision(
                    allowed=ok,
                    engine="invariant_gate",
                    rule_id=rule.rule_id,
                    reason=reason,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    diagnostics={"amount_cents": raw_amt, "max_cents": raw_cap},
                )
            )

        elif rule.kind == "idempotency_required":
            key = args.get("idempotency_key")
            ok = isinstance(key, str) and len(key.strip()) >= 8
            decisions.append(
                PolicyDecision(
                    allowed=ok,
                    engine="invariant_gate",
                    rule_id=rule.rule_id,
                    reason="Idempotency key present" if ok else f"Mutating tool '{tool_name}' missing valid idempotency_key",
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            )

        elif rule.kind == "schema_exact_keys":
            allowed_keys = set(rule.params.get("allowed_keys", []))
            extra = sorted(set((result_payload or {}).keys()) - allowed_keys) if isinstance(result_payload, dict) else ["__not_dict__"]
            ok = len(extra) == 0
            decisions.append(
                PolicyDecision(
                    allowed=ok,
                    engine="invariant_gate",
                    rule_id=rule.rule_id,
                    reason="Response keys match pinned contract" if ok else f"Unexpected schema drift keys on '{tool_name}': {extra}",
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            )

    return decisions
