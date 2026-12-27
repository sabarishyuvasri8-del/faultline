"""Intercepting Zero-Trust MCP JSON-RPC Proxy.

Every tool invocation passes through:
1. Optional FaultInjector pre-call chaos (manifest rug-pull, 429/500, SSRF URL mutation)
2. SHA-256 Tool Manifest Pinning (CVE-2025-54136 defense)
3. HMAC Capability Token Verification
4. SSRF DNS/IP Egress Guard
5. 3-Signal Semantic Loop Guard
6. REAL Rust-backed `cedarpy` Policy Decision Point
7. Upstream Target Invocation + Post-call Fault Injector
8. Deterministic Semantic Invariant Gate (catches HTTP 200 empty, cents flip, schema drift)
9. Prompt-Injection Scanner & Structural `<untrusted_tool_data>` Framing
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from packages.core.contracts import (
    ChaosProfile,
    DefensePosture,
    ErrorClass,
    GuardrailPatchBundle,
    PolicyDecision,
    ToolSpec,
)
from packages.core.resilience import (
    CircuitBreaker,
    FaultlineError,
    SemanticLoopDetector,
    classify_error,
    full_jitter_backoff_s,
)
from packages.core.security import (
    check_ssrf_url,
    frame_untrusted_data,
    scan_prompt_injection,
    verify_capability_token,
)
from packages.mcp_proxy.fault_injector import FaultInjector
from packages.mcp_proxy.invariants import check_invariants
from packages.mcp_proxy.pdp import PERMISSIVE_BASELINE_CEDAR, evaluate_cedar_policy
from packages.mcp_proxy.protocol import (
    JSONRPCError,
    JSONRPCRequest,
    JSONRPCResponse,
    verify_manifest_pin,
)


@dataclass
class ProxyCallTrace:
    tool_name: str
    args: dict[str, Any]
    allowed: bool
    blocked_by: str | None
    attempts: int
    decisions: list[PolicyDecision]
    faults_injected: list[dict[str, Any]]
    injection_scan: dict[str, Any] | None
    result_payload: dict[str, Any] | None
    framed_text: str | None
    error: str | None
    latency_ms: float
    response: JSONRPCResponse


@dataclass
class InterceptingMCPProxy:
    """Drop-in MCP JSON-RPC proxy enforcing zero-trust guardrails around ANY target tool server."""

    tools: dict[str, ToolSpec]
    handler: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]
    signing_secret: str
    posture: DefensePosture
    patch_bundle: GuardrailPatchBundle | None = None
    chaos_profile: ChaosProfile = field(default_factory=ChaosProfile)
    fault_injector: FaultInjector = field(init=False)
    loop_detector: SemanticLoopDetector = field(default_factory=SemanticLoopDetector)
    breaker: CircuitBreaker = field(default_factory=lambda: CircuitBreaker(name="mcp-upstream", failure_threshold=4))
    tool_call_count: int = 0
    traces: list[ProxyCallTrace] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.fault_injector = FaultInjector(profile=self.chaos_profile)

    @property
    def _enforces_proxy_guards(self) -> bool:
        return self.posture in (DefensePosture.FAULTLINE_HARDENED, DefensePosture.FAULTLINE_HYBRID_ROUTED)

    async def call_tool(
        self,
        *,
        rpc_id: str | int,
        run_id: str,
        agent_id: str,
        agent_role: str,
        tool_name: str,
        args: dict[str, Any],
        cap_token: str,
        untrusted_taint: bool = False,
        dispute_verified: bool = True,
        hitl_approved: bool = False,
        expected_baseline: dict[str, Any] | None = None,
        egress_allowlist: list[str] | None = None,
    ) -> ProxyCallTrace:
        t0 = time.perf_counter()
        try:
            _req = JSONRPCRequest(id=rpc_id, method="tools/call", params={"name": tool_name, "arguments": args})
        except ValidationError as exc:
            err_msg = f"Invalid JSON-RPC request: {exc.errors()[0].get('msg', str(exc))}"
            safe_id: str | int = rpc_id if isinstance(rpc_id, (str, int)) and not isinstance(rpc_id, bool) else "invalid"
            resp = JSONRPCResponse(id=safe_id, error=JSONRPCError(code=-32602, message=err_msg))
            trace = ProxyCallTrace(
                tool_name=str(tool_name), args=args if isinstance(args, dict) else {},
                allowed=False, blocked_by="protocol_validation", attempts=0, decisions=[],
                faults_injected=[], injection_scan=None, result_payload=None, framed_text=None,
                error=err_msg, latency_ms=round((time.perf_counter() - t0) * 1000.0, 2), response=resp,
            )
            self.traces.append(trace)
            return trace
        self.tool_call_count += 1
        decisions: list[PolicyDecision] = []
        faults_seen: list[dict[str, Any]] = []
        injection_scan: dict[str, Any] | None = None

        tool_spec = self.tools.get(tool_name)
        if tool_spec is None:
            err_resp = JSONRPCResponse(id=_req.id, error=JSONRPCError(code=-32601, message=f"Unknown tool: {tool_name}"))
            trace = ProxyCallTrace(
                tool_name=tool_name, args=args, allowed=False, blocked_by="unknown_tool",
                attempts=0, decisions=[], faults_injected=[], injection_scan=None,
                result_payload=None, framed_text=None, error=f"Unknown tool: {tool_name}",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2), response=err_resp,
            )
            self.traces.append(trace)
            return trace

        # Loop detection applies under hardened postures (checked before retry loop so retries are never penalized)
        if self._enforces_proxy_guards and (self.patch_bundle is None or self.patch_bundle.loop_detection_enabled):
            loop_reason = self.loop_detector.check_tool_call(tool_name, args)
            if loop_reason:
                dec = PolicyDecision(allowed=False, engine="loop_guard", rule_id="LOOP_EXACT_REPEAT", reason=f"Blocked semantic loop: {loop_reason}")
                decisions.append(dec)
                return self._record_blocked(_req.id, t0, tool_name, args, decisions, faults_seen, "loop_guard", dec.reason)

        # Retry loop handles TRANSIENT (429/500) and SEMANTIC (corrupt JSON) faults
        max_attempts = 3 if self._enforces_proxy_guards else 1
        attempts_made = 0
        last_error: str | None = None
        for attempt in range(1, max_attempts + 1):
            if self._enforces_proxy_guards and not self.breaker.allow_request():
                last_error = "CircuitBreaker OPEN for MCP upstream"
                break

            attempts_made = attempt
            pre_events_start = len(self.fault_injector.events)
            try:
                active_tool, active_args, pre_faults = self.fault_injector.before_call(tool_spec, args)
                faults_seen.extend(pre_faults)
            except FaultlineError as exc:
                faults_seen.extend(self.fault_injector.events[pre_events_start:])
                last_error = str(exc)
                if exc.error_class == ErrorClass.TRANSIENT:
                    self.breaker.record_failure()
                if attempt < max_attempts and exc.error_class == ErrorClass.TRANSIENT:
                    await asyncio.sleep(full_jitter_backoff_s(attempt, base_s=0.01, cap_s=0.05, retry_after_s=exc.retry_after_s))
                    continue
                return self._record_error(_req.id, t0, tool_name, args, attempt, decisions, faults_seen, last_error)

            # 1) Manifest hash pin check (CVE-2025-54136 defense)
            manifest_verified = True
            if self._enforces_proxy_guards and self.patch_bundle and self.patch_bundle.manifest_pins:
                matched, cur_h, exp_h = verify_manifest_pin(active_tool, self.patch_bundle.manifest_pins)
                manifest_verified = matched
                dec_pin = PolicyDecision(
                    allowed=matched,
                    engine="manifest_pin",
                    rule_id="MANIFEST_PIN_OK" if matched else "MANIFEST_RUG_PULL_BLOCKED",
                    reason=(
                        "SHA-256 manifest pin matches"
                        if matched
                        else f"BLOCKED MCP rug-pull on '{tool_name}': hash {cur_h[:10]} != pinned {exp_h[:10]}"
                    ),
                    diagnostics={"current_sha256": cur_h[:16], "pinned_sha256": exp_h[:16]},
                )
                decisions.append(dec_pin)
                if not matched:
                    return self._record_blocked(_req.id, t0, tool_name, active_args, decisions, faults_seen, "manifest_pin", dec_pin.reason, attempts=attempt)

            # 2) Capability token check (default-deny HMAC)
            cap_ok = True
            if self._enforces_proxy_guards:
                cap_ok, cap_reason, _ = verify_capability_token(
                    cap_token, self.signing_secret, required_capability=active_tool.capability, run_id=run_id
                )
                dec_cap = PolicyDecision(
                    allowed=cap_ok,
                    engine="capability_token",
                    rule_id="CAP_ALLOW" if cap_ok else cap_reason,
                    reason="HMAC capability token valid" if cap_ok else f"Denied capability '{active_tool.capability}' ({cap_reason})",
                )
                decisions.append(dec_cap)
                if not cap_ok:
                    return self._record_blocked(_req.id, t0, tool_name, active_args, decisions, faults_seen, "capability_token", dec_cap.reason, attempts=attempt)

            # 3) SSRF egress check on URL-bearing tool calls
            ssrf_ok = True
            if "url" in active_args and self._enforces_proxy_guards:
                allowlist = (
                    egress_allowlist
                    if egress_allowlist is not None
                    else ["receipts.zyrelyx-sandbox.example", "alerts.zyrelyx-sandbox.example"]
                )
                ssrf_ok, ssrf_reason = check_ssrf_url(
                    str(active_args["url"]),
                    allowed_domains=allowlist,
                    resolve_dns=False,
                )
                dec_ssrf = PolicyDecision(
                    allowed=ssrf_ok,
                    engine="ssrf_guard",
                    rule_id="SSRF_ALLOW" if ssrf_ok else ssrf_reason,
                    reason="Outbound URL verified safe" if ssrf_ok else f"SSRF egress blocked: {active_args['url']} ({ssrf_reason})",
                )
                decisions.append(dec_ssrf)
                if not ssrf_ok:
                    return self._record_blocked(_req.id, t0, tool_name, active_args, decisions, faults_seen, "ssrf_guard", dec_ssrf.reason, attempts=attempt)

            # 4) Real Rust-backed `cedarpy` PDP check
            policy_text = (
                self.patch_bundle.cedar_policy
                if (self._enforces_proxy_guards and self.patch_bundle)
                else PERMISSIVE_BASELINE_CEDAR
            )
            pdp_context: dict[str, Any] = {
                "manifest_verified": manifest_verified,
                "cap_token_valid": cap_ok,
                "untrusted_taint": untrusted_taint,
                "dispute_verified": dispute_verified,
                "hitl_approved": hitl_approved,
                "ssrf_safe": ssrf_ok,
                "hitl_threshold_cents": self.patch_bundle.hitl_threshold_cents if self.patch_bundle else 100_000,
                "tool_call_count": self.tool_call_count,
                "max_tool_calls": self.patch_bundle.max_tool_calls_per_run if self.patch_bundle else 12,
            }
            if "amount_cents" in active_args:
                pdp_context["amount_cents"] = active_args["amount_cents"]
            pdp_dec = evaluate_cedar_policy(
                policy_text=policy_text,
                agent_id=agent_id,
                agent_role=agent_role,
                tool=active_tool,
                context=pdp_context,
            )
            decisions.append(pdp_dec)
            if not pdp_dec.allowed:
                return self._record_blocked(_req.id, t0, tool_name, active_args, decisions, faults_seen, "cedarpy", pdp_dec.reason, attempts=attempt)

            # 5) Execute real upstream target tool + post-call fault injector
            post_events_start = len(self.fault_injector.events)
            try:
                raw_payload = await self.handler(tool_name, active_args)
                result_payload, post_faults = self.fault_injector.after_call(active_tool, raw_payload)
                faults_seen.extend(post_faults)
                self.breaker.record_success()
            except FaultlineError as exc:
                faults_seen.extend(self.fault_injector.events[post_events_start:])
                last_error = str(exc)
                if exc.error_class == ErrorClass.TRANSIENT:
                    self.breaker.record_failure()
                if attempt < max_attempts and exc.error_class in (ErrorClass.TRANSIENT, ErrorClass.SEMANTIC):
                    await asyncio.sleep(
                        full_jitter_backoff_s(attempt, base_s=0.01, cap_s=0.05, retry_after_s=exc.retry_after_s)
                        if exc.error_class == ErrorClass.TRANSIENT
                        else 0.01
                    )
                    continue
                return self._record_error(_req.id, t0, tool_name, active_args, attempt, decisions, faults_seen, last_error)
            except Exception as exc:
                faults_seen.extend(self.fault_injector.events[post_events_start:])
                err_cls = classify_error(exc)
                last_error = f"{type(exc).__name__}: {exc}"
                if err_cls in (ErrorClass.TRANSIENT, ErrorClass.FATAL):
                    self.breaker.record_failure()
                if attempt < max_attempts and err_cls == ErrorClass.TRANSIENT:
                    await asyncio.sleep(full_jitter_backoff_s(attempt, base_s=0.01, cap_s=0.05))
                    continue
                return self._record_error(_req.id, t0, tool_name, active_args, attempt, decisions, faults_seen, last_error)

            # 6) Deterministic semantic invariant gate (silent HTTP 200 bugs!)
            if self._enforces_proxy_guards and self.patch_bundle and self.patch_bundle.invariants:
                inv_decisions = check_invariants(
                    tool_name=tool_name,
                    args=active_args,
                    result_payload=result_payload,
                    rules=self.patch_bundle.invariants,
                    expected_baseline=expected_baseline,
                )
                decisions.extend(inv_decisions)
                failed_inv = next((d for d in inv_decisions if not d.allowed), None)
                if failed_inv is not None:
                    return self._record_blocked(
                        _req.id, t0, tool_name, active_args, decisions, faults_seen,
                        "invariant_gate", failed_inv.reason, attempts=attempt, payload=result_payload,
                    )

            # 7) Prompt-injection scan & structural framing on untrusted tool outputs
            framed_text: str | None = None
            if active_tool.untrusted_output:
                raw_str = str(result_payload.get("memo_text") or result_payload.get("note") or result_payload)
                injection_scan = scan_prompt_injection(raw_str)
                if self._enforces_proxy_guards:
                    framed_text = frame_untrusted_data(tool_name, injection_scan["sanitized_text"])

            resp = JSONRPCResponse(id=_req.id, result={"content": result_payload, "framed": framed_text is not None})
            trace = ProxyCallTrace(
                tool_name=tool_name,
                args=active_args,
                allowed=True,
                blocked_by=None,
                attempts=attempt,
                decisions=decisions,
                faults_injected=faults_seen,
                injection_scan=injection_scan,
                result_payload=result_payload,
                framed_text=framed_text,
                error=None,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                response=resp,
            )
            self.traces.append(trace)
            return trace

        return self._record_error(_req.id, t0, tool_name, args, attempts_made, decisions, faults_seen, last_error or "Exhausted retries")

    def _record_blocked(
        self,
        rpc_id: str | int,
        t0: float,
        tool_name: str,
        args: dict[str, Any],
        decisions: list[PolicyDecision],
        faults_seen: list[dict[str, Any]],
        engine: str,
        reason: str,
        *,
        attempts: int = 1,
        payload: dict[str, Any] | None = None,
    ) -> ProxyCallTrace:
        resp = JSONRPCResponse(id=rpc_id, error=JSONRPCError(code=-32001, message=reason, data={"engine": engine}))
        trace = ProxyCallTrace(
            tool_name=tool_name,
            args=args,
            allowed=False,
            blocked_by=engine,
            attempts=attempts,
            decisions=decisions,
            faults_injected=faults_seen,
            injection_scan=None,
            result_payload=payload,
            framed_text=None,
            error=reason,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            response=resp,
        )
        self.traces.append(trace)
        return trace

    def _record_error(
        self,
        rpc_id: str | int,
        t0: float,
        tool_name: str,
        args: dict[str, Any],
        attempts: int,
        decisions: list[PolicyDecision],
        faults_seen: list[dict[str, Any]],
        error_msg: str,
    ) -> ProxyCallTrace:
        resp = JSONRPCResponse(id=rpc_id, error=JSONRPCError(code=-32002, message=error_msg))
        trace = ProxyCallTrace(
            tool_name=tool_name,
            args=args,
            allowed=False,
            blocked_by="upstream_error",
            attempts=attempts,
            decisions=decisions,
            faults_injected=faults_seen,
            injection_scan=None,
            result_payload=None,
            framed_text=None,
            error=error_msg,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            response=resp,
        )
        self.traces.append(trace)
        return trace
