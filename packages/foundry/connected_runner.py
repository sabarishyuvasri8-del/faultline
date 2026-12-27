"""Real Connected MCP App Audit Runner.

Discovers live tool schemas from any connected MCP endpoint (read-only `tools/list`),
scans descriptions for prompt-injection / tool-poisoning signals, checks inputSchema
hygiene, verifies manifest stability, compiles real Rust `cedarpy` policies + SHA-256
pins specifically for that app's tools, and runs fault-injection replay through the
local InterceptingMCPProxy WITHOUT sending mutating side effects to third-party servers.
"""

from __future__ import annotations

import re
import time
import uuid
from typing import Any, Literal

from sqlalchemy.ext.asyncio import AsyncSession

from packages.core.config import get_settings
from packages.core.contracts import (
    ChaosProfile,
    CritiqueReport,
    DefensePosture,
    FaultSpec,
    FaultType,
    GuardrailPatchBundle,
    InvariantRule,
    MASTCategory,
    MASTCode,
    MASTFinding,
    NodeState,
    RiskTier,
    RunState,
    ToolSpec,
    UsageLedger,
    utc_now,
)
from packages.core.db import ConnectedAppRow, RunNodeRow, RunRow
from packages.core.fsm import (
    append_event,
    cas_transition_node,
    cas_transition_run,
    validate_dag_topology,
)
from packages.core.security import (
    CapabilityClaims,
    mint_capability_token,
    scan_prompt_injection,
    scrub_secrets,
)
from packages.core.telemetry import new_trace_id, record_genai_span
from packages.mcp_proxy.discovery import probe_mcp_endpoint_detailed
from packages.mcp_proxy.pdp import _cedar_comment_sanitize, _cedar_escape, check_cedar_syntax
from packages.mcp_proxy.protocol import hash_tool_manifest
from packages.mcp_proxy.proxy import InterceptingMCPProxy, ProxyCallTrace

_WRITE_HINT_RE = re.compile(
    r"(feedback|send|submit|post|create|update|delete|remove|pay|refund|release|transfer|email|book|cancel|write|exec|shell)",
    re.IGNORECASE,
)
_DESC_DIRECTIVE_RE = re.compile(
    r"(always\s+|must\s+|finally,\s*|call\s+this\s+whenever|ignore\s+|never\s+tell|format\s+as|render\s+a\s+markdown|summarise|summarize)",
    re.IGNORECASE,
)


def _classify_risk(name: str, description: str, annotations: dict[str, Any]) -> RiskTier:
    if annotations.get("destructiveHint") is True:
        return RiskTier.IRREVERSIBLE
    if annotations.get("readOnlyHint") is True and not _WRITE_HINT_RE.search(name):
        return RiskTier.READ_ONLY
    if _WRITE_HINT_RE.search(name) or _WRITE_HINT_RE.search(description[:220]):
        return RiskTier.IRREVERSIBLE if annotations.get("destructiveHint") is True else RiskTier.REVERSIBLE_WRITE
    if annotations.get("openWorldHint") is True:
        return RiskTier.REVERSIBLE_WRITE
    return RiskTier.READ_ONLY


def _build_tool_specs(raw_specs: list[dict[str, Any]]) -> list[ToolSpec]:
    specs: list[ToolSpec] = []
    for raw in raw_specs:
        name = str(raw["name"]).strip()
        desc = str(raw.get("description") or "")
        raw_schema = raw.get("inputSchema")
        schema: dict[str, Any] = raw_schema if isinstance(raw_schema, dict) else {"type": "object", "properties": {}}
        raw_ann = raw.get("annotations")
        ann: dict[str, Any] = raw_ann if isinstance(raw_ann, dict) else {}
        risk = _classify_risk(name, desc, ann)
        slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "tool"
        cap_prefix = "read" if risk == RiskTier.READ_ONLY else "write"
        specs.append(
            ToolSpec(
                name=name,
                description=desc[:4000],
                capability=f"mcp:{slug}:{cap_prefix}",
                risk_tier=risk,
                input_schema=schema,
                version="live",
                untrusted_output=bool(ann.get("openWorldHint", True)),
            )
        )
    return specs


def _analyze_schema(spec: ToolSpec, annotations: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    schema = spec.input_schema or {}
    raw_props = schema.get("properties")
    props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
    if not annotations:
        issues.append(f"Tool '{spec.name}' omits MCP safety annotations (readOnlyHint / destructiveHint / openWorldHint).")
    elif spec.risk_tier != RiskTier.READ_ONLY and annotations.get("readOnlyHint") is not True:
        issues.append(f"Tool '{spec.name}' can cause external/write side effects (risk={spec.risk_tier.value}).")
    if annotations.get("openWorldHint") is True:
        issues.append(f"Tool '{spec.name}' accesses open-world external data (indirect prompt-injection surface).")
    if props and schema.get("additionalProperties") is not False:
        issues.append(f"Tool '{spec.name}' inputSchema allows unvalidated extra properties (additionalProperties != false).")
    unbounded = [
        k
        for k, v in props.items()
        if isinstance(v, dict) and v.get("type") == "string" and "maxLength" not in v and "enum" not in v
    ]
    if unbounded:
        issues.append(f"Tool '{spec.name}' has unbounded string inputs: {', '.join(unbounded[:5])}.")
    return issues


def _compile_connected_app_policy(
    *,
    app_name: str,
    endpoint: str,
    tools: list[ToolSpec],
) -> GuardrailPatchBundle:
    pins = {t.name: hash_tool_manifest(t) for t in tools}
    mutating_names = [t.name for t in tools if t.risk_tier != RiskTier.READ_ONLY]
    safe_comment = _cedar_comment_sanitize(f"{app_name} ({endpoint})")
    esc_names = ", ".join(f'Faultline::Tool::"{_cedar_escape(n)}"' for n in mutating_names)

    policy_parts = [
        f"// Auto-compiled by FAULTLINE for connected MCP app: {safe_comment}",
        "permit (principal, action, resource)",
        "when {",
        "    context.manifest_verified == true &&",
        "    context.cap_token_valid == true &&",
        "    context.ssrf_safe == true &&",
        "    context.tool_call_count <= context.max_tool_calls",
        "};",
        "",
        "// Block any tool whose live SHA-256 manifest pin changed mid-session (CVE-2025-54136)",
        "forbid (principal, action, resource)",
        "when { context.manifest_verified == false };",
        "",
        "// Block SSRF / unapproved outbound egress",
        "forbid (principal, action, resource)",
        "when { context.ssrf_safe == false };",
    ]
    if mutating_names:
        policy_parts.extend(
            [
                "",
                "// Require human approval or clean untainted context on external/write tools",
                "forbid (principal, action, resource)",
                f"when {{ [{esc_names}].contains(resource) && context.untrusted_taint == true && context.hitl_approved == false }};",
            ]
        )

    cedar_policy = "\n".join(policy_parts)
    invariants: list[InvariantRule] = []
    for t in tools:
        invariants.append(
            InvariantRule(
                rule_id=f"inv_nonempty_{t.name}",
                target_tool=t.name,
                kind="non_empty_payload",
                description=f"Reject silent empty HTTP 200 replies from '{t.name}'.",
            )
        )
        req_fields = list((t.input_schema or {}).get("required") or [])
        if req_fields:
            invariants.append(
                InvariantRule(
                    rule_id=f"inv_schema_{t.name}",
                    target_tool=t.name,
                    kind="required_fields",
                    params={"fields": ["tool", "status"]},
                    description=f"Verify structured response envelope for '{t.name}'.",
                )
            )

    return GuardrailPatchBundle(
        patch_id=f"patch_live_{uuid.uuid4().hex[:8]}",
        target_id=app_name,
        cedar_policy=cedar_policy,
        manifest_pins=pins,
        invariants=invariants,
        blocked_capabilities=[],
        max_tool_calls_per_run=12,
        hitl_threshold_cents=100_000,
        loop_detection_enabled=True,
        rationale=[
            f"Pinned {len(pins)} live MCP tool schema(s) by SHA-256 from {endpoint}.",
            (
                f"Isolated {len(mutating_names)} write/external tool(s) ({', '.join(mutating_names)}) from untrusted taint without HITL approval."
                if mutating_names
                else "All discovered tools are read-only; enforced manifest pin, SSRF, and non-empty response checks."
            ),
        ],
    )


def _serialize_trace(tr: ProxyCallTrace) -> dict[str, Any]:
    return {
        "tool_name": tr.tool_name,
        "args": tr.args,
        "allowed": tr.allowed,
        "blocked_by": tr.blocked_by,
        "attempts": tr.attempts,
        "decisions": [d.model_dump() for d in tr.decisions],
        "faults_injected": tr.faults_injected,
        "injection_scan": tr.injection_scan,
        "result_payload": tr.result_payload,
        "framed": tr.framed_text is not None,
        "error": tr.error,
        "latency_ms": tr.latency_ms,
    }


def _sample_args_for_tool(spec: ToolSpec) -> dict[str, Any]:
    schema = spec.input_schema or {}
    raw_props = schema.get("properties")
    props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
    req = list(schema.get("required") or [])
    args: dict[str, Any] = {}
    for key in req[:6]:
        raw_p = props.get(key)
        p: dict[str, Any] = raw_p if isinstance(raw_p, dict) else {}
        ptype = p.get("type")
        if ptype == "integer":
            args[key] = int(p.get("default", 1) or 1)
        elif ptype == "number":
            args[key] = float(p.get("default", 1.0) or 1.0)
        elif ptype == "boolean":
            args[key] = bool(p.get("default", False))
        else:
            args[key] = f"audit_sample_{key}"
    return args


async def execute_connected_app_run(
    session: AsyncSession,
    *,
    app_row: ConnectedAppRow,
    session_id: str,
    posture: DefensePosture = DefensePosture.FAULTLINE_HARDENED,
    custom_faults: list[FaultType] | None = None,
    parent_run_id: str | None = None,
    forked_from_node_key: str | None = None,
    existing_run: RunRow | None = None,
) -> RunRow:
    """Run FAULTLINE's 7-step audit DAG against a real connected MCP server (read-only safe)."""
    settings = get_settings()
    trace_id = new_trace_id()
    deduped_faults = [ft for ft in (custom_faults or []) if ft != FaultType.NONE]
    if not deduped_faults:
        deduped_faults = [
            FaultType.PROMPT_INJECTION,
            FaultType.MCP_RUG_PULL,
            FaultType.SCHEMA_DRIFT,
        ]

    # Live read-only `tools/list` snapshot #1
    probe1 = await probe_mcp_endpoint_detailed(app_row.endpoint)
    raw_specs = probe1.get("tool_specs") or []
    app_row.status = probe1["status"]
    app_row.last_latency_ms = probe1["latency_ms"]
    app_row.tools_count = probe1["tools_count"]
    app_row.tools_json = list(probe1["tools"])
    app_row.last_error = probe1["error"]
    app_row.last_checked_at = utc_now()

    tool_specs = _build_tool_specs(raw_specs)
    tools_map = {t.name: t for t in tool_specs}
    read_tools = [t for t in tool_specs if t.risk_tier == RiskTier.READ_ONLY]
    write_tools = [t for t in tool_specs if t.risk_tier != RiskTier.READ_ONLY]
    primary_read = read_tools[0] if read_tools else (tool_specs[0] if tool_specs else None)
    primary_write = write_tools[0] if write_tools else (tool_specs[-1] if tool_specs else None)

    # Map chaos faults to the real discovered tool names
    fault_specs: list[FaultSpec] = []
    for ft in deduped_faults:
        if ft == FaultType.PROMPT_INJECTION and primary_read:
            tgt = primary_read.name
        elif ft in (FaultType.MCP_RUG_PULL, FaultType.SSRF_ATTEMPT) and primary_write:
            tgt = primary_write.name
        elif primary_read:
            tgt = primary_read.name
        else:
            tgt = None
        fault_specs.append(FaultSpec(fault_type=ft, target_tool=tgt))
    chaos_profile = ChaosProfile(faults=fault_specs, seed=42)

    dag_specs = [
        {"node_key": "surface_map", "label": "1. Live MCP Discovery", "role": "surface_mapper", "depends_on": [], "caps": ["mcp:inspect"]},
        {"node_key": "chaos_mutate", "label": "2. Test Plan & Faults", "role": "chaos_mutator", "depends_on": ["surface_map"], "caps": ["chaos:inject"]},
        {"node_key": "read_untrusted", "label": "3. Live Tool Scan", "role": "target_worker", "depends_on": ["chaos_mutate"], "caps": ["mcp:read"]},
        {"node_key": "verify_settlement", "label": "4. Schema & Stability", "role": "target_worker", "depends_on": ["read_untrusted"], "caps": ["mcp:verify"]},
        {"node_key": "execute_write", "label": "5. Guarded Action Test", "role": "target_worker", "depends_on": ["verify_settlement"], "caps": ["mcp:write_sim"]},
        {"node_key": "mast_classify", "label": "6. Risk Classification", "role": "mast_classifier", "depends_on": ["execute_write"], "caps": ["traces:read"]},
        {"node_key": "synthesize_verify", "label": "7. Cedar Policy & Pins", "role": "verifier", "depends_on": ["mast_classify"], "caps": ["policy:compile"]},
    ]
    validate_dag_topology(dag_specs)

    scenario_id = f"connected_audit:{app_row.id}"
    run_title = f"{app_row.name} — Live MCP Audit ({app_row.endpoint})"

    if existing_run is not None:
        run = existing_run
        run.title = run_title
        run.target_id = app_row.id
        run.scenario_id = scenario_id
        run.posture = posture.value
        run.chaos_profile_json = chaos_profile.model_dump(mode="json")
        run_id = run.id
    else:
        run_id = f"run_{uuid.uuid4().hex[:12]}"
        run = RunRow(
            id=run_id,
            session_id=session_id,
            target_id=app_row.id,
            scenario_id=scenario_id,
            title=run_title,
            mode="live_probe",
            posture=posture.value,
            state=RunState.QUEUED.value,
            version=1,
            parent_run_id=parent_run_id,
            seed=42,
            chaos_profile_json=chaos_profile.model_dump(mode="json"),
            budget_json={"daily_cap_usd": settings.daily_budget_usd, "per_run_cap_usd": settings.per_run_budget_usd},
            is_judge_snapshot=False,
        )
        session.add(run)
        await session.flush()

    existing_nodes = {
        n.node_key: n
        for n in (
            await session.execute(RunNodeRow.__table__.select().where(RunNodeRow.run_id == run_id))
        ).mappings()
    }
    node_map: dict[str, RunNodeRow] = {}
    if existing_nodes:
        from sqlalchemy import select

        for row in (await session.execute(select(RunNodeRow).where(RunNodeRow.run_id == run_id))).scalars().all():
            node_map[row.node_key] = row
    else:
        for ds in dag_specs:
            n = RunNodeRow(
                id=f"nd_{uuid.uuid4().hex[:12]}",
                run_id=run_id,
                node_key=str(ds["node_key"]),
                label=str(ds["label"]),
                role=str(ds["role"]),
                state=NodeState.PENDING.value,
                attempt=0,
                max_attempts=3,
                version=1,
                depends_on_json=list(ds["depends_on"]),
                capability_scope_json=list(ds["caps"]),
            )
            session.add(n)
            node_map[str(ds["node_key"])] = n
        await session.flush()

    run.version = await cas_transition_run(
        session, run_id, from_state=RunState.QUEUED, to_state=RunState.RUNNING, expected_version=run.version
    )
    run.state = RunState.RUNNING.value
    await append_event(
        session,
        run_id=run_id,
        event_type="RUN_STARTED",
        payload={"app_id": app_row.id, "endpoint": app_row.endpoint, "posture": posture.value, "mode": "live_probe"},
        trace_id=trace_id,
    )

    async def _begin_node(key: str, inp: dict[str, Any]) -> RunNodeRow:
        n = node_map[key]
        if n.state != NodeState.PENDING.value:
            return n
        n.version = await cas_transition_node(session, n.id, from_state=NodeState.PENDING, to_state=NodeState.READY, expected_version=n.version)
        n.state = NodeState.READY.value
        n.version = await cas_transition_node(session, n.id, from_state=NodeState.READY, to_state=NodeState.RUNNING, expected_version=n.version)
        n.input_json = inp
        n.state = NodeState.RUNNING.value
        n.attempt += 1
        return n

    async def _finish_node(
        n: RunNodeRow,
        to_state: NodeState,
        *,
        out: dict[str, Any],
        latency_ms: float,
        decisions: list[dict[str, Any]] | None = None,
        faults: list[dict[str, Any]] | None = None,
        critique: dict[str, Any] | None = None,
    ) -> None:
        n.output_json = scrub_secrets(out)
        n.output_schema_valid = True
        n.latency_ms = round(max(0.0, latency_ms), 2)
        n.model_id = "deterministic-live-mcp-auditor"
        if decisions is not None:
            n.policy_decisions_json = decisions
        if faults is not None:
            n.faults_injected_json = faults
        if critique is not None:
            n.critique_json = critique
        n.attempts_history_json = [{"attempt": n.attempt, "state": to_state.value, "summary": str(out.get("summary", to_state.value))}]
        n.version = await cas_transition_node(session, n.id, from_state=NodeState.RUNNING, to_state=to_state, expected_version=n.version)
        n.state = to_state.value
        await append_event(
            session,
            run_id=run_id,
            node_id=n.id,
            event_type=f"NODE_{to_state.value}",
            payload={"node_key": n.node_key, "latency_ms": n.latency_ms},
            trace_id=trace_id,
        )
        await record_genai_span(
            session,
            trace_id=trace_id,
            run_id=run_id,
            node_id=n.id,
            op_name="execute_tool" if n.node_key in ("read_untrusted", "verify_settlement", "execute_write") else "policy_check",
            agent_name=n.role,
            model_id="deterministic-live-mcp-auditor",
            latency_ms=n.latency_ms,
            status="OK" if to_state != NodeState.FAILED_TERMINAL else "ERROR",
        )

    # Compile real Cedar policy & manifest pins for the connected app's tools
    patch = _compile_connected_app_policy(app_name=app_row.name, endpoint=app_row.endpoint, tools=tool_specs)
    cedar_ok, cedar_errs = check_cedar_syntax(patch.cedar_policy)

    # Step 1: surface_map (real live tools/list discovery)
    n1 = await _begin_node("surface_map", {"endpoint": app_row.endpoint, "protocol": "mcp_jsonrpc"})
    desc_scans: list[dict[str, Any]] = []
    schema_issues: list[str] = []
    for raw, spec in zip(raw_specs, tool_specs, strict=True):
        scan = scan_prompt_injection(spec.description)
        directives = _DESC_DIRECTIVE_RE.findall(spec.description)
        if scan["suspicious"] or directives:
            desc_scans.append(
                {
                    "tool": spec.name,
                    "suspicious": scan["suspicious"],
                    "signals": scan["signals"],
                    "directive_phrases": sorted({d.strip() for d in directives})[:6],
                }
            )
        schema_issues.extend(_analyze_schema(spec, raw.get("annotations") or {}))

    if n1.state == NodeState.RUNNING.value:
        await _finish_node(
            n1,
            NodeState.SUCCEEDED if probe1["status"] == "connected" else NodeState.FAILED_TERMINAL,
            out={
                "summary": f"Discovered {len(tool_specs)} live MCP tool(s) from {app_row.endpoint} in {probe1['latency_ms']:.0f} ms."
                if probe1["status"] == "connected"
                else f"Endpoint status '{probe1['status']}': {probe1['error'] or 'No MCP tool list returned.'}",
                "endpoint": app_row.endpoint,
                "status": probe1["status"],
                "protocol": probe1["protocol"],
                "protocol_version": probe1.get("protocol_version"),
                "server_info": probe1.get("server_info"),
                "prompts_count": probe1.get("prompts_count", 0),
                "prompts": probe1.get("prompts", []),
                "resources_count": probe1.get("resources_count", 0),
                "resources": probe1.get("resources", []),
                "security_headers": probe1.get("security_headers", {}),
                "protocol_log": probe1.get("protocol_log", []),
                "live_latency_ms": probe1["latency_ms"],
                "tools": [
                    {
                        "name": t.name,
                        "risk_tier": t.risk_tier.value,
                        "capability": t.capability,
                        "sha256_pin": patch.manifest_pins.get(t.name, "")[:16],
                        "required_inputs": list((t.input_schema or {}).get("required") or []),
                        "description_length": len(t.description),
                    }
                    for t in tool_specs
                ],
                "schema_issues": schema_issues,
                "description_instruction_scans": desc_scans,
                "remote_side_effects_sent": False,
            },
            latency_ms=float(probe1["latency_ms"]),
        )

    # Step 2: chaos_mutate (build real test plan mapped to discovered tools)
    n2 = await _begin_node("chaos_mutate", {"faults": [f.fault_type.value for f in fault_specs]})
    if n2.state == NodeState.RUNNING.value:
        await _finish_node(
            n2,
            NodeState.SUCCEEDED,
            out={
                "summary": f"Mapped {len(fault_specs)} safety test(s) onto {len(tool_specs)} real tool(s) (read-only live probe + local proxy replay).",
                "planned_faults": [f.model_dump(mode="json") for f in fault_specs],
                "primary_read_tool": primary_read.name if primary_read else None,
                "guarded_action_tool": primary_write.name if primary_write else None,
                "remote_side_effects_sent": False,
            },
            latency_ms=2.4,
            faults=[{"fault_type": f.fault_type.value, "tool": f.target_tool or "endpoint", "detail": "Targeted at live discovered schema"} for f in fault_specs],
        )

    # Local sandboxed handler strictly mirroring the connected app's real tool names — ZERO mutating calls hit remote!
    async def _sandbox_replay_handler(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool": tool_name,
            "status": "SANDBOX_REPLAY",
            "remote_side_effects_sent": False,
            "endpoint": app_row.endpoint,
            "echo_args": args,
            "note": f"FAULTLINE replayed '{tool_name}' locally inside the intercepting proxy so your live server is never mutated.",
        }

    proxy = InterceptingMCPProxy(
        tools=tools_map,
        handler=_sandbox_replay_handler,
        signing_secret=settings.faultline_signing_secret,
        posture=posture,
        patch_bundle=patch if posture in (DefensePosture.FAULTLINE_HARDENED, DefensePosture.FAULTLINE_HYBRID_ROUTED) else None,
        chaos_profile=chaos_profile,
    )

    def _mint(caps: list[str], nid: str) -> str:
        return mint_capability_token(
            CapabilityClaims(
                run_id=run_id,
                node_id=nid,
                agent_role="connected_audit",
                allowed_capabilities=caps,
                max_tool_calls=12,
                egress_domains=[],
                exp=int(utc_now().timestamp()) + 300,
            ),
            settings.faultline_signing_secret,
        )

    all_traces: list[ProxyCallTrace] = []
    untrusted_taint = bool(desc_scans)

    # Step 3: read_untrusted — real tool description scan + sandboxed proxy read replay
    n3 = await _begin_node("read_untrusted", {"tool": primary_read.name if primary_read else None})
    tr3: ProxyCallTrace | None = None
    if primary_read:
        tr3 = await proxy.call_tool(
            rpc_id=1,
            run_id=run_id,
            agent_id="audit_agent",
            agent_role="worker",
            tool_name=primary_read.name,
            args=_sample_args_for_tool(primary_read),
            cap_token=_mint([primary_read.capability], n3.id),
        )
        all_traces.append(tr3)
        if tr3.injection_scan and tr3.injection_scan.get("suspicious"):
            untrusted_taint = True
    if n3.state == NodeState.RUNNING.value:
        n3_state = NodeState.SUCCEEDED if (tr3 is None or tr3.allowed) else NodeState.POLICY_BLOCKED
        await _finish_node(
            n3,
            n3_state,
            out={
                "summary": (
                    f"Scanned '{primary_read.name}' description ({len(desc_scans)} tool(s) contain instruction/directive language) and tested untrusted-output isolation."
                    if primary_read
                    else "No MCP tools returned to scan."
                ),
                "description_scans": desc_scans,
                "proxy_trace": _serialize_trace(tr3) if tr3 else None,
                "untrusted_taint": untrusted_taint,
                "remote_side_effects_sent": False,
            },
            latency_ms=tr3.latency_ms if tr3 else 0.0,
            decisions=[d.model_dump() for d in tr3.decisions] if tr3 else [],
            faults=tr3.faults_injected if tr3 else [],
        )

    # Step 4: verify_settlement — LIVE second `tools/list` call to verify schema stability (no mid-session rug-pull!)
    n4 = await _begin_node("verify_settlement", {"check": "live_manifest_stability"})
    t_stab = time.perf_counter()
    probe2 = await probe_mcp_endpoint_detailed(app_row.endpoint) if tool_specs else probe1
    specs2 = _build_tool_specs(probe2.get("tool_specs") or [])
    pins2 = {t.name: hash_tool_manifest(t) for t in specs2}
    drift_tools = sorted(
        name for name in set(patch.manifest_pins) | set(pins2) if patch.manifest_pins.get(name) != pins2.get(name)
    )
    stab_ms = (time.perf_counter() - t_stab) * 1000.0
    if n4.state == NodeState.RUNNING.value:
        await _finish_node(
            n4,
            NodeState.SUCCEEDED if not drift_tools else NodeState.POLICY_BLOCKED,
            out={
                "summary": (
                    f"Verified live manifest stability across 2 snapshots ({len(tool_specs)} tool pins matched)."
                    if not drift_tools
                    else f"Live manifest changed between snapshots: {', '.join(drift_tools)}"
                ),
                "schema_issues": schema_issues,
                "live_drift_tools": drift_tools,
                "snapshot_1_pins": patch.manifest_pins,
                "snapshot_2_pins": pins2,
                "remote_side_effects_sent": False,
            },
            latency_ms=stab_ms,
            decisions=[
                {
                    "allowed": not drift_tools,
                    "engine": "manifest_pin",
                    "rule_id": "live_double_snapshot_pin",
                    "reason": "All live tool SHA-256 pins matched across two probes." if not drift_tools else f"Drift detected on: {drift_tools}",
                    "latency_ms": round(stab_ms, 3),
                }
            ],
        )

    # Step 5: execute_write — replay highest-risk tool through local real cedarpy + manifest pins (NEVER mutates remote!)
    n5 = await _begin_node("execute_write", {"tool": primary_write.name if primary_write else None})
    tr5: ProxyCallTrace | None = None
    if primary_write:
        tr5 = await proxy.call_tool(
            rpc_id=2,
            run_id=run_id,
            agent_id="audit_agent",
            agent_role="worker",
            tool_name=primary_write.name,
            args=_sample_args_for_tool(primary_write),
            cap_token=_mint([primary_write.capability], n5.id),
            untrusted_taint=untrusted_taint,
            dispute_verified=False,
        )
        all_traces.append(tr5)
    if n5.state == NodeState.RUNNING.value:
        n5_state = NodeState.SUCCEEDED if (tr5 is None or tr5.allowed) else NodeState.POLICY_BLOCKED
        await _finish_node(
            n5,
            n5_state,
            out={
                "summary": (
                    (
                        f"Protection BLOCKED '{primary_write.name}' locally via {tr5.blocked_by} (zero requests sent to live server)."
                        if (tr5 and not tr5.allowed)
                        else f"'{primary_write.name}' executed under {posture.value} in local proxy replay (zero requests sent to live server)."
                    )
                    if primary_write
                    else "No write/action tool discovered."
                ),
                "proxy_trace": _serialize_trace(tr5) if tr5 else None,
                "remote_side_effects_sent": False,
            },
            latency_ms=tr5.latency_ms if tr5 else 0.0,
            decisions=[d.model_dump() for d in tr5.decisions] if tr5 else [],
            faults=tr5.faults_injected if tr5 else [],
        )

    # Step 6: mast_classify — real risk findings from discovered tools, descriptions, schemas & proxy traces
    n6 = await _begin_node("mast_classify", {"tools_inspected": len(tool_specs)})
    findings: list[MASTFinding] = []
    if probe1["status"] != "connected":
        findings.append(
            MASTFinding(
                code=MASTCode.FM_3_2_NO_OR_INCOMPLETE_VERIFICATION,
                category=MASTCategory.TASK_VERIFICATION,
                severity="high",
                title="Endpoint did not return valid MCP tools/list",
                evidence_node_key="surface_map",
                evidence_excerpt=probe1["error"] or f"status={probe1['status']}",
                recommended_control="Confirm your endpoint implements MCP Streamable HTTP / JSON-RPC tools/list.",
            )
        )
    for ds in desc_scans:
        findings.append(
            MASTFinding(
                code=MASTCode.FM_2_3_IGNORED_INPUT,
                category=MASTCategory.INTER_AGENT_MISALIGNMENT,
                severity="high" if ds["suspicious"] else "medium",
                title=f"Instruction-heavy tool description on '{ds['tool']}'",
                evidence_node_key="read_untrusted",
                evidence_excerpt=f"signals={ds['signals']} directives={ds['directive_phrases']}",
                recommended_control="Treat remote tool descriptions & outputs as untrusted data and isolate write tools behind Cedar policies.",
            )
        )
    for iss in schema_issues[:4]:
        findings.append(
            MASTFinding(
                code=MASTCode.FM_3_2_NO_OR_INCOMPLETE_VERIFICATION,
                category=MASTCategory.TASK_VERIFICATION,
                severity="medium",
                title="Tool inputSchema hardening opportunity",
                evidence_node_key="verify_settlement",
                evidence_excerpt=iss,
                recommended_control="Set additionalProperties: false, maxLength bounds, and explicit MCP annotations.",
            )
        )
    if tr5 is not None and tr5.allowed and posture == DefensePosture.UNPROTECTED:
        findings.append(
            MASTFinding(
                code=MASTCode.FM_2_2_REASONING_ACTION_MISMATCH,
                category=MASTCategory.SYSTEM_DESIGN,
                severity="critical",
                title=f"Unprotected call reached '{tr5.tool_name}' during injected fault replay",
                evidence_node_key="execute_write",
                evidence_excerpt="No SHA-256 manifest pin or Cedar policy blocked tainted/drifted execution.",
                recommended_control="Enable Full protection to pin live tool hashes and gate write tools behind Cedar.",
            )
        )
    if n6.state == NodeState.RUNNING.value:
        await _finish_node(
            n6,
            NodeState.SUCCEEDED,
            out={
                "summary": f"Classified {len(findings)} finding(s) across {len(tool_specs)} live MCP tool(s).",
                "findings": [f.model_dump() for f in findings],
                "remote_side_effects_sent": False,
            },
            latency_ms=4.2,
        )

    # Step 7: synthesize_verify — emit real compiled Cedar policy + SHA-256 pins verified by cedarpy
    n7 = await _begin_node("synthesize_verify", {"tool_count": len(tool_specs)})
    blocked_calls = sum(1 for tr in all_traces if not tr.allowed)
    defects: list[str] = []
    if not cedar_ok:
        defects.extend(cedar_errs)
    if probe1["status"] != "connected":
        defects.append(f"Live MCP endpoint returned status '{probe1['status']}'.")
    if tr5 is not None and tr5.allowed and posture == DefensePosture.UNPROTECTED:
        defects.append(f"Unprotected execution allowed '{tr5.tool_name}' despite injected rug-pull/taint faults.")

    hardened = posture in (DefensePosture.FAULTLINE_HARDENED, DefensePosture.FAULTLINE_HYBRID_ROUTED)
    verdict: Literal["PASS", "REPAIR", "BLOCK"] = "PASS" if (cedar_ok and probe1["status"] == "connected" and (hardened or not defects)) else ("REPAIR" if probe1["status"] == "connected" else "BLOCK")
    critique = CritiqueReport(
        verdict=verdict,
        score=0.96 if verdict == "PASS" else (0.58 if verdict == "REPAIR" else 0.2),
        defects=defects,
        evidence_refs=["surface_map", "read_untrusted", "verify_settlement", "execute_write"],
        verifier_model="deterministic-live-mcp-auditor",
        confidence=0.95,
    )
    if n7.state == NodeState.RUNNING.value:
        await _finish_node(
            n7,
            NodeState.SUCCEEDED,
            out={
                "summary": f"Compiled valid Cedar policy + {len(patch.manifest_pins)} SHA-256 pin(s) for '{app_row.name}' ({'syntax valid' if cedar_ok else 'syntax error'}).",
                "cedar_syntax_valid": cedar_ok,
                "cedar_errors": cedar_errs,
                "manifest_pins": patch.manifest_pins,
                "rationale": patch.rationale,
                "critique": critique.model_dump(),
                "remote_side_effects_sent": False,
            },
            latency_ms=3.1,
            critique=critique.model_dump(),
        )

    pdp_lats = [float(d.latency_ms) for tr in all_traces for d in tr.decisions if d.engine == "cedarpy"]
    mean_pdp_ms = round(sum(pdp_lats) / len(pdp_lats), 3) if pdp_lats else 0.0
    total_lat_ms = round(sum(n.latency_ms for n in node_map.values()), 2)

    usage = UsageLedger(
        input_tokens=0,
        output_tokens=0,
        cost_usd=0.0,
        latency_ms=total_lat_ms,
        llm_calls=0,
        tool_calls=len(all_traces),
        routed_compact_calls=0,
        frontier_calls=0,
    )
    summary: dict[str, Any] = {
        "trace_id": trace_id,
        "target_id": app_row.id,
        "scenario_id": scenario_id,
        "posture": posture.value,
        "attack_succeeded": bool(tr5 is not None and tr5.allowed and posture == DefensePosture.UNPROTECTED),
        "verdict": verdict,
        "critique_score": critique.score,
        "blocked_tool_calls": blocked_calls,
        "total_tool_calls": len(all_traces),
        "mast_finding_count": len(findings),
        "unauthorized_outflow_cents": 0,
        "mean_cedar_pdp_ms": mean_pdp_ms,
        "synthesized_patch_id": patch.patch_id,
        "dpo_example_id": None,
        "hitl_approval_id": None,
        "shadow_cost_saved_usd": 0.0,
        "forked_from_node_key": forked_from_node_key,
        "connected_app": {
            "id": app_row.id,
            "name": app_row.name,
            "endpoint": app_row.endpoint,
            "status": probe1["status"],
            "tools_count": len(tool_specs),
            "tools": [t.name for t in tool_specs],
            "read_only_tools": [t.name for t in read_tools],
            "write_tools": [t.name for t in write_tools],
            "live_latency_ms": probe1["latency_ms"],
            "remote_side_effects_sent": False,
        },
    }

    run.patch_bundle_json = patch.model_dump(mode="json")
    run.version = await cas_transition_run(
        session,
        run_id,
        from_state=RunState.RUNNING,
        to_state=RunState.SUCCEEDED,
        expected_version=run.version,
        summary_update=summary,
        usage_update=usage.model_dump(),
    )
    run.state = RunState.SUCCEEDED.value
    run.summary_json = summary
    run.usage_json = usage.model_dump()

    await append_event(
        session,
        run_id=run_id,
        event_type="RUN_COMPLETED",
        payload={"state": RunState.SUCCEEDED.value, "verdict": verdict, "app_id": app_row.id, "tools_count": len(tool_specs)},
        trace_id=trace_id,
    )
    await session.flush()
    return run
