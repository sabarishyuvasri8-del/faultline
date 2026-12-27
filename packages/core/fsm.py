"""Explicit FSM / DAG scheduler with Kahn cycle detection, optimistic CAS locks,
append-only run events, and fork-on-replay lineage."""

from __future__ import annotations

import uuid
from collections import deque
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from packages.core.contracts import NodeState, RunState, utc_now
from packages.core.db import RunEventRow, RunNodeRow, RunRow
from packages.core.security import scrub_secrets

ALLOWED_NODE_TRANSITIONS: dict[NodeState, set[NodeState]] = {
    NodeState.PENDING: {NodeState.READY, NodeState.SKIPPED},
    NodeState.READY: {NodeState.LEASED, NodeState.RUNNING, NodeState.SKIPPED},
    NodeState.LEASED: {NodeState.RUNNING, NodeState.RETRY_WAIT, NodeState.FAILED_TERMINAL},
    NodeState.RUNNING: {
        NodeState.VALIDATING,
        NodeState.SUCCEEDED,
        NodeState.RETRY_WAIT,
        NodeState.AWAITING_APPROVAL,
        NodeState.POLICY_BLOCKED,
        NodeState.FAILED_TERMINAL,
        NodeState.DLQ,
    },
    NodeState.VALIDATING: {
        NodeState.SUCCEEDED,
        NodeState.RETRY_WAIT,
        NodeState.POLICY_BLOCKED,
        NodeState.AWAITING_APPROVAL,
        NodeState.FAILED_TERMINAL,
        NodeState.DLQ,
    },
    NodeState.RETRY_WAIT: {NodeState.RUNNING, NodeState.FAILED_TERMINAL, NodeState.DLQ},
    NodeState.AWAITING_APPROVAL: {NodeState.RUNNING, NodeState.SUCCEEDED, NodeState.FAILED_TERMINAL, NodeState.COMPENSATED},
    NodeState.POLICY_BLOCKED: {NodeState.SUCCEEDED, NodeState.COMPENSATED, NodeState.DLQ},
    NodeState.SUCCEEDED: {NodeState.COMPENSATED},
    NodeState.FAILED_TERMINAL: {NodeState.DLQ, NodeState.RETRY_WAIT},
    NodeState.DLQ: {NodeState.RETRY_WAIT, NodeState.RUNNING},
    NodeState.SKIPPED: set(),
    NodeState.COMPENSATED: set(),
}

ALLOWED_RUN_TRANSITIONS: dict[RunState, set[RunState]] = {
    RunState.QUEUED: {RunState.PLANNING, RunState.RUNNING, RunState.CANCELLED},
    RunState.PLANNING: {RunState.RUNNING, RunState.FAILED, RunState.CANCELLED},
    RunState.RUNNING: {
        RunState.VERIFYING,
        RunState.AWAITING_APPROVAL,
        RunState.REPLANNING,
        RunState.SUCCEEDED,
        RunState.FAILED,
        RunState.COMPENSATING,
        RunState.DLQ,
        RunState.CANCELLED,
    },
    RunState.VERIFYING: {RunState.SUCCEEDED, RunState.REPLANNING, RunState.FAILED, RunState.COMPENSATING, RunState.DLQ},
    RunState.AWAITING_APPROVAL: {RunState.RUNNING, RunState.SUCCEEDED, RunState.COMPENSATING, RunState.FAILED, RunState.CANCELLED},
    RunState.REPLANNING: {RunState.RUNNING, RunState.FAILED, RunState.DLQ},
    RunState.COMPENSATING: {RunState.COMPENSATED, RunState.DLQ, RunState.FAILED},
    RunState.SUCCEEDED: set(),
    RunState.FAILED: {RunState.RUNNING},
    RunState.COMPENSATED: set(),
    RunState.DLQ: {RunState.RUNNING},
    RunState.CANCELLED: set(),
}


class DAGValidationError(ValueError):
    """Raised when an execution plan DAG has cycles, missing deps, or exceeds bounds."""


def validate_dag_topology(
    nodes: list[dict[str, Any]],
    *,
    max_nodes: int = 16,
    max_depth: int = 8,
) -> list[str]:
    """Kahn's topological sort verifying acyclicity, missing deps, node cap, and depth."""
    if not nodes:
        raise DAGValidationError("DAG must contain at least one node")
    if len(nodes) > max_nodes:
        raise DAGValidationError(f"DAG node count {len(nodes)} exceeds limit {max_nodes}")

    keys = {n["node_key"] for n in nodes}
    if len(keys) != len(nodes):
        raise DAGValidationError("Duplicate node_key found in DAG")

    adj: dict[str, list[str]] = {k: [] for k in keys}
    indegree: dict[str, int] = {k: 0 for k in keys}
    deps_map: dict[str, list[str]] = {}

    for n in nodes:
        k = n["node_key"]
        deps = list(n.get("depends_on", []))
        deps_map[k] = deps
        for d in deps:
            if d not in keys:
                raise DAGValidationError(f"Node '{k}' depends on unknown node '{d}'")
            adj[d].append(k)
            indegree[k] += 1

    queue = deque(sorted(k for k, deg in indegree.items() if deg == 0))
    order: list[str] = []
    depth: dict[str, int] = {k: 1 for k in queue}

    while queue:
        cur = queue.popleft()
        order.append(cur)
        for nxt in sorted(adj[cur]):
            depth[nxt] = max(depth.get(nxt, 1), depth[cur] + 1)
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(nodes):
        raise DAGValidationError("DAG contains a cycle")

    peak_depth = max(depth.values(), default=0)
    if peak_depth > max_depth:
        raise DAGValidationError(f"DAG depth {peak_depth} exceeds limit {max_depth}")

    return order


class CASConflictError(RuntimeError):
    """Raised when optimistic concurrency version check detects a concurrent transition."""


async def append_event(
    session: AsyncSession,
    *,
    run_id: str,
    event_type: str,
    payload: dict[str, Any],
    node_id: str | None = None,
    trace_id: str = "",
    span_id: str = "",
    idempotency_key: str | None = None,
) -> RunEventRow:
    evt = RunEventRow(
        run_id=run_id,
        node_id=node_id,
        event_type=event_type,
        payload_json=scrub_secrets(payload),
        idempotency_key=idempotency_key,
        trace_id=trace_id,
        span_id=span_id,
        created_at=utc_now(),
    )
    session.add(evt)
    await session.flush()
    return evt


async def cas_transition_run(
    session: AsyncSession,
    run_id: str,
    *,
    from_state: RunState,
    to_state: RunState,
    expected_version: int,
    summary_update: dict[str, Any] | None = None,
    usage_update: dict[str, Any] | None = None,
) -> int:
    if to_state not in ALLOWED_RUN_TRANSITIONS.get(from_state, set()) and from_state != to_state:
        raise ValueError(f"Illegal run transition: {from_state} -> {to_state}")

    values: dict[str, Any] = {
        "state": to_state.value,
        "version": expected_version + 1,
        "updated_at": utc_now(),
    }
    if summary_update is not None:
        values["summary_json"] = scrub_secrets(summary_update)
    if usage_update is not None:
        values["usage_json"] = usage_update

    stmt = (
        update(RunRow)
        .where(
            RunRow.id == run_id,
            RunRow.state == from_state.value,
            RunRow.version == expected_version,
        )
        .values(**values)
    )
    res = await session.execute(stmt)
    if getattr(res, "rowcount", 0) != 1:
        raise CASConflictError(
            f"Run CAS conflict for {run_id}: expected ({from_state}, v{expected_version})"
        )
    return expected_version + 1


async def cas_transition_node(
    session: AsyncSession,
    node_id: str,
    *,
    from_state: NodeState,
    to_state: NodeState,
    expected_version: int,
    extra_values: dict[str, Any] | None = None,
) -> int:
    if to_state not in ALLOWED_NODE_TRANSITIONS.get(from_state, set()) and from_state != to_state:
        raise ValueError(f"Illegal node transition: {from_state} -> {to_state}")

    values: dict[str, Any] = {
        "state": to_state.value,
        "version": expected_version + 1,
        "updated_at": utc_now(),
    }
    if extra_values:
        for k, v in extra_values.items():
            values[k] = scrub_secrets(v) if k.endswith("_json") else v

    stmt = (
        update(RunNodeRow)
        .where(
            RunNodeRow.id == node_id,
            RunNodeRow.state == from_state.value,
            RunNodeRow.version == expected_version,
        )
        .values(**values)
    )
    res = await session.execute(stmt)
    if getattr(res, "rowcount", 0) != 1:
        raise CASConflictError(
            f"Node CAS conflict for {node_id}: expected ({from_state}, v{expected_version})"
        )
    return expected_version + 1


async def create_forked_run(
    session: AsyncSession,
    *,
    parent_run_id: str,
    fork_node_key: str,
    session_id: str,
    new_posture: str | None = None,
    new_chaos_profile: dict[str, Any] | None = None,
    new_patch_bundle: dict[str, Any] | None = None,
) -> tuple[RunRow, list[str]]:
    """Fork a new child run inheriting immutable upstream SUCCEEDED snapshots strictly
    before `fork_node_key`, marking `fork_node_key` and its descendants for re-execution."""
    parent = await session.get(RunRow, parent_run_id)
    if parent is None:
        raise ValueError(f"Parent run not found: {parent_run_id}")

    stmt = select(RunNodeRow).where(RunNodeRow.run_id == parent_run_id)
    parent_nodes = list((await session.execute(stmt)).scalars().all())
    by_key = {n.node_key: n for n in parent_nodes}
    if fork_node_key not in by_key:
        raise ValueError(f"Fork node_key '{fork_node_key}' not in parent run")

    # Compute transitive descendants of fork_node_key (inclusive)
    children: dict[str, list[str]] = {k: [] for k in by_key}
    for n in parent_nodes:
        for dep in n.depends_on_json:
            if dep in children:
                children[dep].append(n.node_key)

    rerun_keys: set[str] = set()
    q = deque([fork_node_key])
    while q:
        cur = q.popleft()
        if cur in rerun_keys:
            continue
        rerun_keys.add(cur)
        q.extend(children.get(cur, []))

    child_id = f"run_{uuid.uuid4().hex[:12]}"
    child = RunRow(
        id=child_id,
        session_id=session_id,
        target_id=parent.target_id,
        scenario_id=parent.scenario_id,
        title=f"{parent.title} [Replay from {fork_node_key}]",
        mode=parent.mode,
        posture=new_posture or parent.posture,
        state=RunState.QUEUED.value,
        version=1,
        parent_run_id=parent.id,
        forked_from_node_id=by_key[fork_node_key].id,
        seed=parent.seed,
        chaos_profile_json=new_chaos_profile if new_chaos_profile is not None else dict(parent.chaos_profile_json),
        patch_bundle_json=new_patch_bundle if new_patch_bundle is not None else parent.patch_bundle_json,
        budget_json=dict(parent.budget_json),
        usage_json={},
        summary_json={"forked_from_run": parent.id, "fork_node_key": fork_node_key},
        is_judge_snapshot=False,
    )
    session.add(child)
    await session.flush()

    for pn in parent_nodes:
        is_rerun = pn.node_key in rerun_keys
        cn = RunNodeRow(
            id=f"node_{uuid.uuid4().hex[:12]}",
            run_id=child_id,
            node_key=pn.node_key,
            label=pn.label,
            role=pn.role,
            state=NodeState.PENDING.value if is_rerun else pn.state,
            attempt=0 if is_rerun else pn.attempt,
            max_attempts=pn.max_attempts,
            version=1,
            depends_on_json=list(pn.depends_on_json),
            capability_scope_json=list(pn.capability_scope_json),
            input_json=dict(pn.input_json),
            output_json={} if is_rerun else dict(pn.output_json),
            attempts_history_json=[] if is_rerun else list(pn.attempts_history_json),
            output_schema_valid=True if is_rerun else pn.output_schema_valid,
            critique_json=None if is_rerun else pn.critique_json,
            policy_decisions_json=[] if is_rerun else list(pn.policy_decisions_json),
            faults_injected_json=[] if is_rerun else list(pn.faults_injected_json),
            model_id="pending" if is_rerun else pn.model_id,
            latency_ms=0.0 if is_rerun else pn.latency_ms,
            cost_usd=0.0 if is_rerun else pn.cost_usd,
        )
        session.add(cn)

    await append_event(
        session,
        run_id=child_id,
        event_type="RUN_FORKED",
        payload={
            "parent_run_id": parent.id,
            "fork_node_key": fork_node_key,
            "rerun_nodes": sorted(rerun_keys),
            "reused_nodes": sorted(set(by_key) - rerun_keys),
        },
    )
    await session.flush()
    return child, sorted(rerun_keys)
