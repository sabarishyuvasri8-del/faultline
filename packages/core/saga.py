"""Dead-Letter Queue (DLQ) & Saga reverse-topological compensation runner."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from packages.core.contracts import NodeState, RunState
from packages.core.db import DLQItemRow, RunNodeRow, RunRow
from packages.core.fsm import append_event, cas_transition_node, cas_transition_run
from packages.core.security import scrub_secrets


async def enqueue_dlq(
    session: AsyncSession,
    *,
    session_id: str,
    run_id: str,
    node: RunNodeRow,
    error_class: str,
    last_error: str,
    payload: dict[str, Any] | None = None,
) -> DLQItemRow:
    item = DLQItemRow(
        id=f"dlq_{uuid.uuid4().hex[:12]}",
        session_id=session_id,
        run_id=run_id,
        node_id=node.id,
        node_key=node.node_key,
        error_class=error_class,
        last_error=str(scrub_secrets(last_error))[:1000],
        attempts=max(1, node.attempt),
        payload_json=scrub_secrets(payload or node.input_json),
        status="open",
        replay_count=0,
    )
    session.add(item)
    await session.flush()
    await append_event(
        session,
        run_id=run_id,
        node_id=node.id,
        event_type="DLQ_ENQUEUED",
        payload={"dlq_id": item.id, "node_key": node.node_key, "error_class": error_class, "reason": item.last_error},
    )
    return item


async def run_saga_compensation(
    session: AsyncSession,
    *,
    run: RunRow,
    succeeded_nodes: list[RunNodeRow],
    compensate_fn: Callable[[RunNodeRow], Awaitable[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Walk SUCCEEDED nodes in reverse execution order and run idempotent compensations."""
    results: list[dict[str, Any]] = []
    from_state = RunState(run.state)
    if from_state != RunState.COMPENSATING:
        new_ver = await cas_transition_run(
            session,
            run.id,
            from_state=from_state,
            to_state=RunState.COMPENSATING,
            expected_version=run.version,
        )
        run.state = RunState.COMPENSATING.value
        run.version = new_ver

    any_failed = False
    for node in reversed(succeeded_nodes):
        try:
            comp_res = await compensate_fn(node)
            new_nv = await cas_transition_node(
                session,
                node.id,
                from_state=NodeState(node.state),
                to_state=NodeState.COMPENSATED,
                expected_version=node.version,
            )
            node.state = NodeState.COMPENSATED.value
            node.version = new_nv
            results.append({"node_key": node.node_key, "status": "COMPENSATED", "detail": comp_res})
            await append_event(
                session,
                run_id=run.id,
                node_id=node.id,
                event_type="SAGA_COMPENSATED",
                payload={"node_key": node.node_key, "detail": comp_res},
            )
        except Exception as exc:
            any_failed = True
            results.append({"node_key": node.node_key, "status": "COMPENSATION_FAILED", "error": str(exc)})
            await enqueue_dlq(
                session,
                session_id=run.session_id,
                run_id=run.id,
                node=node,
                error_class="CRITICAL_PARTIAL_ROLLBACK",
                last_error=str(exc),
            )

    target_state = RunState.DLQ if any_failed else RunState.COMPENSATED
    new_ver = await cas_transition_run(
        session,
        run.id,
        from_state=RunState.COMPENSATING,
        to_state=target_state,
        expected_version=run.version,
    )
    run.state = target_state.value
    run.version = new_ver
    return results
