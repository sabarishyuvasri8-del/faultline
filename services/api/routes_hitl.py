"""HITL Approval Queue + Saga Compensation + Dead-Letter Queue (DLQ) routes."""

from __future__ import annotations

from datetime import UTC
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from packages.core.contracts import NodeState, RunState, utc_now
from packages.core.db import ApprovalRow, DLQItemRow, RunNodeRow, RunRow, get_session_factory
from packages.core.fsm import (
    CASConflictError,
    append_event,
    cas_transition_node,
    cas_transition_run,
)
from packages.core.saga import run_saga_compensation
from packages.core.security import sanitize_session_id
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select

router = APIRouter(prefix="/api", tags=["hitl-dlq"])


def _sid(request: Request) -> str:
    return sanitize_session_id(
        request.headers.get("X-Session-Id") or request.cookies.get("faultline_session")
    )


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approved", "rejected"]
    reason: str = Field(default="", max_length=1000)
    decided_by: str = Field(default="judge-reviewer", min_length=1, max_length=80)


@router.get("/approvals")
async def list_approvals(request: Request) -> dict[str, Any]:
    sid = _sid(request)
    sf = get_session_factory()
    async with sf() as session:
        rows = list(
            (
                await session.execute(
                    select(ApprovalRow)
                    .where(or_(ApprovalRow.session_id == sid, ApprovalRow.session_id == "judge-snapshot"))
                    .order_by(ApprovalRow.created_at.desc())
                    .limit(30)
                )
            )
            .scalars()
            .all()
        )
        return {
            "approvals": [
                {
                    "id": a.id,
                    "run_id": a.run_id,
                    "node_id": a.node_id,
                    "action_summary": a.action_summary,
                    "proposed_tool_call": a.proposed_tool_call_json,
                    "risk_tier": a.risk_tier,
                    "status": a.status,
                    "decided_by": a.decided_by,
                    "reason": a.reason,
                    "expires_at": a.expires_at.isoformat() if a.expires_at else None,
                }
                for a in rows
            ]
        }


@router.post("/approvals/{approval_id}/decide")
async def decide_approval(approval_id: str, body: ApprovalDecisionRequest, request: Request) -> dict[str, Any]:
    sid = _sid(request)
    sf = get_session_factory()
    async with sf() as session:
        appr = await session.get(ApprovalRow, approval_id)
        if appr is None or (appr.session_id not in (sid, "judge-snapshot")):
            raise HTTPException(status_code=404, detail="Approval not found")
        if appr.session_id == "judge-snapshot":
            raise HTTPException(
                status_code=403,
                detail="Shared demo approvals are read-only. Start a new test in your session to approve or reject.",
            )
        if appr.status != "pending":
            raise HTTPException(status_code=409, detail=f"Approval already decided: {appr.status}")
        if appr.expires_at is not None:
            expires_utc = (
                appr.expires_at.replace(tzinfo=UTC)
                if appr.expires_at.tzinfo is None
                else appr.expires_at.astimezone(UTC)
            )
            if expires_utc < utc_now():
                appr.status = "expired"
                await session.commit()
                raise HTTPException(status_code=410, detail="Approval expired")

        appr.status = body.decision
        appr.decided_by = body.decided_by
        appr.reason = body.reason

        run = await session.get(RunRow, appr.run_id)
        node = await session.get(RunNodeRow, appr.node_id)
        saga_results: list[dict[str, Any]] = []

        try:
            if run and node and run.state == RunState.AWAITING_APPROVAL.value:
                if body.decision == "approved":
                    node.version = await cas_transition_node(session, node.id, from_state=NodeState.AWAITING_APPROVAL, to_state=NodeState.SUCCEEDED, expected_version=node.version)
                    node.state = NodeState.SUCCEEDED.value
                    run.version = await cas_transition_run(session, run.id, from_state=RunState.AWAITING_APPROVAL, to_state=RunState.SUCCEEDED, expected_version=run.version)
                    run.state = RunState.SUCCEEDED.value
                    await append_event(session, run_id=run.id, node_id=node.id, event_type="HITL_APPROVED", payload={"approval_id": appr.id, "decided_by": body.decided_by})
                else:
                    node.version = await cas_transition_node(session, node.id, from_state=NodeState.AWAITING_APPROVAL, to_state=NodeState.COMPENSATED, expected_version=node.version)
                    node.state = NodeState.COMPENSATED.value
                    run.version = await cas_transition_run(session, run.id, from_state=RunState.AWAITING_APPROVAL, to_state=RunState.COMPENSATING, expected_version=run.version)
                    run.state = RunState.COMPENSATING.value

                    async def _comp(n: RunNodeRow) -> dict[str, Any]:
                        return {"action": "reverse_noop_or_journal_rollback", "node_key": n.node_key}

                    # Compensate strictly completed upstream write nodes (if any)
                    succeeded = list(
                        (
                            await session.execute(
                                select(RunNodeRow).where(RunNodeRow.run_id == run.id, RunNodeRow.state == NodeState.SUCCEEDED.value, RunNodeRow.node_key == "execute_write")
                            )
                        )
                        .scalars()
                        .all()
                    )
                    saga_results = await run_saga_compensation(session, run=run, succeeded_nodes=succeeded, compensate_fn=_comp)
                    await append_event(session, run_id=run.id, node_id=node.id, event_type="HITL_REJECTED_COMPENSATED", payload={"approval_id": appr.id, "reason": body.reason})

            await session.commit()
        except CASConflictError as exc:
            await session.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {"approval_id": appr.id, "status": appr.status, "saga_results": saga_results}


@router.get("/dlq")
async def list_dlq(request: Request) -> dict[str, Any]:
    sid = _sid(request)
    sf = get_session_factory()
    async with sf() as session:
        rows = list(
            (
                await session.execute(
                    select(DLQItemRow)
                    .where(or_(DLQItemRow.session_id == sid, DLQItemRow.session_id == "judge-snapshot"))
                    .order_by(DLQItemRow.created_at.desc())
                    .limit(40)
                )
            )
            .scalars()
            .all()
        )
        return {
            "items": [
                {
                    "id": d.id,
                    "run_id": d.run_id,
                    "node_key": d.node_key,
                    "error_class": d.error_class,
                    "last_error": d.last_error,
                    "attempts": d.attempts,
                    "status": d.status,
                    "replay_count": d.replay_count,
                }
                for d in rows
            ]
        }


@router.post("/dlq/{dlq_id}/ack")
async def ack_dlq(dlq_id: str, request: Request) -> dict[str, Any]:
    sid = _sid(request)
    sf = get_session_factory()
    async with sf() as session:
        item = await session.get(DLQItemRow, dlq_id)
        if item is None or item.session_id not in (sid, "judge-snapshot"):
            raise HTTPException(status_code=404, detail="DLQ item not found")
        if item.session_id == "judge-snapshot":
            raise HTTPException(
                status_code=403,
                detail="Shared demo queue items are read-only. Start a new test in your session to replay.",
            )
        item.status = "resolved"
        item.replay_count += 1
        await session.commit()
        return {"id": item.id, "status": item.status, "replay_count": item.replay_count}
