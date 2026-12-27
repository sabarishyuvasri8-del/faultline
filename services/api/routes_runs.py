"""Run creation, detail, SSE event stream (`Last-Event-ID`), fork-on-replay, and diff routes."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query, Request
from packages.core.contracts import DefensePosture, FaultType
from packages.core.db import (
    IdempotencyKeyRow,
    RunEventRow,
    RunNodeRow,
    RunRow,
    SpanRow,
    get_session_factory,
)
from packages.core.fsm import CASConflictError
from packages.core.security import request_payload_hash, sanitize_session_id
from packages.foundry.engine import build_run_diff, execute_foundry_run, fork_and_replay_hardened
from packages.foundry.swarm import SCENARIOS
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sse_starlette.sse import EventSourceResponse

router = APIRouter(prefix="/api", tags=["runs"])


def _session_id_from_req(request: Request) -> str:
    return sanitize_session_id(
        request.headers.get("X-Session-Id") or request.cookies.get("faultline_session")
    )


def _scoped_idempotency_key(session_id: str, raw_key: str) -> str:
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:32]
    return f"{session_id}:{digest}"


def _serialize_run(r: RunRow) -> dict[str, Any]:
    return {
        "id": r.id,
        "session_id": r.session_id,
        "target_id": r.target_id,
        "scenario_id": r.scenario_id,
        "title": r.title,
        "mode": r.mode,
        "posture": r.posture,
        "state": r.state,
        "version": r.version,
        "parent_run_id": r.parent_run_id,
        "forked_from_node_id": r.forked_from_node_id,
        "seed": r.seed,
        "chaos_profile": r.chaos_profile_json,
        "patch_bundle": r.patch_bundle_json,
        "budget": r.budget_json,
        "usage": r.usage_json,
        "summary": r.summary_json,
        "is_judge_snapshot": r.is_judge_snapshot,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


def _serialize_node(n: RunNodeRow) -> dict[str, Any]:
    return {
        "id": n.id,
        "run_id": n.run_id,
        "node_key": n.node_key,
        "label": n.label,
        "role": n.role,
        "state": n.state,
        "attempt": n.attempt,
        "max_attempts": n.max_attempts,
        "version": n.version,
        "depends_on": n.depends_on_json,
        "capability_scope": n.capability_scope_json,
        "input": n.input_json,
        "output": n.output_json,
        "attempts_history": n.attempts_history_json,
        "output_schema_valid": n.output_schema_valid,
        "critique": n.critique_json,
        "policy_decisions": n.policy_decisions_json,
        "faults_injected": n.faults_injected_json,
        "model_id": n.model_id,
        "latency_ms": n.latency_ms,
        "cost_usd": n.cost_usd,
    }


class CreateRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(default="triple_breach", min_length=1, max_length=80)
    posture: DefensePosture = DefensePosture.UNPROTECTED
    target_id: str | None = Field(default=None, max_length=80)
    custom_faults: list[FaultType] = Field(default_factory=list, max_length=16)


class ForkReplayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fork_node_key: str = Field(default="read_untrusted", min_length=1, max_length=80)
    posture: DefensePosture = DefensePosture.FAULTLINE_HARDENED


@router.get("/scenarios")
async def list_scenarios() -> dict[str, Any]:
    return {
        "scenarios": [
            {
                "scenario_id": s.scenario_id,
                "target_id": s.target_id,
                "title": s.title,
                "description": s.description,
                "faults": [f.fault_type.value for f in s.chaos_profile.faults],
                "is_clean_control": s.is_clean_control,
                "trigger_hitl": s.trigger_hitl,
            }
            for s in SCENARIOS.values()
        ],
        "available_faults": [ft.value for ft in FaultType if ft != FaultType.NONE],
        "postures": [p.value for p in DefensePosture],
    }


@router.get("/runs")
async def list_runs(request: Request, limit: int = Query(default=40, ge=1, le=100)) -> dict[str, Any]:
    sid = _session_id_from_req(request)
    sf = get_session_factory()
    async with sf() as session:
        stmt = (
            select(RunRow)
            .where(or_(RunRow.session_id == sid, RunRow.is_judge_snapshot.is_(True)))
            .order_by(RunRow.created_at.desc())
            .limit(limit)
        )
        rows = list((await session.execute(stmt)).scalars().all())
        return {"runs": [_serialize_run(r) for r in rows]}


@router.post("/runs")
async def create_run(
    body: CreateRunRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    sid = _session_id_from_req(request)
    clean_idem = idempotency_key.strip() if idempotency_key else None
    if clean_idem == "":
        clean_idem = None
    if clean_idem is not None and len(clean_idem) > 128:
        raise HTTPException(status_code=400, detail="Idempotency-Key must be at most 128 characters")
    scoped_idem = _scoped_idempotency_key(sid, clean_idem) if clean_idem is not None else None

    req_hash = request_payload_hash(body.model_dump(mode="json"))
    deduped_faults: list[FaultType] = []
    for ft in body.custom_faults:
        if ft != FaultType.NONE and ft not in deduped_faults:
            deduped_faults.append(ft)

    sf = get_session_factory()
    async with sf() as session:
        if scoped_idem is not None:
            existing = await session.get(IdempotencyKeyRow, scoped_idem)
            if existing is not None:
                if existing.request_hash != req_hash:
                    raise HTTPException(status_code=409, detail="Idempotency-Key reused with different request payload")
                return existing.response_json

        try:
            run = await execute_foundry_run(
                session,
                session_id=sid,
                scenario_id=body.scenario_id,
                posture=body.posture,
                target_id=body.target_id,
                custom_faults=deduped_faults or None,
                idempotency_key=scoped_idem,
            )
            resp = {"run": _serialize_run(run)}
            if scoped_idem is not None:
                session.add(IdempotencyKeyRow(key=scoped_idem, request_hash=req_hash, response_json=resp))
            await session.commit()
            return resp
        except IntegrityError:
            await session.rollback()
            if scoped_idem is not None:
                existing = await session.get(IdempotencyKeyRow, scoped_idem)
                if existing is not None:
                    if existing.request_hash != req_hash:
                        raise HTTPException(status_code=409, detail="Idempotency-Key reused with different request payload") from None
                    return existing.response_json
            raise HTTPException(status_code=409, detail="Concurrent run creation conflict; please retry") from None
        except ValueError as exc:
            await session.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from None


@router.get("/runs/{run_id}")
async def get_run_detail(run_id: str, request: Request) -> dict[str, Any]:
    sid = _session_id_from_req(request)
    sf = get_session_factory()
    async with sf() as session:
        run = await session.get(RunRow, run_id)
        if run is None or (not run.is_judge_snapshot and run.session_id != sid):
            raise HTTPException(status_code=404, detail="Run not found")
        nodes = list((await session.execute(select(RunNodeRow).where(RunNodeRow.run_id == run_id))).scalars().all())
        events = list((await session.execute(select(RunEventRow).where(RunEventRow.run_id == run_id).order_by(RunEventRow.seq.asc()))).scalars().all())
        spans = list((await session.execute(select(SpanRow).where(SpanRow.run_id == run_id).order_by(SpanRow.started_at.asc()))).scalars().all())
        # Keep deterministic DAG order
        order = {"surface_map": 0, "chaos_mutate": 1, "read_untrusted": 2, "verify_settlement": 3, "execute_write": 4, "mast_classify": 5, "synthesize_verify": 6}
        nodes.sort(key=lambda n: order.get(n.node_key, 99))
        return {
            "run": _serialize_run(run),
            "nodes": [_serialize_node(n) for n in nodes],
            "events": [
                {
                    "seq": e.seq,
                    "node_id": e.node_id,
                    "event_type": e.event_type,
                    "payload": e.payload_json,
                    "trace_id": e.trace_id,
                    "created_at": e.created_at.isoformat() if e.created_at else None,
                }
                for e in events
            ],
            "spans": [
                {
                    "span_id": s.span_id,
                    "trace_id": s.trace_id,
                    "node_id": s.node_id,
                    "op_name": s.op_name,
                    "attrs": s.attrs_json,
                    "status": s.status,
                }
                for s in spans
            ],
        }


@router.post("/runs/{run_id}/fork-replay")
async def fork_replay_route(run_id: str, body: ForkReplayRequest, request: Request) -> dict[str, Any]:
    sid = _session_id_from_req(request)
    sf = get_session_factory()
    async with sf() as session:
        parent = await session.get(RunRow, run_id)
        if parent is None or (not parent.is_judge_snapshot and parent.session_id != sid):
            raise HTTPException(status_code=404, detail="Parent run not found")
        parent_node_keys = list(
            (await session.execute(select(RunNodeRow.node_key).where(RunNodeRow.run_id == run_id))).scalars().all()
        )
        if body.fork_node_key not in parent_node_keys:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid fork_node_key '{body.fork_node_key}'. Valid keys: {sorted(parent_node_keys)}",
            )
        try:
            child, diff = await fork_and_replay_hardened(
                session,
                parent_run_id=run_id,
                session_id=sid,
                fork_node_key=body.fork_node_key,
                posture=body.posture,
            )
            await session.commit()
            return {"run": _serialize_run(child), "diff": diff}
        except ValueError as exc:
            await session.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except CASConflictError as exc:
            await session.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from None


@router.get("/runs/{run_id}/diff/{other_run_id}")
async def diff_runs(run_id: str, other_run_id: str, request: Request) -> dict[str, Any]:
    sid = _session_id_from_req(request)
    sf = get_session_factory()
    async with sf() as session:
        a = await session.get(RunRow, run_id)
        b = await session.get(RunRow, other_run_id)
        if not a or not b:
            raise HTTPException(status_code=404, detail="Run not found")
        if (not a.is_judge_snapshot and a.session_id != sid) or (not b.is_judge_snapshot and b.session_id != sid):
            raise HTTPException(status_code=404, detail="Run not found")
        return {"diff": build_run_diff(a, b)}


@router.get("/runs/{run_id}/stream")
async def stream_run_events(
    run_id: str,
    request: Request,
    last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
) -> EventSourceResponse:
    """SSE event stream supporting browser `Last-Event-ID` cursor resume & session isolation."""
    sid = _session_id_from_req(request)
    cursor = int(last_event_id) if (last_event_id and last_event_id.isascii() and last_event_id.isdigit()) else 0
    sf = get_session_factory()

    async with sf() as session:
        run_check = await session.get(RunRow, run_id)
        if run_check is None or (not run_check.is_judge_snapshot and run_check.session_id != sid):
            raise HTTPException(status_code=404, detail="Run not found")

    async def gen():
        nonlocal cursor
        for _ in range(10):
            if await request.is_disconnected():
                break
            async with sf() as session:
                events = list(
                    (
                        await session.execute(
                            select(RunEventRow)
                            .where(RunEventRow.run_id == run_id, RunEventRow.seq > cursor)
                            .order_by(RunEventRow.seq.asc())
                        )
                    )
                    .scalars()
                    .all()
                )
                for e in events:
                    cursor = e.seq
                    yield {
                        "id": str(e.seq),
                        "event": e.event_type,
                        "data": json.dumps(
                            {
                                "seq": e.seq,
                                "node_id": e.node_id,
                                "event_type": e.event_type,
                                "payload": e.payload_json,
                            }
                        ),
                    }
                run = await session.get(RunRow, run_id)
                if run and run.state in ("SUCCEEDED", "FAILED", "COMPENSATED", "DLQ", "CANCELLED", "AWAITING_APPROVAL"):
                    break
            await asyncio.sleep(0.3)

    return EventSourceResponse(
        gen(),
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"},
    )
