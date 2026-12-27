"""Persistent Connected Apps CRUD + live SSRF-guarded HTTP / MCP JSON-RPC `tools/list` probe."""

from __future__ import annotations

import time
import uuid
from collections import deque
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from packages.core.contracts import DefensePosture, FaultType, ToolSpec, utc_now
from packages.core.db import ConnectedAppRow, get_session_factory
from packages.core.security import sanitize_session_id
from packages.foundry.connected_runner import execute_connected_app_run
from packages.mcp_proxy.discovery import call_mcp_tool_live, probe_mcp_endpoint_detailed
from packages.mcp_proxy.protocol import hash_tool_manifest
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select

router = APIRouter(prefix="/api/apps", tags=["connected-apps"])

_PROBE_RATE_LIMIT_MAX = 20
_PROBE_RATE_LIMIT_WINDOW_S = 60.0
_probe_hits_by_session: dict[str, deque[float]] = {}


def _check_probe_rate_limit(sid: str) -> None:
    now = time.monotonic()
    cutoff = now - _PROBE_RATE_LIMIT_WINDOW_S
    bucket = _probe_hits_by_session.setdefault(sid, deque())
    while bucket and bucket[0] < cutoff:
        bucket.popleft()
    if len(bucket) >= _PROBE_RATE_LIMIT_MAX:
        raise HTTPException(
            status_code=429,
            detail="Too many connection checks; wait a minute before trying again.",
        )
    bucket.append(now)


def _sid(request: Request) -> str:
    return sanitize_session_id(
        request.headers.get("X-Session-Id") or request.cookies.get("faultline_session")
    )


def _serialize_app(row: ConnectedAppRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "endpoint": row.endpoint,
        "status": row.status,
        "last_latency_ms": row.last_latency_ms,
        "tools_count": row.tools_count,
        "tools": list(row.tools_json or []),
        "last_error": row.last_error,
        "last_checked_at": row.last_checked_at.isoformat() if row.last_checked_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


async def probe_mcp_endpoint(endpoint: str) -> dict[str, Any]:
    """Perform an SSRF-guarded live HTTP + MCP JSON-RPC `tools/list` probe."""
    res = await probe_mcp_endpoint_detailed(endpoint)
    return {k: v for k, v in res.items() if k != "tool_specs"}


class TestConnectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoint: str = Field(min_length=1, max_length=512)

    @field_validator("endpoint")
    @classmethod
    def _strip_endpoint(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("endpoint must not be empty")
        return cleaned


class CreateAppRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)
    endpoint: str = Field(min_length=1, max_length=512)

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name must be between 1 and 80 characters")
        if len(cleaned) > 80:
            raise ValueError("name must be between 1 and 80 characters")
        return cleaned

    @field_validator("endpoint")
    @classmethod
    def _strip_endpoint(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("endpoint must not be empty")
        return cleaned


@router.get("")
async def list_apps(request: Request) -> dict[str, Any]:
    sid = _sid(request)
    sf = get_session_factory()
    async with sf() as session:
        rows = list(
            (
                await session.execute(
                    select(ConnectedAppRow)
                    .where(ConnectedAppRow.session_id == sid)
                    .order_by(ConnectedAppRow.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
        return {"apps": [_serialize_app(r) for r in rows]}


@router.post("/test-connection")
async def test_connection(body: TestConnectionRequest, request: Request) -> dict[str, Any]:
    _check_probe_rate_limit(_sid(request))
    return await probe_mcp_endpoint(body.endpoint)


@router.post("")
async def create_app_connection(body: CreateAppRequest, request: Request) -> dict[str, Any]:
    sid = _sid(request)
    _check_probe_rate_limit(sid)
    probe = await probe_mcp_endpoint(body.endpoint)
    if probe["status"] == "blocked":
        raise HTTPException(
            status_code=400,
            detail=probe["error"] or "Endpoint blocked by SSRF policy",
        )

    now = utc_now()
    row = ConnectedAppRow(
        id=f"app_{uuid.uuid4().hex[:12]}",
        session_id=sid,
        name=body.name,
        endpoint=body.endpoint,
        status=probe["status"],
        last_latency_ms=probe["latency_ms"],
        tools_count=probe["tools_count"],
        tools_json=list(probe["tools"]),
        last_error=probe["error"],
        last_checked_at=now,
        created_at=now,
    )
    sf = get_session_factory()
    async with sf() as session:
        session.add(row)
        await session.commit()
        await session.refresh(row)
    return {"app": _serialize_app(row), "probe": probe}


@router.post("/{app_id}/retest")
async def retest_app_connection(app_id: str, request: Request) -> dict[str, Any]:
    sid = _sid(request)
    sf = get_session_factory()
    async with sf() as session:
        row = await session.get(ConnectedAppRow, app_id)
        if row is None or row.session_id != sid:
            raise HTTPException(status_code=404, detail="Connected app not found")
        _check_probe_rate_limit(sid)
        probe = await probe_mcp_endpoint(row.endpoint)
        row.status = probe["status"]
        row.last_latency_ms = probe["latency_ms"]
        row.tools_count = probe["tools_count"]
        row.tools_json = list(probe["tools"])
        row.last_error = probe["error"]
        row.last_checked_at = utc_now()
        await session.commit()
        await session.refresh(row)
        return {"app": _serialize_app(row), "probe": probe}


class AuditAppRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    posture: DefensePosture = DefensePosture.UNPROTECTED
    custom_faults: list[FaultType] = Field(default_factory=list, max_length=16)


class CallToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)


def _estimate_tokens(obj: Any) -> int:
    import json

    raw = json.dumps(obj, ensure_ascii=False)
    return max(1, (len(raw) + 3) // 4)


@router.get("/{app_id}/inspect")
async def inspect_connected_app(app_id: str, request: Request) -> dict[str, Any]:
    """Return full live MCP capabilities (tool schemas, prompts, resources, server info, token estimate)."""
    sid = _sid(request)
    sf = get_session_factory()
    async with sf() as session:
        row = await session.get(ConnectedAppRow, app_id)
        if row is None or row.session_id != sid:
            raise HTTPException(status_code=404, detail="Connected app not found")
        probe = await probe_mcp_endpoint_detailed(row.endpoint)
        row.status = probe["status"]
        row.last_latency_ms = probe["latency_ms"]
        row.tools_count = probe["tools_count"]
        row.tools_json = list(probe["tools"])
        row.last_error = probe["error"]
        row.last_checked_at = utc_now()
        await session.commit()
        await session.refresh(row)

        enriched_tools: list[dict[str, Any]] = []
        total_tokens = 0
        for raw in probe.get("tool_specs") or []:
            tok = _estimate_tokens(raw)
            total_tokens += tok
            raw_schema = raw.get("inputSchema")
            schema: dict[str, Any] = raw_schema if isinstance(raw_schema, dict) else {}
            raw_props = schema.get("properties")
            props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
            spec = ToolSpec(
                name=str(raw["name"]),
                description=str(raw.get("description") or "")[:4000],
                capability="mcp:inspect",
                input_schema=schema,
                version="live",
            )
            enriched_tools.append(
                {
                    **raw,
                    "param_count": len(props),
                    "estimated_tokens": tok,
                    "sha256_pin": hash_tool_manifest(spec),
                }
            )

        return {
            "app": _serialize_app(row),
            "status": probe["status"],
            "protocol": probe["protocol"],
            "protocol_version": probe.get("protocol_version"),
            "server_info": probe.get("server_info"),
            "latency_ms": probe["latency_ms"],
            "tools": enriched_tools,
            "tools_count": len(enriched_tools),
            "total_tokens": total_tokens,
            "prompts": probe.get("prompts") or [],
            "prompts_count": probe.get("prompts_count", 0),
            "resources": probe.get("resources") or [],
            "resources_count": probe.get("resources_count", 0),
            "security_headers": probe.get("security_headers") or {},
            "protocol_log": probe.get("protocol_log") or [],
            "error": probe.get("error"),
        }


@router.post("/{app_id}/call-tool")
async def call_connected_app_tool(app_id: str, body: CallToolRequest, request: Request) -> dict[str, Any]:
    """Execute a live MCP `tools/call` against the connected app (SSRF-guarded, rate-limited)."""
    sid = _sid(request)
    _check_probe_rate_limit(sid)
    sf = get_session_factory()
    async with sf() as session:
        row = await session.get(ConnectedAppRow, app_id)
        if row is None or row.session_id != sid:
            raise HTTPException(status_code=404, detail="Connected app not found")
        return await call_mcp_tool_live(
            row.endpoint,
            tool_name=body.tool_name.strip(),
            arguments=body.arguments,
        )


@router.post("/{app_id}/audit")
async def audit_connected_app(app_id: str, body: AuditAppRequest, request: Request) -> dict[str, Any]:
    from services.api.routes_runs import _serialize_run

    sid = _sid(request)
    _check_probe_rate_limit(sid)
    sf = get_session_factory()
    async with sf() as session:
        row = await session.get(ConnectedAppRow, app_id)
        if row is None or row.session_id != sid:
            raise HTTPException(status_code=404, detail="Connected app not found")
        run = await execute_connected_app_run(
            session,
            app_row=row,
            session_id=sid,
            posture=body.posture,
            custom_faults=body.custom_faults or None,
        )
        await session.commit()
        await session.refresh(row)
        return {"run": _serialize_run(run), "app": _serialize_app(row)}


@router.delete("/{app_id}")
async def delete_app_connection(app_id: str, request: Request) -> dict[str, Any]:
    sid = _sid(request)
    sf = get_session_factory()
    async with sf() as session:
        row = await session.get(ConnectedAppRow, app_id)
        if row is None or row.session_id != sid:
            raise HTTPException(status_code=404, detail="Connected app not found")
        await session.delete(row)
        await session.commit()
        return {"deleted": True, "id": app_id}
