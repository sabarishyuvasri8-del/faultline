"""OpenTelemetry GenAI semantic-convention (`gen_ai.*`) spans persisted to the database."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from packages.core.contracts import utc_now
from packages.core.db import SpanRow
from packages.core.security import scrub_secrets


def new_trace_id() -> str:
    return uuid.uuid4().hex


def new_span_id() -> str:
    return uuid.uuid4().hex[:16]


async def record_genai_span(
    session: AsyncSession,
    *,
    trace_id: str,
    run_id: str,
    op_name: str,  # invoke_agent | plan | chat | execute_tool | policy_check | replay_verify
    provider_name: str = "faultline-local",
    agent_name: str = "",
    model_id: str = "",
    tool_name: str = "",
    input_tokens: int = 0,
    output_tokens: int = 0,
    latency_ms: float = 0.0,
    status: str = "OK",
    node_id: str | None = None,
    parent_span_id: str | None = None,
    extra_attrs: dict[str, Any] | None = None,
) -> SpanRow:
    """Persist an OTel GenAI-compliant span (`gen_ai.provider.name`, no deprecated `gen_ai.system`)."""
    span_id = new_span_id()
    now = utc_now()
    attrs: dict[str, Any] = {
        "gen_ai.operation.name": op_name,
        "gen_ai.provider.name": provider_name,
        "gen_ai.usage.input_tokens": input_tokens,
        "gen_ai.usage.output_tokens": output_tokens,
        "faultline.latency_ms": round(latency_ms, 2),
    }
    if agent_name:
        attrs["gen_ai.agent.name"] = agent_name
    if model_id:
        attrs["gen_ai.request.model"] = model_id
    if tool_name:
        attrs["gen_ai.tool.name"] = tool_name
    if extra_attrs:
        attrs.update(extra_attrs)

    row = SpanRow(
        span_id=span_id,
        parent_span_id=parent_span_id,
        trace_id=trace_id,
        run_id=run_id,
        node_id=node_id,
        op_name=op_name,
        attrs_json=scrub_secrets(attrs),
        status=status,
        started_at=now,
        ended_at=now,
    )
    session.add(row)
    await session.flush()
    return row
