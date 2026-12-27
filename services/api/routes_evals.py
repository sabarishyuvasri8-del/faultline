"""Eval scorecard, Adaption Labs DPO/SFT/Blueprint exporter, and system status routes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query
from fastapi.responses import PlainTextResponse
from packages.core.config import get_settings
from packages.core.db import SpendLedgerRow, SyntheticExampleRow, get_session_factory
from packages.core.durable import durable_runtime_status
from packages.core.synthetic import export_examples, try_push_adaption_dataset
from sqlalchemy import func, select

router = APIRouter(prefix="/api", tags=["evals-flywheel"])

LATEST_EVAL_PATH = Path("evals/results/latest.json")
_eval_cache: tuple[int, dict[str, Any]] | None = None


@router.get("/status")
async def system_status() -> dict[str, Any]:
    settings = get_settings()
    sf = get_session_factory()
    async with sf() as session:
        dpo_count = (await session.execute(select(func.count(SyntheticExampleRow.example_id)))).scalar() or 0
        spend_rows = list((await session.execute(select(SpendLedgerRow).order_by(SpendLedgerRow.day_utc.desc()).limit(1))).scalars().all())
        spent_today = spend_rows[0].spent_usd if spend_rows else 0.0
    return {
        "service": "faultline-api",
        "version": "0.1.0",
        "effective_mode": settings.effective_mode,
        "has_live_provider_key": settings.has_live_provider_key,
        "adaption_api_key_configured": bool(settings.adaption_api_key.strip()),
        "daily_budget_usd": settings.daily_budget_usd,
        "spent_today_usd": round(spent_today, 6),
        "dpo_examples_collected": int(dpo_count),
        "durable_runtime": durable_runtime_status(),
    }


@router.get("/evals/latest")
async def get_latest_evals() -> dict[str, Any]:
    global _eval_cache
    if not LATEST_EVAL_PATH.exists():
        return {"available": False, "message": "Eval benchmark has not been executed yet. Run: uv run python -m evals.run"}
    mtime_ns = LATEST_EVAL_PATH.stat().st_mtime_ns
    if _eval_cache is None or _eval_cache[0] != mtime_ns:
        try:
            _eval_cache = (mtime_ns, json.loads(LATEST_EVAL_PATH.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            return {"available": False, "message": "Eval benchmark results file is unreadable or incomplete."}
    return {"available": True, **_eval_cache[1]}


@router.get("/datasets/export")
async def export_dataset(
    fmt: str = Query(default="dpo", pattern="^(dpo|sft|hf|blueprint)$"),
    download: bool = Query(default=False),
) -> Any:
    sf = get_session_factory()
    async with sf() as session:
        bundle = await export_examples(session, fmt=fmt)
    if download and "jsonl" in bundle:
        return PlainTextResponse(
            content=bundle["jsonl"],
            media_type="application/jsonl",
            headers={
                "Content-Disposition": f'attachment; filename="faultline-{fmt}.jsonl"',
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )
    return bundle


@router.post("/datasets/push-adaption")
async def push_adaption() -> dict[str, Any]:
    sf = get_session_factory()
    async with sf() as session:
        bundle = await export_examples(session, fmt="dpo")
    return await try_push_adaption_dataset(bundle["jsonl"])
