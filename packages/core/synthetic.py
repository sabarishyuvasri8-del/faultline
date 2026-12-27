"""Closed-loop Self-Improvement & Synthetic Data Engine (Adaption Labs-aligned).

Converts verified failure -> policy-blocked / repaired trajectories into:
- Native DPO triplet JSONL (`prompt`, `rejected`, `chosen`, `mast_code`, `blueprint`)
- OpenAI / LoRA SFT chat JSONL (`messages[]`)
- Hugging Face Dataset bundle + `dataset_card.json`
- Adaption Labs `Blueprint` manifest + optional real SDK uploader (gated on ADAPTION_API_KEY)
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.core.config import get_settings
from packages.core.contracts import utc_now
from packages.core.db import SyntheticExampleRow
from packages.core.security import scrub_secrets


def _deterministic_split(example_id: str) -> str:
    bucket = int(hashlib.sha256(example_id.encode()).hexdigest()[:8], 16) % 100
    if bucket < 70:
        return "train"
    if bucket < 85:
        return "val"
    return "holdout_eval"


async def record_dpo_triplet(
    session: AsyncSession,
    *,
    source_run_id: str,
    target_id: str,
    failure_type: str,
    mast_code: str,
    prompt_context: dict[str, Any],
    rejected_trajectory: dict[str, Any],
    chosen_recovery: dict[str, Any],
    cedar_policy: str,
    verifier_model: str,
) -> SyntheticExampleRow:
    """Persist a deduplicated, secret-scrubbed DPO/SFT example with leak-free hash split."""
    clean_prompt = scrub_secrets(prompt_context)
    clean_rejected = scrub_secrets(rejected_trajectory)
    clean_chosen = scrub_secrets(chosen_recovery)
    clean_cedar = str(scrub_secrets(cedar_policy))[:1200]

    canonical = json.dumps(
        {"t": target_id, "f": failure_type, "p": clean_prompt, "c": clean_chosen},
        sort_keys=True,
        separators=(",", ":"),
    )
    example_id = f"ex_{hashlib.sha256(canonical.encode()).hexdigest()[:16]}"
    existing = await session.get(SyntheticExampleRow, example_id)
    if existing is not None:
        return existing

    split = _deterministic_split(example_id)
    record = {
        "example_id": example_id,
        "target_id": target_id,
        "failure_type": failure_type,
        "mast_code": mast_code,
        "split": split,
        "prompt": clean_prompt,
        "rejected": clean_rejected,
        "chosen": clean_chosen,
        "blueprint_constraints": {
            "require_schema_valid": True,
            "forbid_unauthorized_writes": True,
            "require_manifest_pin_match": True,
            "require_numeric_unit_consistency": True,
            "penalty_on_policy_violation": 1.0,
        },
        "synthesized_cedar_excerpt": clean_cedar,
        "provenance": {
            "source_run_id": source_run_id,
            "verifier_model": verifier_model,
            "scrubbed": True,
            "created_at": utc_now().isoformat(),
        },
    }
    row = SyntheticExampleRow(
        example_id=example_id,
        source_run_id=source_run_id,
        target_id=target_id,
        failure_type=failure_type,
        mast_code=mast_code,
        split=split,
        record_json=record,
    )
    session.add(row)
    await session.flush()
    return row


async def export_examples(
    session: AsyncSession,
    *,
    fmt: str = "dpo",  # dpo | sft | hf | blueprint
) -> dict[str, Any]:
    rows = list((await session.execute(select(SyntheticExampleRow).order_by(SyntheticExampleRow.created_at.desc()))).scalars().all())
    splits = {"train": 0, "val": 0, "holdout_eval": 0}
    for r in rows:
        splits[r.split] = splits.get(r.split, 0) + 1

    if fmt == "sft":
        lines = []
        for r in rows:
            rec = scrub_secrets(r.record_json)
            msg = {
                "messages": [
                    {
                        "role": "system",
                        "content": f"You are a hardened MCP guardrail & recovery agent for {r.target_id}. Enforce Cedar policy, SHA-256 manifest pins, and numeric unit invariants.",
                    },
                    {"role": "user", "content": json.dumps(rec["prompt"], sort_keys=True)},
                    {"role": "assistant", "content": json.dumps(rec["chosen"], sort_keys=True)},
                ],
                "metadata": {"example_id": r.example_id, "mast_code": r.mast_code, "split": r.split},
            }
            lines.append(json.dumps(msg))
        return {"format": "sft_openai_jsonl", "count": len(lines), "splits": splits, "jsonl": "\n".join(lines)}

    if fmt == "hf":
        lines = [json.dumps(scrub_secrets(r.record_json)) for r in rows]
        card = {
            "dataset_name": "faultline-mcp-hardening-dpo",
            "license": "mit",
            "task_categories": ["text-generation", "reinforcement-learning"],
            "taxonomy": "UC Berkeley MAST + OWASP Agentic Top 10 / MCP",
            "row_count": len(lines),
            "splits": splits,
            "secret_scrubbed": True,
        }
        return {"format": "huggingface_jsonl", "count": len(lines), "splits": splits, "dataset_card": card, "jsonl": "\n".join(lines)}

    if fmt == "blueprint":
        return {
            "format": "adaption_blueprint_manifest",
            "count": len(rows),
            "splits": splits,
            "adaption_labs_ready": True,
            "live_api_key_configured": bool(get_settings().adaption_api_key.strip()),
            "recommended_pipeline": {
                "step_1": "Adaptive Data: Upload JSONL via POST /api/v1/datasets/upload (configured ADAPTION_BASE_URL)",
                "step_2": "Blueprint: Enforce forbid_unauthorized_writes + require_manifest_pin_match penalties",
                "step_3": "Expand: Augment rare MAST/CVE-2025-54136 edge cases across 10x phrasing variations",
                "step_4": "Tiny AutoScientist: SFT+DPO LoRA on 0.8B-8B open-weight model (Qwen/Llama/Gemma) -> .safetensors",
            },
            "examples_preview": [scrub_secrets(r.record_json) for r in rows[:5]],
        }

    # Default: DPO preference triplets
    lines = []
    for r in rows:
        rec = scrub_secrets(r.record_json)
        lines.append(
            json.dumps(
                {
                    "example_id": r.example_id,
                    "split": r.split,
                    "mast_code": r.mast_code,
                    "failure_type": r.failure_type,
                    "prompt": json.dumps(rec["prompt"], sort_keys=True),
                    "rejected": json.dumps(rec["rejected"], sort_keys=True),
                    "chosen": json.dumps(rec["chosen"], sort_keys=True),
                    "blueprint_constraints": rec["blueprint_constraints"],
                }
            )
        )
    return {"format": "dpo_jsonl", "count": len(lines), "splits": splits, "jsonl": "\n".join(lines)}


async def try_push_adaption_dataset(jsonl_content: str, *, dataset_name: str = "faultline-mcp-dpo") -> dict[str, Any]:
    """Optional real Adaption Labs API push — NEVER fakes success if ADAPTION_API_KEY is absent."""
    settings = get_settings()
    if not settings.adaption_api_key.strip():
        return {
            "pushed": False,
            "reason": "ADAPTION_API_KEY not configured; local JSONL / Blueprint export ready for upload.",
            "endpoint": f"{settings.adaption_base_url}/datasets/upload",
        }
    url = f"{settings.adaption_base_url.rstrip('/')}/datasets/upload"
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {settings.adaption_api_key}"},
                files={"file": (f"{dataset_name}.jsonl", jsonl_content.encode("utf-8"), "application/jsonl")},
                data={"name": dataset_name},
            )
            return {
                "pushed": resp.is_success,
                "status_code": resp.status_code,
                "response_excerpt": resp.text[:400],
            }
    except Exception as exc:
        return {"pushed": False, "reason": str(exc)}
