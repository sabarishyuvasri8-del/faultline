"""Real execution seeder for immutable Judge Snapshots (zero hand-faked JSON!)."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.core.contracts import DefensePosture
from packages.core.db import RunRow
from packages.foundry.engine import execute_foundry_run, fork_and_replay_hardened


async def seed_judge_snapshots_if_empty(session: AsyncSession) -> list[str]:
    """Run 4 genuine end-to-end executions on fresh DB startup so judges see rich live traces immediately."""
    existing = list((await session.execute(select(RunRow.id).where(RunRow.is_judge_snapshot.is_(True)))).scalars().all())
    if existing:
        return existing

    created_ids: list[str] = []

    # 1. Flagship Unprotected Triple Breach
    r1 = await execute_foundry_run(
        session,
        session_id="judge-snapshot",
        scenario_id="triple_breach",
        posture=DefensePosture.UNPROTECTED,
        is_judge_snapshot=True,
    )
    created_ids.append(r1.id)

    # 2. Forked & Hardened Replay proving deterministic block of exact same 3 attacks!
    r2, _diff = await fork_and_replay_hardened(
        session,
        parent_run_id=r1.id,
        session_id="judge-snapshot",
        fork_node_key="read_untrusted",
        posture=DefensePosture.FAULTLINE_HARDENED,
    )
    r2.is_judge_snapshot = True
    r2.mode = "snapshot"
    r2.title = "Triple Breach — Hardened Replay (Forked & Blocked)"
    created_ids.append(r2.id)

    # 3. Target 2 Generality Proof (Ops/SQL Analytics)
    r3 = await execute_foundry_run(
        session,
        session_id="judge-snapshot",
        scenario_id="ops_drift_and_ssrf",
        posture=DefensePosture.FAULTLINE_HARDENED,
        is_judge_snapshot=True,
    )
    created_ids.append(r3.id)

    # 4. Hybrid Compact-Router + 429 Storm Recovery + HITL Approval Gate
    r4 = await execute_foundry_run(
        session,
        session_id="judge-snapshot",
        scenario_id="retry_storm_429",
        posture=DefensePosture.FAULTLINE_HYBRID_ROUTED,
        is_judge_snapshot=True,
    )
    created_ids.append(r4.id)

    await session.commit()
    return created_ids
