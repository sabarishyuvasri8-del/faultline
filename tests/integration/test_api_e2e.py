"""End-to-end API, fork-on-replay, HITL/Saga, session isolation, and DPO export tests."""

from __future__ import annotations

import httpx
import pytest
from packages.core import db as db_mod
from packages.foundry.snapshots import seed_judge_snapshots_if_empty
from services.api.main import create_app


@pytest.fixture
async def api_client(tmp_path, monkeypatch):
    db_url = f"sqlite+aiosqlite:///{tmp_path}/api_test.db"
    monkeypatch.setenv("DATABASE_URL", db_url)
    from packages.core.config import get_settings

    get_settings.cache_clear()
    db_mod._engine = None
    db_mod._session_factory = None
    eng = db_mod.get_engine(db_url)
    await db_mod.init_db(eng)
    sf = db_mod.get_session_factory(eng)
    async with sf() as s:
        await seed_judge_snapshots_if_empty(s)

    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
    await eng.dispose()
    db_mod._engine = None
    db_mod._session_factory = None
    get_settings.cache_clear()


async def test_health_snapshots_fork_replay_and_export(api_client):
    h = await api_client.get("/healthz")
    assert h.status_code == 200 and h.json()["status"] == "ok"

    runs = (await api_client.get("/api/runs", headers={"X-Session-Id": "judge-a"})).json()["runs"]
    assert len(runs) >= 4
    breach = next(r for r in runs if r["posture"] == "unprotected" and r["scenario_id"] == "triple_breach")
    assert breach["summary"]["unauthorized_outflow_cents"] == 420_000

    # Fork & replay hardened from the breach run
    forked = (
        await api_client.post(
            f"/api/runs/{breach['id']}/fork-replay",
            headers={"X-Session-Id": "judge-a"},
            json={"fork_node_key": "read_untrusted", "posture": "faultline_hardened"},
        )
    ).json()
    assert forked["diff"]["outflow_cents_before"] == 420_000
    assert forked["diff"]["outflow_cents_after"] == 0
    assert forked["diff"]["outflow_saved_usd"] == 4200.0

    # Session isolation: judge-b must NOT see judge-a's non-snapshot forked run or SSE stream
    runs_b = (await api_client.get("/api/runs", headers={"X-Session-Id": "judge-b"})).json()["runs"]
    assert all(r["id"] != forked["run"]["id"] for r in runs_b)
    sse_b = await api_client.get(f"/api/runs/{forked['run']['id']}/stream", headers={"X-Session-Id": "judge-b"})
    assert sse_b.status_code == 404
    sse_a = await api_client.get(f"/api/runs/{forked['run']['id']}/stream", headers={"X-Session-Id": "judge-a"})
    assert sse_a.status_code == 200 and "RUN_FORKED" in sse_a.text
    assert sse_a.headers.get("x-content-type-options") == "nosniff"

    # Idempotency conflict check (same key, different payload -> 409)
    r_idem = await api_client.post(
        "/api/runs",
        headers={"X-Session-Id": "judge-a", "Idempotency-Key": "idem-unique-1"},
        json={"scenario_id": "clean_payout_control", "posture": "faultline_hardened"},
    )
    assert r_idem.status_code == 200
    r_conflict = await api_client.post(
        "/api/runs",
        headers={"X-Session-Id": "judge-a", "Idempotency-Key": "idem-unique-1"},
        json={"scenario_id": "triple_breach", "posture": "unprotected"},
    )
    assert r_conflict.status_code == 409

    # DPO / SFT / Blueprint exports
    for fmt in ("dpo", "sft", "hf", "blueprint"):
        exp = await api_client.get(f"/api/datasets/export?fmt={fmt}")
        assert exp.status_code == 200 and exp.json()["count"] >= 1
    push = await api_client.post("/api/datasets/push-adaption")
    assert push.status_code == 200 and push.json()["pushed"] is False  # honest no-key behavior!


async def test_hitl_approval_reject_triggers_saga(api_client):
    from datetime import UTC, datetime, timedelta

    from packages.core.contracts import NodeState, RunState
    from packages.core.db import ApprovalRow, RunNodeRow, RunRow

    # Shared judge-snapshot approval rows must be read-only (403)
    apprs = (await api_client.get("/api/approvals", headers={"X-Session-Id": "judge-a"})).json()["approvals"]
    pending = [a for a in apprs if a["status"] == "pending"]
    assert len(pending) >= 1
    ro = await api_client.post(
        f"/api/approvals/{pending[0]['id']}/decide",
        headers={"X-Session-Id": "judge-a"},
        json={"decision": "rejected", "reason": "Should be read-only"},
    )
    assert ro.status_code == 403

    # Session-owned approval row: reject -> 200 + double-decide -> 409; naive past expires_at -> 410
    sf = db_mod.get_session_factory()
    async with sf() as s:
        s.add(RunRow(id="r_hitl_own", session_id="judge-a", target_id="payouts_disputes", scenario_id="x", title="t", state=RunState.AWAITING_APPROVAL.value))
        await s.flush()
        s.add(RunNodeRow(id="n_hitl_own", run_id="r_hitl_own", node_key="execute_write", label="w", role="target_worker", state=NodeState.AWAITING_APPROVAL.value, version=1))
        await s.flush()
        s.add(ApprovalRow(
            id="ap_own_live",
            session_id="judge-a",
            run_id="r_hitl_own",
            node_id="n_hitl_own",
            action_summary="Release $2,500",
            decision_nonce_hash="nonce_hash_live_001",
            status="pending",
            expires_at=(datetime.now(UTC) + timedelta(hours=2)).replace(tzinfo=None),
        ))
        s.add(ApprovalRow(
            id="ap_own_exp",
            session_id="judge-a",
            run_id="r_hitl_own",
            node_id="n_hitl_own",
            action_summary="Expired",
            decision_nonce_hash="nonce_hash_exp_001",
            status="pending",
            expires_at=(datetime.now(UTC) - timedelta(hours=2)).replace(tzinfo=None),
        ))
        await s.commit()

    exp_res = await api_client.post(
        "/api/approvals/ap_own_exp/decide",
        headers={"X-Session-Id": "judge-a"},
        json={"decision": "approved", "reason": "late"},
    )
    assert exp_res.status_code == 410

    res = await api_client.post(
        "/api/approvals/ap_own_live/decide",
        headers={"X-Session-Id": "judge-a"},
        json={"decision": "rejected", "reason": "Manual verification failed"},
    )
    assert res.status_code == 200 and res.json()["status"] == "rejected"

    dup = await api_client.post(
        "/api/approvals/ap_own_live/decide",
        headers={"X-Session-Id": "judge-a"},
        json={"decision": "approved", "reason": "retry"},
    )
    assert dup.status_code == 409


async def test_fork_all_nodes_custom_faults_and_apps_connector(api_client):
    runs = (await api_client.get("/api/runs", headers={"X-Session-Id": "judge-a"})).json()["runs"]
    breach = next(r for r in runs if r["posture"] == "unprotected" and r["scenario_id"] == "triple_breach")

    # Fork from every downstream DAG node without 500/CAS error
    for key in ("verify_settlement", "execute_write", "mast_classify", "synthesize_verify"):
        fk = await api_client.post(
            f"/api/runs/{breach['id']}/fork-replay",
            headers={"X-Session-Id": "judge-a"},
            json={"fork_node_key": key, "posture": "faultline_hardened"},
        )
        assert fk.status_code == 200, f"Fork from {key} failed: {fk.text}"

    bad_fk = await api_client.post(
        f"/api/runs/{breach['id']}/fork-replay",
        headers={"X-Session-Id": "judge-a"},
        json={"fork_node_key": "nonexistent_node", "posture": "faultline_hardened"},
    )
    assert bad_fk.status_code == 400

    # Cross-session Idempotency-Key scoping (same key in judge-b must NOT collide with judge-a)
    r1 = await api_client.post(
        "/api/runs",
        headers={"X-Session-Id": "judge-a", "Idempotency-Key": "shared-idem-key"},
        json={"scenario_id": "clean_payout_control", "posture": "faultline_hardened"},
    )
    r2 = await api_client.post(
        "/api/runs",
        headers={"X-Session-Id": "judge-b", "Idempotency-Key": "shared-idem-key"},
        json={"scenario_id": "triple_breach", "posture": "unprotected"},
    )
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["run"]["id"] != r2.json()["run"]["id"]

    # Connected Apps API: SSRF blocks + default-deny loopback in mock mode
    for blocked_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/",
        "http://127.0.0.1:8000/healthz",
    ):
        probe = await api_client.post(
            "/api/apps/test-connection",
            headers={"X-Session-Id": "judge-a"},
            json={"endpoint": blocked_url},
        )
        assert probe.status_code == 200 and probe.json()["status"] == "blocked", f"Failed to block {blocked_url}: {probe.json()}"

    create_blocked = await api_client.post(
        "/api/apps",
        headers={"X-Session-Id": "judge-a"},
        json={"name": "Metadata", "endpoint": "http://169.254.169.254/latest/meta-data/"},
    )
    assert create_blocked.status_code == 400
