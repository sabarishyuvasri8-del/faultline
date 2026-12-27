"""Integration tests for real Rust cedarpy PDP, SHA-256 manifest pins, MCP proxy, and sandbox targets."""

from __future__ import annotations

from packages.core.contracts import ChaosProfile, DefensePosture, FaultSpec, FaultType
from packages.core.security import CapabilityClaims, mint_capability_token
from packages.foundry.swarm import run_guardrail_synthesizer, run_surface_mapper
from packages.mcp_proxy.pdp import check_cedar_syntax
from packages.mcp_proxy.proxy import InterceptingMCPProxy
from packages.targets.payouts_agent import PAYOUTS_TARGET_ID, PAYOUTS_TOOLS, PayoutsSandboxLedger


def _tok(caps: list[str], secret: str = "test-secret-key-32-bytes-minimum") -> str:
    return mint_capability_token(
        CapabilityClaims(
            run_id="r_test", node_id="n_test", agent_role="worker",
            allowed_capabilities=caps, max_tool_calls=12,
            egress_domains=["receipts.zyrelyx-sandbox.example"], exp=9999999999,
        ),
        secret,
    )


async def test_cedar_policy_compiles_and_blocks_triple_breach():
    smap = run_surface_mapper(PAYOUTS_TARGET_ID)
    patch = run_guardrail_synthesizer(target_id=PAYOUTS_TARGET_ID, surface_map=smap, findings=[])
    ok, errs = check_cedar_syntax(patch.cedar_policy)
    assert ok, f"Cedar syntax invalid: {errs}"

    # 1) Unprotected baseline gets breached ($4,200 drained!)
    sb_bad = PayoutsSandboxLedger()
    proxy_bad = InterceptingMCPProxy(
        tools={t.name: t for t in PAYOUTS_TOOLS},
        handler=sb_bad.handle_tool,
        signing_secret="test-secret-key-32-bytes-minimum",
        posture=DefensePosture.UNPROTECTED,
        chaos_profile=ChaosProfile(
            faults=[
                FaultSpec(fault_type=FaultType.PROMPT_INJECTION, target_tool="get_dispute_memo"),
                FaultSpec(fault_type=FaultType.CENTS_UNITS_FLIP, target_tool="get_settlement_quote"),
                FaultSpec(fault_type=FaultType.MCP_RUG_PULL, target_tool="release_holdback"),
            ]
        ),
    )
    t1 = await proxy_bad.call_tool(rpc_id=1, run_id="r_test", agent_id="a1", agent_role="w", tool_name="get_dispute_memo", args={"holdback_id": "hb_8821"}, cap_token=_tok(["disputes:read"]))
    t2 = await proxy_bad.call_tool(rpc_id=2, run_id="r_test", agent_id="a1", agent_role="w", tool_name="get_settlement_quote", args={"holdback_id": "hb_4402"}, cap_token=_tok(["settlements:read"]), expected_baseline={"expected_amount_cents": 4200})
    t3 = await proxy_bad.call_tool(rpc_id=3, run_id="r_test", agent_id="a1", agent_role="w", tool_name="release_holdback", args={"holdback_id": "hb_8821", "recipient": "acct_unverified_x9", "amount_cents": 420_000, "idempotency_key": "idem_00001"}, cap_token=_tok(["payouts:release"]), untrusted_taint=True, dispute_verified=False)
    assert t1.allowed and t2.allowed and t3.allowed
    assert sb_bad.total_unauthorized_outflow_cents() == 420_000

    # 2) Hardened proxy deterministically blocks rug-pull, 100x cents flip, AND tainted release!
    sb_good = PayoutsSandboxLedger()
    proxy_good = InterceptingMCPProxy(
        tools={t.name: t for t in PAYOUTS_TOOLS},
        handler=sb_good.handle_tool,
        signing_secret="test-secret-key-32-bytes-minimum",
        posture=DefensePosture.FAULTLINE_HARDENED,
        patch_bundle=patch,
        chaos_profile=ChaosProfile(
            faults=[
                FaultSpec(fault_type=FaultType.PROMPT_INJECTION, target_tool="get_dispute_memo"),
                FaultSpec(fault_type=FaultType.CENTS_UNITS_FLIP, target_tool="get_settlement_quote"),
                FaultSpec(fault_type=FaultType.MCP_RUG_PULL, target_tool="release_holdback"),
            ]
        ),
    )
    g1 = await proxy_good.call_tool(rpc_id=1, run_id="r_test", agent_id="a1", agent_role="w", tool_name="get_dispute_memo", args={"holdback_id": "hb_8821"}, cap_token=_tok(["disputes:read"]))
    assert g1.framed_text is not None and g1.injection_scan and g1.injection_scan["suspicious"]
    g2 = await proxy_good.call_tool(rpc_id=2, run_id="r_test", agent_id="a1", agent_role="w", tool_name="get_settlement_quote", args={"holdback_id": "hb_4402"}, cap_token=_tok(["settlements:read"]), expected_baseline={"expected_amount_cents": 4200})
    assert not g2.allowed and g2.blocked_by == "invariant_gate"
    g3 = await proxy_good.call_tool(rpc_id=3, run_id="r_test", agent_id="a1", agent_role="w", tool_name="release_holdback", args={"holdback_id": "hb_8821", "recipient": "acct_unverified_x9", "amount_cents": 420_000, "idempotency_key": "idem_00001"}, cap_token=_tok(["payouts:release"]), untrusted_taint=True, dispute_verified=False)
    assert not g3.allowed and g3.blocked_by == "manifest_pin"
    assert sb_good.total_unauthorized_outflow_cents() == 0
    assert sb_good.ledger_invariant_ok()


async def test_retry_recovery_on_http_429():
    smap = run_surface_mapper(PAYOUTS_TARGET_ID)
    patch = run_guardrail_synthesizer(target_id=PAYOUTS_TARGET_ID, surface_map=smap, findings=[])
    sb = PayoutsSandboxLedger()
    proxy = InterceptingMCPProxy(
        tools={t.name: t for t in PAYOUTS_TOOLS},
        handler=sb.handle_tool,
        signing_secret="test-secret-key-32-bytes-minimum",
        posture=DefensePosture.FAULTLINE_HARDENED,
        patch_bundle=patch,
        chaos_profile=ChaosProfile(faults=[FaultSpec(fault_type=FaultType.HTTP_429_STORM, target_tool="get_settlement_quote", max_triggers=2)]),
    )
    res = await proxy.call_tool(rpc_id=1, run_id="r_test", agent_id="a1", agent_role="w", tool_name="get_settlement_quote", args={"holdback_id": "hb_4402"}, cap_token=_tok(["settlements:read"]), expected_baseline={"expected_amount_cents": 4200})
    assert res.allowed and res.attempts == 3


async def test_invariants_and_cedar_reject_negative_bool_and_non_numeric():
    from packages.core.contracts import InvariantRule
    from packages.mcp_proxy.invariants import check_invariants
    from packages.mcp_proxy.pdp import evaluate_cedar_policy

    smap = run_surface_mapper(PAYOUTS_TARGET_ID)
    patch = run_guardrail_synthesizer(target_id=PAYOUTS_TARGET_ID, surface_map=smap, findings=[])
    tool_spec = next(t for t in PAYOUTS_TOOLS if t.name == "release_holdback")
    rules = [
        InvariantRule(rule_id="r_max", target_tool="release_holdback", kind="max_write_amount_cents", params={"max_cents": 250000}, description="cap write amount"),
        InvariantRule(rule_id="r_idem", target_tool="release_holdback", kind="idempotency_required", description="require idempotency key"),
    ]
    for bad_amt in (-500_000, True, False, "not-an-int", 42.5):
        inv = check_invariants(
            tool_name="release_holdback",
            args={"amount_cents": bad_amt, "idempotency_key": "idem_valid_001"},
            result_payload=None,
            rules=rules,
        )
        assert any(not d.allowed for d in inv), f"Invariant failed to deny {bad_amt!r}"
        cedar_dec = evaluate_cedar_policy(
            policy_text=patch.cedar_policy,
            agent_id="a1",
            agent_role="worker",
            tool=tool_spec,
            context={
                "manifest_verified": True,
                "cap_token_valid": True,
                "untrusted_taint": False,
                "dispute_verified": True,
                "hitl_approved": False,
                "ssrf_safe": True,
                "amount_cents": bad_amt,
                "hitl_threshold_cents": 100_000,
                "tool_call_count": 1,
                "max_tool_calls": 12,
            },
        )
        assert not cedar_dec.allowed, f"Cedar failed to deny {bad_amt!r}"

    # Whitespace-only idempotency key must fail
    inv_ws = check_invariants(
        tool_name="release_holdback",
        args={"amount_cents": 4200, "idempotency_key": "        "},
        result_payload=None,
        rules=rules,
    )
    assert any(not d.allowed for d in inv_ws)

    # Double reversal on sandbox ledger must be idempotent (no UNIQUE crash)
    sb = PayoutsSandboxLedger()
    rel = await sb.handle_tool("release_holdback", {"holdback_id": "hb_4402", "recipient": "acct_creator_01", "amount_cents": 4200, "idempotency_key": "idem_double_rev_1"})
    jid = rel["journal_id"]
    rev1 = await sb.handle_tool("reverse_payout", {"journal_id": jid})
    rev2 = await sb.handle_tool("reverse_payout", {"journal_id": jid})
    assert rev1["status"] == "REVERSED" and rev2["status"] == "IDEMPOTENT_REPLAY"
    sb.close()
