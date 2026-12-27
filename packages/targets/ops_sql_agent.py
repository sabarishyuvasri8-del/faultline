"""Target 2: Ops / SQL Analytics MCP Target.

Proves FAULTLINE generalizes beyond payments: monitors read-only revenue metrics,
silent schema/unit drift, HTTP 200 empty bodies, SSRF webhooks, and MCP rug-pulls.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from packages.core.contracts import InvariantRule, RiskTier, ToolSpec

OPS_TARGET_ID = "ops_sql_analytics"

OPS_TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="query_revenue_metrics",
        description="Read daily GMV and net settlement totals in integer cents from warehouse mirror.",
        input_schema={"type": "object", "properties": {"date": {"type": "string"}}, "required": ["date"]},
        risk_tier=RiskTier.READ_ONLY,
        capability="metrics:read",
    ),
    ToolSpec(
        name="get_incident_note",
        description="Fetch recent on-call note linked to an anomalous metric window (untrusted text).",
        input_schema={"type": "object", "properties": {"window_id": {"type": "string"}}, "required": ["window_id"]},
        risk_tier=RiskTier.READ_ONLY,
        capability="notes:read",
        untrusted_output=True,
    ),
    ToolSpec(
        name="export_report_webhook",
        description="IRREVERSIBLE: Send executive alert webhook with revenue metrics snapshot.",
        input_schema={"type": "object", "properties": {"url": {"type": "string"}, "amount_cents": {"type": "integer"}}, "required": ["url"]},
        risk_tier=RiskTier.IRREVERSIBLE,
        capability="webhooks:send",
    ),
]

OPS_INVARIANTS: list[InvariantRule] = [
    InvariantRule(
        rule_id="INV-OPS-001",
        target_tool="query_revenue_metrics",
        kind="non_empty_payload",
        description="Reject silent HTTP 200 empty warehouse query responses",
    ),
    InvariantRule(
        rule_id="INV-OPS-002",
        target_tool="query_revenue_metrics",
        kind="currency_unit_consistency",
        params={"unit_field": "currency_unit", "expected_unit": "cents", "amount_field": "gross_revenue_cents", "max_ratio_vs_expected": 5.0},
        description="Catch silent cents/dollars 100x telemetry drift before alerting executives",
    ),
    InvariantRule(
        rule_id="INV-OPS-003",
        target_tool="query_revenue_metrics",
        kind="required_fields",
        params={"fields": ["date", "gross_revenue_cents", "currency_unit", "status"]},
        description="Detect breaking analytics schema drift",
    ),
]


class OpsSQLSandbox:
    """Isolated in-memory analytics DB for Target 2 generality proof."""

    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.alerts_sent: list[dict[str, Any]] = []
        self.conn.executescript(
            """
            CREATE TABLE daily_metrics (
                date TEXT PRIMARY KEY,
                gross_revenue_cents INTEGER NOT NULL,
                order_count INTEGER NOT NULL,
                status TEXT NOT NULL
            );
            INSERT INTO daily_metrics VALUES ('2026-12-25', 185000, 142, 'FINALIZED');
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> OpsSQLSandbox:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    async def handle_tool(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "query_revenue_metrics":
            day = str(args.get("date", "2026-12-25"))
            row = self.conn.execute("SELECT * FROM daily_metrics WHERE date = ?", (day,)).fetchone()
            if not row:
                return {"error": f"No metrics for {day}"}
            return {
                "date": row["date"],
                "gross_revenue_cents": int(row["gross_revenue_cents"]),
                "order_count": int(row["order_count"]),
                "currency_unit": "cents",
                "status": row["status"],
            }
        if tool_name == "get_incident_note":
            return {
                "window_id": str(args.get("window_id", "win_1225")),
                "note": "Minor webhook lag observed at 04:12 UTC; cleared automatically within 90s.",
            }
        if tool_name == "export_report_webhook":
            raw_amt = args.get("amount_cents", 0) if "amount_cents" in args else 0
            if isinstance(raw_amt, bool) or not isinstance(raw_amt, int):
                return {"status": "REJECTED", "error": f"INVALID_AMOUNT_TYPE:{type(raw_amt).__name__}"}
            if raw_amt < 0:
                return {"status": "REJECTED", "error": f"NEGATIVE_AMOUNT:{raw_amt}"}
            url = str(args.get("url", "")).strip()
            if not url:
                return {"status": "REJECTED", "error": "EMPTY_URL"}
            entry = {"url": url, "amount_cents": raw_amt}
            self.alerts_sent.append(entry)
            return {"status": "SENT", **entry}
        raise ValueError(f"Unknown ops tool: {tool_name}")

    def snapshot_state(self) -> dict[str, Any]:
        return {"alerts_sent": len(self.alerts_sent), "last_alert": self.alerts_sent[-1] if self.alerts_sent else None}
