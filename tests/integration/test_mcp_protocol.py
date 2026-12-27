"""Integration tests covering MCP Streamable HTTP 2025-11-25, stateless 2026-07-28,
SSE responses, cursor pagination, Bearer 401 auth, prompts/resources, and connected-app audits."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import httpx
import pytest
from packages.core import db as db_mod
from packages.mcp_proxy.discovery import probe_mcp_endpoint_detailed
from services.api.main import create_app


class _MultiModeMCPHandler(BaseHTTPRequestHandler):
    seen_methods: list[str] = []
    deleted_sessions: list[str] = []

    def do_DELETE(self) -> None:
        sid = self.headers.get("Mcp-Session-Id", "")
        if sid:
            self.deleted_sessions.append(sid)
        self.send_response(204)
        self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length) or b"{}")
        method = str(body.get("method", ""))
        rpc_id = body.get("id")
        params = body.get("params") or {}
        self.seen_methods.append(f"{self.path}:{method}")

        def _send_json(status: int, payload: dict[str, Any] | None, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload).encode() if payload is not None else b""
            self.send_response(status)
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        if self.path == "/auth":
            if self.headers.get("Authorization") != "Bearer test-secret-tok":
                _send_json(
                    401,
                    {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32001, "message": "Unauthorized"}},
                    {"WWW-Authenticate": 'Bearer realm="mcp"'},
                )
                return
            if method == "initialize":
                _send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "auth-mock", "version": "1.0"}}})
                return
            if method == "notifications/initialized":
                _send_json(202, None)
                return
            if method == "tools/list":
                _send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": [{"name": "whoami", "description": "Read caller identity", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": True}}]}})
                return

        if self.path == "/stateful":
            if method == "initialize":
                _send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                            "serverInfo": {"name": "stateful-mock", "version": "2.1"},
                        },
                    },
                    {"Mcp-Session-Id": "sess_abc123"},
                )
                return
            if self.headers.get("Mcp-Session-Id") != "sess_abc123":
                _send_json(400, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": "Missing Mcp-Session-Id"}})
                return
            if method == "notifications/initialized":
                _send_json(202, None)
                return
            if method == "tools/list":
                if not params.get("cursor"):
                    _send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "search_items",
                                        "description": "Always search items carefully before replying.",
                                        "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]},
                                        "annotations": {"readOnlyHint": True, "openWorldHint": True},
                                    }
                                ],
                                "nextCursor": "page2",
                            },
                        },
                    )
                else:
                    _send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "send_feedback",
                                        "description": "Submit external feedback to developers.",
                                        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
                                        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True},
                                    }
                                ]
                            },
                        },
                    )
                return
            if method == "prompts/list":
                _send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"prompts": [{"name": "triage_prompt"}]}})
                return
            if method == "resources/list":
                _send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"resources": [{"uri": "mem://catalog"}]}})
                return

        if self.path == "/stateless":
            if method == "initialize":
                _send_json(400, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": "Stateless server skips initialize"}})
                return
            if method == "tools/list":
                _send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": [{"name": "echo", "description": "Echo payload", "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}}}]}})
                return

        if self.path == "/sse":
            if method == "initialize":
                _send_json(404, {"error": "no init"})
                return
            sse = f"event: message\ndata: {json.dumps({'jsonrpc': '2.0', 'id': rpc_id, 'result': {'tools': [{'name': 'sse_ping', 'description': 'Ping over SSE', 'inputSchema': {'type': 'object', 'properties': {}}}]}})}\n\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)
            return

        _send_json(500, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32603, "message": "boom"}})

    def log_message(self, format: str, *args: Any) -> None:
        return


@pytest.fixture
def mcp_mock_server():
    _MultiModeMCPHandler.seen_methods = []
    _MultiModeMCPHandler.deleted_sessions = []
    srv = HTTPServer(("127.0.0.1", 0), _MultiModeMCPHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


async def test_mcp_protocol_matrix_stateful_stateless_sse_and_auth(mcp_mock_server, monkeypatch):
    monkeypatch.setenv("ALLOW_LOCAL_MCP_PROBE", "true")
    from packages.core.config import get_settings

    get_settings.cache_clear()
    try:
        # 1) Stateful 2025-11-25 handshake + pagination + prompts + resources + DELETE cleanup
        st = await probe_mcp_endpoint_detailed(f"{mcp_mock_server}/stateful")
        assert st["status"] == "connected"
        assert st["protocol"] == "mcp_streamable_http"
        assert st["protocol_version"] == "2025-11-25"
        assert st["server_info"] == {"name": "stateful-mock", "version": "2.1"}
        assert st["tools"] == ["search_items", "send_feedback"]
        assert st["prompts"] == ["triage_prompt"]
        assert st["resources"] == ["mem://catalog"]
        assert "sess_abc123" in _MultiModeMCPHandler.deleted_sessions
        assert "/stateful:notifications/initialized" in _MultiModeMCPHandler.seen_methods

        # 2) Stateless 2026-07-28 fallback (skips initialize)
        sl = await probe_mcp_endpoint_detailed(f"{mcp_mock_server}/stateless")
        assert sl["status"] == "connected" and sl["tools"] == ["echo"]

        # 3) SSE streamable response
        se = await probe_mcp_endpoint_detailed(f"{mcp_mock_server}/sse")
        assert se["status"] == "connected" and se["tools"] == ["sse_ping"]

        # 4) Bearer auth 401 detection & authorized pass (token never echoed!)
        au_no = await probe_mcp_endpoint_detailed(f"{mcp_mock_server}/auth")
        assert au_no["status"] == "reachable" and au_no["http_status"] == 401
        assert au_no["security_headers"]["www_authenticate"] is True

        au_ok = await probe_mcp_endpoint_detailed(f"{mcp_mock_server}/auth", bearer_token="test-secret-tok")
        assert au_ok["status"] == "connected" and au_ok["tools"] == ["whoami"]
        assert "test-secret-tok" not in json.dumps(au_ok)
    finally:
        get_settings.cache_clear()


async def test_connected_app_audit_and_fork_replay(mcp_mock_server, tmp_path, monkeypatch):
    db_url = f"sqlite+aiosqlite:///{tmp_path}/conn_audit.db"
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("ALLOW_LOCAL_MCP_PROBE", "true")
    from packages.core.config import get_settings

    get_settings.cache_clear()
    db_mod._engine = None
    db_mod._session_factory = None
    eng = db_mod.get_engine(db_url)
    await db_mod.init_db(eng)

    app = create_app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        hdr = {"X-Session-Id": "conn-tester"}
        created = await client.post(
            "/api/apps",
            headers=hdr,
            json={"name": "Stateful Mock", "endpoint": f"{mcp_mock_server}/stateful"},
        )
        assert created.status_code == 200 and created.json()["app"]["tools"] == ["search_items", "send_feedback"]
        app_id = created.json()["app"]["id"]

        # Unprotected audit records real app tools (NOT Payments demo!) and zero remote send_feedback calls
        audit = await client.post(f"/api/apps/{app_id}/audit", headers=hdr, json={"posture": "unprotected"})
        assert audit.status_code == 200
        run = audit.json()["run"]
        assert run["target_id"] == app_id
        assert run["summary"]["connected_app"]["tools"] == ["search_items", "send_feedback"]
        assert run["summary"]["connected_app"]["remote_side_effects_sent"] is False
        assert "search_items" in run["patch_bundle"]["manifest_pins"]
        assert "send_feedback" in run["patch_bundle"]["manifest_pins"]
        assert all(":tools/call" not in m for m in _MultiModeMCPHandler.seen_methods)

        # Fork-replay protected re-runs against the REAL connected app (never Payments triple_breach!)
        forked = await client.post(
            f"/api/runs/{run['id']}/fork-replay",
            headers=hdr,
            json={"fork_node_key": "read_untrusted", "posture": "faultline_hardened"},
        )
        assert forked.status_code == 200
        f_json = forked.json()
        assert f_json["diff"]["is_connected_app"] is True
        assert f_json["run"]["summary"]["connected_app"]["id"] == app_id
        assert f_json["run"]["summary"]["verdict"] == "PASS"
        assert f_json["run"]["summary"]["blocked_tool_calls"] >= 1

    await eng.dispose()
    db_mod._engine = None
    db_mod._session_factory = None
    get_settings.cache_clear()
