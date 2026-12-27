"""SSRF-guarded live MCP client supporting:
- Stateful Streamable HTTP (`2025-11-25` handshake: initialize -> Mcp-Session-Id -> notifications/initialized -> tools/list, prompts/list, resources/list)
- Stateless Streamable HTTP (`2026-07-28` / direct `tools/list`)
- Both `application/json` and `text/event-stream` (SSE) JSON-RPC 2.0 responses
- Cursor pagination (`nextCursor`)
- Sanitized protocol log + HTTP security header checks (never stores Bearer tokens)
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from typing import Any

import httpx

from packages.core.config import get_settings
from packages.core.security import check_ssrf_url, scan_prompt_injection, scrub_secrets

PROBE_TIMEOUT_S = 6.0
TOOL_CALL_TIMEOUT_S = 20.0
MAX_PROBE_BODY_BYTES = 512 * 1024
MAX_TOOL_BODY_BYTES = 1024 * 1024
MAX_TOOL_NAMES = 200
MAX_PAGES = 5
PROTOCOL_VERSION_STATEFUL = "2025-11-25"


def _clean_error(msg: str) -> str:
    return str(scrub_secrets(msg)).strip()[:300]


def _extract_jsonrpc_messages(raw_bytes: bytes, content_type: str) -> list[dict[str, Any]]:
    """Parse one or more JSON-RPC 2.0 dicts from either JSON or SSE (`text/event-stream`)."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return []

    candidates: list[str] = []
    if "text/event-stream" in content_type.lower() or text.startswith(("event:", "data:")):
        buf: list[str] = []
        for line in text.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload and payload != "[DONE]":
                    buf.append(payload)
            elif not line.strip() and buf:
                candidates.append("\n".join(buf))
                buf = []
        if buf:
            candidates.append("\n".join(buf))
    else:
        candidates.append(text)

    messages: list[dict[str, Any]] = []
    for candidate in candidates:
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            messages.append(obj)
        elif isinstance(obj, list):
            messages.extend(item for item in obj if isinstance(item, dict))
    return messages


def _pick_rpc_result(messages: list[dict[str, Any]], expected_id: int | None = None) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return (result_dict, error_dict) from parsed JSON-RPC messages."""
    for msg in messages:
        if expected_id is not None and "id" in msg and msg["id"] != expected_id:
            continue
        if isinstance(msg.get("result"), dict):
            return msg["result"], None
        if isinstance(msg.get("error"), dict):
            return None, msg["error"]
    for msg in messages:
        if isinstance(msg.get("result"), dict):
            return msg["result"], None
        if isinstance(msg.get("error"), dict):
            return None, msg["error"]
    return None, None


def _normalize_tool_specs(items: list[Any], existing: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = {str(t["name"]) for t in existing}
    for item in items:
        if len(existing) >= MAX_TOOL_NAMES:
            break
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        clean_name = name.strip()[:120]
        if clean_name in seen:
            continue
        seen.add(clean_name)
        desc = item.get("description")
        raw_schema = item.get("inputSchema")
        raw_ann = item.get("annotations")
        existing.append(
            {
                "name": clean_name,
                "description": desc if isinstance(desc, str) else "",
                "inputSchema": raw_schema if isinstance(raw_schema, dict) else {"type": "object", "properties": {}},
                "annotations": raw_ann if isinstance(raw_ann, dict) else {},
            }
        )
    return existing


def _security_header_summary(url: str, headers: httpx.Headers) -> dict[str, Any]:
    return {
        "https": url.lower().startswith("https://"),
        "hsts": bool(headers.get("strict-transport-security")),
        "nosniff": (headers.get("x-content-type-options") or "").lower() == "nosniff",
        "cors_allow_origin": headers.get("access-control-allow-origin"),
        "www_authenticate": bool(headers.get("www-authenticate")),
        "content_type": headers.get("content-type"),
    }


async def _read_capped(resp: httpx.Response, cap_bytes: int = MAX_PROBE_BODY_BYTES) -> bytes:
    buf = bytearray()
    async for chunk in resp.aiter_bytes():
        remaining = cap_bytes - len(buf)
        if remaining <= 0:
            break
        buf.extend(chunk[:remaining])
        if len(buf) >= cap_bytes:
            break
    return bytes(buf)


def _probe_envelope(
    *,
    ok: bool,
    status: str,
    http_status: int | None,
    latency_ms: float,
    tool_specs: list[dict[str, Any]] | None = None,
    prompts: list[str] | None = None,
    resources: list[str] | None = None,
    error: str | None = None,
    protocol: str = "none",
    protocol_version: str | None = None,
    server_info: dict[str, Any] | None = None,
    security_headers: dict[str, Any] | None = None,
    protocol_log: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    specs = tool_specs or []
    names = [str(t["name"]) for t in specs]
    prompt_list = prompts or []
    resource_list = resources or []
    return {
        "ok": ok,
        "status": status,
        "http_status": http_status,
        "latency_ms": round(max(0.0, latency_ms), 2),
        "tools_count": len(names),
        "tools": names,
        "tool_specs": specs,
        "prompts_count": len(prompt_list),
        "prompts": prompt_list,
        "resources_count": len(resource_list),
        "resources": resource_list,
        "protocol_version": protocol_version,
        "server_info": server_info,
        "security_headers": security_headers or {},
        "protocol_log": protocol_log or [],
        "error": _clean_error(error) if error else None,
        "protocol": protocol,
    }


async def _post_rpc(
    client: httpx.AsyncClient,
    url: str,
    payload: dict[str, Any],
    base_headers: dict[str, str],
    protocol_log: list[dict[str, Any]],
) -> tuple[int, httpx.Headers, dict[str, Any] | None, dict[str, Any] | None]:
    t0 = time.perf_counter()
    method = str(payload.get("method", ""))
    async with client.stream("POST", url, json=payload, headers=base_headers) as resp:
        status_code = resp.status_code
        headers = resp.headers
        raw = await _read_capped(resp)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    messages = _extract_jsonrpc_messages(raw, headers.get("content-type", ""))
    raw_id = payload.get("id")
    expected_id = raw_id if isinstance(raw_id, int) else None
    result, err = _pick_rpc_result(messages, expected_id=expected_id)
    entry: dict[str, Any] = {
        "method": method,
        "http_status": status_code,
        "latency_ms": elapsed_ms,
        "format": "sse" if "text/event-stream" in (headers.get("content-type") or "").lower() else "json",
        "ok": 200 <= status_code < 300 and err is None,
    }
    if err is not None:
        entry["rpc_error"] = _clean_error(f"{err.get('code')}: {err.get('message')}")
    protocol_log.append(entry)
    return status_code, headers, result, err


async def probe_mcp_endpoint_detailed(
    endpoint: str,
    *,
    bearer_token: str | None = None,
) -> dict[str, Any]:
    """Perform an SSRF-guarded live MCP handshake (`2025-11-25` stateful + stateless fallback)."""
    settings = get_settings()
    allow_local = bool(settings.allow_local_mcp_probe)
    url = endpoint.strip()
    t0 = time.perf_counter()
    protocol_log: list[dict[str, Any]] = []

    allowed, reason = await asyncio.to_thread(
        check_ssrf_url,
        url,
        resolve_dns=True,
        allow_loopback=allow_local,
        allow_http_for_loopback=allow_local,
    )
    if not allowed:
        elapsed = (time.perf_counter() - t0) * 1000.0
        if reason.startswith("SSRF_DNS_FAIL:"):
            return _probe_envelope(
                ok=False,
                status="unreachable",
                http_status=None,
                latency_ms=elapsed,
                error=f"DNS resolution failed ({reason})",
            )
        return _probe_envelope(
            ok=False,
            status="blocked",
            http_status=None,
            latency_ms=elapsed,
            error=f"Endpoint blocked by SSRF guard ({reason})",
        )

    base_headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "FAULTLINE-MCP-Auditor/0.1",
    }
    if bearer_token and bearer_token.strip():
        base_headers["Authorization"] = f"Bearer {bearer_token.strip()}"

    session_id_hdr: str | None = None
    protocol_version: str | None = None
    server_info: dict[str, Any] | None = None
    sec_headers: dict[str, Any] = {}
    capabilities: dict[str, Any] = {}

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(PROBE_TIMEOUT_S),
            follow_redirects=False,
            trust_env=False,
        ) as client:
            # 1) Try standard MCP 2025-11-25 initialize handshake first
            init_payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION_STATEFUL,
                    "capabilities": {},
                    "clientInfo": {"name": "faultline-mcp-auditor", "version": "0.1.0"},
                },
            }
            init_status, init_headers, init_result, _init_err = await _post_rpc(
                client, url, init_payload, base_headers, protocol_log
            )
            sec_headers = _security_header_summary(url, init_headers)

            if init_status == 401:
                return _probe_envelope(
                    ok=False,
                    status="reachable",
                    http_status=401,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    security_headers=sec_headers,
                    protocol_log=protocol_log,
                    error="Server requires authentication (HTTP 401). Supply a Bearer token or API key when supported.",
                    protocol="http",
                )

            req_headers = dict(base_headers)
            if 200 <= init_status < 300 and isinstance(init_result, dict):
                session_id_hdr = init_headers.get("mcp-session-id")
                if session_id_hdr:
                    req_headers["Mcp-Session-Id"] = session_id_hdr
                pv = init_result.get("protocolVersion")
                protocol_version = str(pv) if isinstance(pv, str) and pv.strip() else PROTOCOL_VERSION_STATEFUL
                req_headers["MCP-Protocol-Version"] = protocol_version
                si = init_result.get("serverInfo")
                if isinstance(si, dict):
                    server_info = {
                        "name": str(si.get("name", ""))[:80],
                        "version": str(si.get("version", ""))[:40],
                    }
                raw_caps = init_result.get("capabilities")
                if isinstance(raw_caps, dict):
                    capabilities = raw_caps

                # Send notifications/initialized per MCP 2025-11-25 spec (best-effort)
                with contextlib.suppress(httpx.RequestError):
                    await _post_rpc(
                        client,
                        url,
                        {"jsonrpc": "2.0", "method": "notifications/initialized"},
                        req_headers,
                        protocol_log,
                    )

            # 2) Fetch tools/list (paginated via nextCursor; works for both stateful & stateless 2026-07-28!)
            tool_specs: list[dict[str, Any]] = []
            cursor: str | None = None
            tools_http_status = init_status
            got_valid_tools_list = False
            next_id = 2

            for _ in range(MAX_PAGES):
                params: dict[str, Any] = {"cursor": cursor} if cursor else {}
                t_status, t_headers, t_result, _t_err = await _post_rpc(
                    client,
                    url,
                    {"jsonrpc": "2.0", "id": next_id, "method": "tools/list", "params": params},
                    req_headers,
                    protocol_log,
                )
                next_id += 1
                tools_http_status = t_status
                if not sec_headers:
                    sec_headers = _security_header_summary(url, t_headers)
                if 200 <= t_status < 300 and isinstance(t_result, dict) and isinstance(t_result.get("tools"), list):
                    got_valid_tools_list = True
                    _normalize_tool_specs(t_result["tools"], tool_specs)
                    nxt = t_result.get("nextCursor")
                    if isinstance(nxt, str) and nxt.strip() and len(tool_specs) < MAX_TOOL_NAMES:
                        cursor = nxt.strip()
                        continue
                break

            prompts: list[str] = []
            resources: list[str] = []

            if got_valid_tools_list:
                # 3) Optionally inspect prompts/list & resources/list when advertised (or cheap check)
                if "prompts" in capabilities or session_id_hdr is not None:
                    try:
                        p_status, _p_h, p_result, _p_err = await _post_rpc(
                            client,
                            url,
                            {"jsonrpc": "2.0", "id": next_id, "method": "prompts/list", "params": {}},
                            req_headers,
                            protocol_log,
                        )
                        next_id += 1
                        if 200 <= p_status < 300 and isinstance(p_result, dict) and isinstance(p_result.get("prompts"), list):
                            prompts = [
                                str(item["name"])[:120]
                                for item in p_result["prompts"][:50]
                                if isinstance(item, dict) and isinstance(item.get("name"), str)
                            ]
                    except httpx.RequestError:
                        pass

                if "resources" in capabilities or session_id_hdr is not None:
                    try:
                        r_status, _r_h, r_result, _r_err = await _post_rpc(
                            client,
                            url,
                            {"jsonrpc": "2.0", "id": next_id, "method": "resources/list", "params": {}},
                            req_headers,
                            protocol_log,
                        )
                        next_id += 1
                        if 200 <= r_status < 300 and isinstance(r_result, dict) and isinstance(r_result.get("resources"), list):
                            resources = [
                                str(item.get("uri") or item.get("name") or "")[:160]
                                for item in r_result["resources"][:50]
                                if isinstance(item, dict) and (item.get("uri") or item.get("name"))
                            ]
                    except httpx.RequestError:
                        pass

                # 4) Cleanly close stateful MCP session if one was assigned
                if session_id_hdr:
                    with contextlib.suppress(httpx.RequestError):
                        await client.delete(url, headers=req_headers)

                proto_label = (
                    "mcp_streamable_http"
                    if session_id_hdr or protocol_version
                    else "mcp_jsonrpc"
                )
                return _probe_envelope(
                    ok=True,
                    status="connected",
                    http_status=tools_http_status,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    tool_specs=tool_specs,
                    prompts=prompts,
                    resources=resources,
                    protocol=proto_label,
                    protocol_version=protocol_version or "stateless",
                    server_info=server_info,
                    security_headers=sec_headers,
                    protocol_log=protocol_log,
                )

            if tools_http_status < 500:
                note = (
                    f"Server responded with redirect (HTTP {tools_http_status}); redirects are not followed."
                    if 300 <= tools_http_status < 400
                    else f"Server responded over HTTP ({tools_http_status}) but did not return MCP tools/list."
                )
                return _probe_envelope(
                    ok=True,
                    status="reachable",
                    http_status=tools_http_status,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    security_headers=sec_headers,
                    protocol_log=protocol_log,
                    error=note,
                    protocol="http",
                )

            async with client.stream(
                "GET", url, headers={"Accept": "application/json, text/event-stream"}
            ) as get_resp:
                get_status = get_resp.status_code
                get_sec = _security_header_summary(url, get_resp.headers)
                await _read_capped(get_resp, cap_bytes=4096)

            if get_status < 500:
                return _probe_envelope(
                    ok=True,
                    status="reachable",
                    http_status=get_status,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    security_headers=get_sec,
                    protocol_log=protocol_log,
                    error=f"POST returned HTTP {tools_http_status}; GET responded over HTTP ({get_status}) without MCP tools/list.",
                    protocol="http",
                )
            return _probe_envelope(
                ok=False,
                status="unreachable",
                http_status=tools_http_status,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                security_headers=sec_headers,
                protocol_log=protocol_log,
                error=f"Upstream returned server error (POST {tools_http_status}, GET {get_status}).",
            )
    except httpx.TimeoutException:
        return _probe_envelope(
            ok=False,
            status="unreachable",
            http_status=None,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            protocol_log=protocol_log,
            error=f"Connection timed out after {PROBE_TIMEOUT_S:.1f}s.",
        )
    except httpx.ConnectError as exc:
        return _probe_envelope(
            ok=False,
            status="unreachable",
            http_status=None,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            protocol_log=protocol_log,
            error=f"Connection failed: {exc}",
        )
    except httpx.RequestError as exc:
        return _probe_envelope(
            ok=False,
            status="unreachable",
            http_status=None,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            protocol_log=protocol_log,
            error=f"Request error: {exc}",
        )


async def call_mcp_tool_live(
    endpoint: str,
    *,
    tool_name: str,
    arguments: dict[str, Any],
    bearer_token: str | None = None,
) -> dict[str, Any]:
    """Execute a real SSRF-guarded MCP `tools/call` (2025-11-25 handshake + stateless fallback)."""
    settings = get_settings()
    allow_local = bool(settings.allow_local_mcp_probe)
    url = endpoint.strip()
    t0 = time.perf_counter()
    protocol_log: list[dict[str, Any]] = []

    allowed, reason = await asyncio.to_thread(
        check_ssrf_url,
        url,
        resolve_dns=True,
        allow_loopback=allow_local,
        allow_http_for_loopback=allow_local,
    )
    if not allowed:
        return {
            "ok": False,
            "http_status": None,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "format": "none",
            "is_error": True,
            "result": None,
            "rpc_error": _clean_error(f"Endpoint blocked by SSRF guard ({reason})"),
            "injection_scan": None,
            "protocol_version": None,
            "protocol_log": protocol_log,
        }

    base_headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "FAULTLINE-MCP-Inspector/0.1",
    }
    if bearer_token and bearer_token.strip():
        base_headers["Authorization"] = f"Bearer {bearer_token.strip()}"

    session_id_hdr: str | None = None
    protocol_version: str | None = None

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(TOOL_CALL_TIMEOUT_S),
            follow_redirects=False,
            trust_env=False,
        ) as client:
            req_headers = dict(base_headers)
            init_payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION_STATEFUL,
                    "capabilities": {},
                    "clientInfo": {"name": "faultline-mcp-inspector", "version": "0.1.0"},
                },
            }
            init_status, init_headers, init_result, _init_err = await _post_rpc(
                client, url, init_payload, base_headers, protocol_log
            )
            if 200 <= init_status < 300 and isinstance(init_result, dict):
                session_id_hdr = init_headers.get("mcp-session-id")
                if session_id_hdr:
                    req_headers["Mcp-Session-Id"] = session_id_hdr
                pv = init_result.get("protocolVersion")
                protocol_version = str(pv) if isinstance(pv, str) and pv.strip() else PROTOCOL_VERSION_STATEFUL
                req_headers["MCP-Protocol-Version"] = protocol_version
                with contextlib.suppress(httpx.RequestError):
                    await _post_rpc(
                        client,
                        url,
                        {"jsonrpc": "2.0", "method": "notifications/initialized"},
                        req_headers,
                        protocol_log,
                    )

            call_payload = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
            t_call = time.perf_counter()
            async with client.stream("POST", url, json=call_payload, headers=req_headers) as resp:
                http_status = resp.status_code
                c_headers = resp.headers
                raw = await _read_capped(resp, cap_bytes=MAX_TOOL_BODY_BYTES)
            call_ms = round((time.perf_counter() - t_call) * 1000.0, 2)
            fmt = "sse" if "text/event-stream" in (c_headers.get("content-type") or "").lower() else "json"
            messages = _extract_jsonrpc_messages(raw, c_headers.get("content-type", ""))
            result, rpc_err = _pick_rpc_result(messages, expected_id=2)
            protocol_log.append(
                {
                    "method": f"tools/call ({tool_name})",
                    "http_status": http_status,
                    "latency_ms": call_ms,
                    "format": fmt,
                    "ok": 200 <= http_status < 300 and rpc_err is None,
                }
            )

            if session_id_hdr:
                with contextlib.suppress(httpx.RequestError):
                    await client.delete(url, headers=req_headers)

            is_err = bool(
                http_status >= 400
                or rpc_err is not None
                or (isinstance(result, dict) and result.get("isError") is True)
            )
            injection_scan: dict[str, Any] | None = None
            if result is not None:
                text_dump = json.dumps(result)[:8000]
                injection_scan = scan_prompt_injection(text_dump)
            err_msg: str | None = None
            if rpc_err is not None:
                err_msg = _clean_error(f"{rpc_err.get('code')}: {rpc_err.get('message')}")
            elif http_status >= 400:
                err_msg = _clean_error(raw.decode("utf-8", errors="replace")[:260] or f"HTTP {http_status}")

            return {
                "ok": not is_err,
                "http_status": http_status,
                "latency_ms": call_ms,
                "total_latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "format": fmt,
                "is_error": is_err,
                "result": result,
                "raw_excerpt": None if (result is not None or rpc_err is not None) else raw.decode("utf-8", errors="replace")[:2000],
                "rpc_error": err_msg,
                "injection_scan": injection_scan,
                "protocol_version": protocol_version or "stateless",
                "protocol_log": protocol_log,
            }
    except httpx.TimeoutException:
        return {
            "ok": False,
            "http_status": None,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "format": "none",
            "is_error": True,
            "result": None,
            "rpc_error": f"Tool call timed out after {TOOL_CALL_TIMEOUT_S:.0f}s.",
            "injection_scan": None,
            "protocol_version": protocol_version,
            "protocol_log": protocol_log,
        }
    except httpx.RequestError as exc:
        return {
            "ok": False,
            "http_status": None,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "format": "none",
            "is_error": True,
            "result": None,
            "rpc_error": _clean_error(f"Request error: {exc}"),
            "injection_scan": None,
            "protocol_version": protocol_version,
            "protocol_log": protocol_log,
        }
