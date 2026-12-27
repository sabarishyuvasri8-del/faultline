// Vercel Serverless Function: SSRF-guarded live MCP probe & tools/call proxy.
// Stateless — stores zero user data on any server.

function isBlockedHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "metadata.google.internal" ||
    h === "169.254.169.254" ||
    h === "0.0.0.0" ||
    h === "::" ||
    h === "::1" ||
    h.startsWith("127.") ||
    h.startsWith("10.") ||
    h.startsWith("192.168.") ||
    h.startsWith("169.254.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(h) ||
    h.startsWith("::ffff:") ||
    h.startsWith("fc") ||
    h.startsWith("fd") ||
    h.startsWith("fe80:")
  ) {
    return true;
  }
  return false;
}

function parseRpcMessages(text, contentType) {
  const trimmed = (text || "").trim();
  if (!trimmed) return [];
  const candidates = [];
  if ((contentType || "").toLowerCase().includes("text/event-stream") || trimmed.startsWith("event:") || trimmed.startsWith("data:")) {
    let buf = [];
    for (const line of trimmed.split(/\r?\n/)) {
      if (line.startsWith("data:")) {
        const p = line.slice(5).trim();
        if (p && p !== "[DONE]") buf.push(p);
      } else if (!line.trim() && buf.length) {
        candidates.push(buf.join("\n"));
        buf = [];
      }
    }
    if (buf.length) candidates.push(buf.join("\n"));
  } else {
    candidates.push(trimmed);
  }
  const out = [];
  for (const c of candidates) {
    try {
      const obj = JSON.parse(c);
      if (obj && typeof obj === "object") out.push(obj);
    } catch {
      /* ignore non-JSON chunks */
    }
  }
  return out;
}

function pickResult(messages, expectedId) {
  for (const m of messages) {
    if (expectedId != null && "id" in m && m.id !== expectedId) continue;
    if (m.result && typeof m.result === "object") return { result: m.result, error: null };
    if (m.error && typeof m.error === "object") return { result: null, error: m.error };
  }
  for (const m of messages) {
    if (m.result && typeof m.result === "object") return { result: m.result, error: null };
    if (m.error && typeof m.error === "object") return { result: null, error: m.error };
  }
  return { result: null, error: null };
}

async function postRpc(url, payload, headers, log) {
  const t0 = Date.now();
  const resp = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    redirect: "manual",
    signal: AbortSignal.timeout(8000),
  });
  const text = await resp.text();
  const ct = resp.headers.get("content-type") || "";
  const msgs = parseRpcMessages(text, ct);
  const { result, error } = pickResult(msgs, payload.id);
  log.push({
    method: payload.method,
    http_status: resp.status,
    latency_ms: Date.now() - t0,
    format: ct.toLowerCase().includes("text/event-stream") ? "sse" : "json",
    ok: resp.ok && !error,
  });
  return { resp, result, error, text, ct };
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.status(405).json({ error: "Method not allowed" });
    return;
  }

  let body = req.body;
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch {
      res.status(400).json({ error: "Invalid JSON body" });
      return;
    }
  }
  const action = String(req.query.action || body?.action || "probe");
  const endpoint = String(body?.endpoint || "").trim();
  if (!endpoint) {
    res.status(400).json({ error: "endpoint is required" });
    return;
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(endpoint);
  } catch {
    res.status(200).json({
      ok: false,
      status: "blocked",
      http_status: null,
      latency_ms: 0,
      tools_count: 0,
      tools: [],
      error: "Invalid URL format.",
      protocol: "none",
    });
    return;
  }

  if (parsedUrl.protocol !== "https:" || isBlockedHost(parsedUrl.hostname)) {
    res.status(200).json({
      ok: false,
      status: "blocked",
      http_status: null,
      latency_ms: 0,
      tools_count: 0,
      tools: [],
      error: "Endpoint blocked by safety guard (use a public https:// URL).",
      protocol: "none",
    });
    return;
  }

  const t0 = Date.now();
  const baseHeaders = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "User-Agent": "FAULTLINE-MCP-Probe/0.1",
  };
  const log = [];

  try {
    const init = await postRpc(
      endpoint,
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "faultline-mcp-inspector", version: "0.1.0" },
        },
      },
      baseHeaders,
      log
    );

    const reqHeaders = { ...baseHeaders };
    let protocolVersion = "stateless";
    let serverInfo = null;
    if (init.resp.ok && init.result) {
      const sid = init.resp.headers.get("mcp-session-id");
      if (sid) reqHeaders["Mcp-Session-Id"] = sid;
      protocolVersion = init.result.protocolVersion || "2025-11-25";
      reqHeaders["MCP-Protocol-Version"] = protocolVersion;
      if (init.result.serverInfo) {
        serverInfo = {
          name: String(init.result.serverInfo.name || ""),
          version: String(init.result.serverInfo.version || ""),
        };
      }
      try {
        await postRpc(endpoint, { jsonrpc: "2.0", method: "notifications/initialized" }, reqHeaders, log);
      } catch {
        /* best-effort */
      }
    }

    if (action === "call") {
      const toolName = String(body?.tool_name || "").trim();
      const args = body?.arguments && typeof body.arguments === "object" ? body.arguments : {};
      const callRes = await postRpc(
        endpoint,
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: toolName, arguments: args } },
        reqHeaders,
        log
      );
      const isErr = Boolean(!callRes.resp.ok || callRes.error || callRes.result?.isError);
      res.status(200).json({
        ok: !isErr,
        http_status: callRes.resp.status,
        latency_ms: Date.now() - t0,
        format: callRes.ct.toLowerCase().includes("text/event-stream") ? "sse" : "json",
        is_error: isErr,
        result: callRes.result,
        rpc_error: callRes.error ? `${callRes.error.code}: ${callRes.error.message}` : null,
        injection_scan: null,
        protocol_version: protocolVersion,
        protocol_log: log,
      });
      return;
    }

    const toolsRes = await postRpc(
      endpoint,
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      reqHeaders,
      log
    );
    const rawTools = Array.isArray(toolsRes.result?.tools) ? toolsRes.result.tools : null;
    if (toolsRes.resp.ok && rawTools) {
      const names = rawTools.map((t) => String(t.name || "")).filter(Boolean);
      res.status(200).json({
        ok: true,
        status: "connected",
        http_status: toolsRes.resp.status,
        latency_ms: Date.now() - t0,
        tools_count: names.length,
        tools: names,
        tool_specs: rawTools,
        protocol_version: protocolVersion,
        server_info: serverInfo,
        security_headers: {
          https: true,
          hsts: Boolean(toolsRes.resp.headers.get("strict-transport-security")),
          nosniff: (toolsRes.resp.headers.get("x-content-type-options") || "").toLowerCase() === "nosniff",
          cors_allow_origin: toolsRes.resp.headers.get("access-control-allow-origin"),
        },
        protocol_log: log,
        error: null,
        protocol: serverInfo ? "mcp_streamable_http" : "mcp_jsonrpc",
      });
      return;
    }

    res.status(200).json({
      ok: toolsRes.resp.status < 500,
      status: toolsRes.resp.status < 500 ? "reachable" : "unreachable",
      http_status: toolsRes.resp.status,
      latency_ms: Date.now() - t0,
      tools_count: 0,
      tools: [],
      protocol_log: log,
      error: `Server responded with HTTP ${toolsRes.resp.status} without an MCP tool list.`,
      protocol: "http",
    });
  } catch (err) {
    res.status(200).json({
      ok: false,
      status: "unreachable",
      http_status: null,
      latency_ms: Date.now() - t0,
      tools_count: 0,
      tools: [],
      protocol_log: log,
      error: err instanceof Error ? err.message : "Could not reach MCP server.",
      protocol: "none",
    });
  }
}
