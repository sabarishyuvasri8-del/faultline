import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  BarChart3,
  Box,
  ChevronRight,
  Copy,
  FileText,
  Info,
  Loader2,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  Zap,
} from "lucide-react";
import { api } from "../lib/api";
import type {
  ConnectedAppRecord,
  InspectedAppResponse,
  InspectedToolSpec,
  ToolCallResponse,
} from "../lib/types";

type SidebarSection = "tools" | "prompts" | "resources" | "info" | "audit";
type ParamMode = "form" | "json";
type ToolSubTab = "params" | "response";

function formatTokenCount(n: number): string {
  if (n >= 1000) return `~${(n / 1000).toFixed(1).replace(/\.0$/, "")}k`;
  return `~${n}`;
}

function tokenTier(total: number): { label: string; bg: string; fg: string; border: string } {
  if (total < 4000) {
    return {
      label: "LOW",
      bg: "var(--ok-soft)",
      fg: "var(--ok)",
      border: "var(--ok-border)",
    };
  }
  if (total < 12000) {
    return {
      label: "MED",
      bg: "var(--warn-soft)",
      fg: "var(--warn)",
      border: "var(--warn-border)",
    };
  }
  return {
    label: "HIGH",
    bg: "var(--danger-soft)",
    fg: "var(--danger)",
    border: "var(--danger-border)",
  };
}

function schemaTypeLabel(prop: Record<string, unknown>): string {
  if (Array.isArray(prop.anyOf)) {
    const parts = prop.anyOf
      .map((item) =>
        item && typeof item === "object" ? String((item as Record<string, unknown>).type ?? "any") : "any"
      )
      .filter((v, i, arr) => arr.indexOf(v) === i);
    return parts.join(" | ") || "any";
  }
  if (Array.isArray(prop.type)) return prop.type.join(" | ");
  if (typeof prop.type === "string") return prop.type;
  if (Array.isArray(prop.enum)) return "enum";
  return "any";
}

function isObjectLike(prop: Record<string, unknown>): boolean {
  const t = schemaTypeLabel(prop);
  return t.includes("object") || t.includes("array");
}

function isBoolLike(prop: Record<string, unknown>): boolean {
  return schemaTypeLabel(prop) === "boolean";
}

function isNumberLike(prop: Record<string, unknown>): boolean {
  const t = schemaTypeLabel(prop);
  return t === "integer" || t === "number" || t === "integer | null" || t === "number | null";
}

function buildInitialValues(tool: InspectedToolSpec): Record<string, string> {
  const props = tool.inputSchema?.properties ?? {};
  const vals: Record<string, string> = {};
  for (const [key, raw] of Object.entries(props)) {
    const p = raw ?? {};
    if ("default" in p && p.default !== undefined) {
      vals[key] =
        typeof p.default === "string" ? p.default : JSON.stringify(p.default, null, isObjectLike(p) ? 2 : 0);
    } else if (isObjectLike(p)) {
      vals[key] = "null";
    } else {
      vals[key] = "";
    }
  }
  return vals;
}

function buildExampleValues(tool: InspectedToolSpec): Record<string, string> {
  const props = tool.inputSchema?.properties ?? {};
  const vals: Record<string, string> = {};
  for (const [key, raw] of Object.entries(props)) {
    const p = raw ?? {};
    const lower = key.toLowerCase();
    if ("default" in p && p.default !== undefined && p.default !== null) {
      vals[key] = typeof p.default === "string" ? p.default : JSON.stringify(p.default);
    } else if (Array.isArray(p.enum) && p.enum.length > 0) {
      vals[key] = String(p.enum[0]);
    } else if (lower.includes("query_string") || lower === "query") {
      vals[key] = "{ target(ensemblId: \"ENSG00000169083\") { approvedSymbol } }";
    } else if (lower.includes("flyfrom")) {
      vals[key] = "PRG";
    } else if (lower.includes("flyto")) {
      vals[key] = "BCN";
    } else if (lower.includes("date")) {
      vals[key] = "15/01/2027";
    } else if (isNumberLike(p)) {
      vals[key] = "1";
    } else if (isBoolLike(p)) {
      vals[key] = "false";
    } else if (isObjectLike(p)) {
      vals[key] = lower.includes("variable") ? "{}" : "null";
    } else {
      vals[key] = `example_${key}`;
    }
  }
  return vals;
}

function parseFormArgs(
  tool: InspectedToolSpec,
  rawValues: Record<string, string>
): { args: Record<string, unknown>; parseError: string | null } {
  const props = tool.inputSchema?.properties ?? {};
  const required = new Set(tool.inputSchema?.required ?? []);
  const out: Record<string, unknown> = {};
  for (const [key, rawProp] of Object.entries(props)) {
    const p = rawProp ?? {};
    const txt = (rawValues[key] ?? "").trim();
    if (!txt) {
      if (required.has(key)) out[key] = "";
      continue;
    }
    if (txt === "null" && !required.has(key)) {
      continue;
    }
    if (isObjectLike(p)) {
      try {
        const parsed: unknown = JSON.parse(txt);
        if (parsed !== null) out[key] = parsed;
      } catch {
        return { args: out, parseError: `Parameter '${key}' must be valid JSON.` };
      }
    } else if (isBoolLike(p)) {
      out[key] = txt === "true";
    } else if (isNumberLike(p)) {
      const n = Number(txt);
      if (Number.isNaN(n)) return { args: out, parseError: `Parameter '${key}' must be a valid number.` };
      out[key] = n;
    } else {
      out[key] = txt;
    }
  }
  return { args: out, parseError: null };
}

export function McpBreakdownWorkbench({
  app,
  auditPanel,
  onAppUpdated,
}: {
  app: ConnectedAppRecord;
  auditPanel: ReactNode;
  onAppUpdated?: (updated: ConnectedAppRecord) => void;
}) {
  const [section, setSection] = useState<SidebarSection>("tools");
  const [inspected, setInspected] = useState<InspectedAppResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [filterText, setFilterText] = useState("");
  const [selectedToolName, setSelectedToolName] = useState<string | null>(null);
  const [subTab, setSubTab] = useState<ToolSubTab>("params");
  const [paramMode, setParamMode] = useState<ParamMode>("form");
  const [formValues, setFormValues] = useState<Record<string, string>>({});
  const [jsonText, setJsonText] = useState("{}");
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState("");
  const [lastResponse, setLastResponse] = useState<ToolCallResponse | null>(null);
  const [copied, setCopied] = useState(false);

  const loadInspect = useCallback(
    async (signal?: { cancelled: boolean }) => {
      setLoading(true);
      setLoadError("");
      try {
        const data = await api.inspectApp(app.id);
        if (signal?.cancelled) return;
        setInspected(data);
        onAppUpdated?.(data.app);
        setSelectedToolName((prev) =>
          prev && data.tools.some((t) => t.name === prev) ? prev : (data.tools[0]?.name ?? null)
        );
      } catch (err) {
        if (signal?.cancelled) return;
        setLoadError(err instanceof Error ? err.message : "Could not inspect MCP server.");
      } finally {
        if (!signal?.cancelled) setLoading(false);
      }
    },
    [app.id, onAppUpdated]
  );

  useEffect(() => {
    const flag = { cancelled: false };
    setInspected(null);
    setLastResponse(null);
    setRunError("");
    setSection("tools");
    setSubTab("params");
    void loadInspect(flag);
    return () => {
      flag.cancelled = true;
    };
  }, [loadInspect]);

  const tools = useMemo(() => inspected?.tools ?? [], [inspected]);
  const filteredTools = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return tools;
    return tools.filter(
      (t) => t.name.toLowerCase().includes(q) || t.description.toLowerCase().includes(q)
    );
  }, [tools, filterText]);

  const activeTool = useMemo(
    () => tools.find((t) => t.name === selectedToolName) ?? tools[0] ?? null,
    [tools, selectedToolName]
  );

  useEffect(() => {
    if (!activeTool) return;
    const init = buildInitialValues(activeTool);
    setFormValues(init);
    const { args } = parseFormArgs(activeTool, init);
    setJsonText(JSON.stringify(args, null, 2));
    setRunError("");
    setLastResponse(null);
    setSubTab("params");
  }, [activeTool?.name]); // eslint-disable-line react-hooks/exhaustive-deps

  const missingRequired = useMemo(() => {
    if (!activeTool) return [] as string[];
    const req = activeTool.inputSchema?.required ?? [];
    if (paramMode === "json") {
      try {
        const parsed = JSON.parse(jsonText || "{}") as Record<string, unknown>;
        return req.filter((k) => parsed[k] === undefined || parsed[k] === null || String(parsed[k]).trim() === "");
      } catch {
        return req;
      }
    }
    return req.filter((k) => !(formValues[k] ?? "").trim());
  }, [activeTool, formValues, jsonText, paramMode]);

  const handleFieldChange = (key: string, value: string) => {
    const next = { ...formValues, [key]: value };
    setFormValues(next);
    if (activeTool) {
      const { args } = parseFormArgs(activeTool, next);
      setJsonText(JSON.stringify(args, null, 2));
    }
  };

  const handleFillExample = () => {
    if (!activeTool) return;
    const ex = buildExampleValues(activeTool);
    setFormValues(ex);
    const { args } = parseFormArgs(activeTool, ex);
    setJsonText(JSON.stringify(args, null, 2));
    setRunError("");
  };

  const executeTool = useCallback(async () => {
    if (!activeTool || running) return;
    setRunError("");
    let argsToSend: Record<string, unknown> = {};
    if (paramMode === "json") {
      try {
        const parsed: unknown = JSON.parse(jsonText || "{}");
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          setRunError("JSON arguments must be an object.");
          return;
        }
        argsToSend = parsed as Record<string, unknown>;
      } catch {
        setRunError("Invalid JSON payload. Fix syntax before running.");
        return;
      }
    } else {
      const { args, parseError } = parseFormArgs(activeTool, formValues);
      if (parseError) {
        setRunError(parseError);
        return;
      }
      argsToSend = args;
    }

    setRunning(true);
    setSubTab("response");
    try {
      const res = await api.callAppTool(app.id, activeTool.name, argsToSend);
      setLastResponse(res);
    } catch (err) {
      setRunError(err instanceof Error ? err.message : "Tool call failed.");
    } finally {
      setRunning(false);
    }
  }, [activeTool, app.id, formValues, jsonText, paramMode, running]);

  const tier = tokenTier(inspected?.total_tokens ?? 0);
  const propsEntries = Object.entries(activeTool?.inputSchema?.properties ?? {});
  const requiredSet = new Set(activeTool?.inputSchema?.required ?? []);

  const navItems: Array<{ id: SidebarSection; label: string; icon: typeof Wrench; count?: number }> = [
    { id: "tools", label: "Tools", icon: Wrench, count: inspected?.tools_count ?? app.tools_count },
    { id: "prompts", label: "Prompts", icon: FileText, count: inspected?.prompts_count ?? 0 },
    { id: "resources", label: "Resources", icon: Box, count: inspected?.resources_count ?? 0 },
    { id: "info", label: "Server Info", icon: Info },
    { id: "audit", label: "Safety Audit", icon: ShieldCheck },
  ];

  const handleCopyJson = async () => {
    if (!lastResponse) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(lastResponse.result ?? lastResponse, null, 2));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      /* ignore */
    }
  };

  return (
    <div
      className="grid gap-5 lg:h-full lg:min-h-0 lg:grid-cols-[292px_minmax(0,1fr)]"
      onKeyDown={(e) => {
        if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && section === "tools" && activeTool) {
          e.preventDefault();
          void executeTool();
        }
      }}
    >
      {/* Left Rail: Navigation Card + Tools List Card (matches sample layout) */}
      <aside className="flex min-h-0 flex-col gap-4 lg:h-full">
        {/* Top Nav Card */}
        <nav aria-label="MCP server sections" className="apple-card shrink-0 p-2">
          <div className="space-y-0.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSection(item.id)}
                  className="flex w-full items-center justify-between gap-2 rounded-[4px] px-3 py-2.5 text-left text-[14px] font-medium transition-colors"
                  style={{
                    background: active ? "var(--text)" : "transparent",
                    color: active ? "var(--bg)" : "var(--text)",
                  }}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4 shrink-0" strokeWidth={1.7} />
                    {item.label}
                  </span>
                  {item.count !== undefined && (
                    <span
                      className="rounded-[4px] px-2 py-0.5 font-mono-tab text-[12px] font-medium"
                      style={{
                        background: active ? "rgba(128,128,128,0.22)" : "var(--surface-subtle)",
                        color: active ? "var(--bg)" : "var(--text-secondary)",
                      }}
                    >
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </nav>

        {/* Filter + Token Cost + Tool Cards */}
        {section === "tools" && (
          <div className="apple-card flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="shrink-0 space-y-3 border-b p-3.5" style={{ borderColor: "var(--border)" }}>
              <div className="relative">
                <Search
                  aria-hidden="true"
                  className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2"
                  style={{ color: "var(--text-muted)" }}
                  strokeWidth={1.7}
                />
                <input
                  type="search"
                  value={filterText}
                  onChange={(e) => setFilterText(e.target.value)}
                  placeholder="Filter tools..."
                  aria-label="Filter tools"
                  className="apple-select w-full pl-9 pr-3 text-[13px]"
                />
              </div>

              <div className="flex items-center justify-between gap-2 text-[12px]">
                <div className="flex min-w-0 items-center gap-1.5" style={{ color: "var(--text-secondary)" }}>
                  <BarChart3 className="h-3.5 w-3.5 shrink-0" strokeWidth={1.7} />
                  <span className="truncate">Tokens per AI call:</span>
                  <span className="font-mono-tab font-semibold" style={{ color: "var(--ok)" }}>
                    {(inspected?.total_tokens ?? 0).toLocaleString()}
                  </span>
                  <span
                    className="rounded-[3px] border px-1.5 py-0.5 font-mono-tab text-[10px] font-semibold"
                    style={{ background: tier.bg, color: tier.fg, borderColor: tier.border }}
                  >
                    {tier.label}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setSection("audit")}
                  className="shrink-0 text-[12px] font-medium hover:underline"
                  style={{ color: "var(--accent)" }}
                >
                  Full report →
                </button>
              </div>
            </div>

            <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain">
              {loading ? (
                <div className="flex items-center gap-2 p-4 text-[13px]" style={{ color: "var(--text-secondary)" }}>
                  <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.7} />
                  Discovering tools...
                </div>
              ) : filteredTools.length === 0 ? (
                <div className="p-4 text-[13px]" style={{ color: "var(--text-muted)" }}>
                  {tools.length === 0 ? "No tools returned by this server." : "No tools match your filter."}
                </div>
              ) : (
                filteredTools.map((tool) => {
                  const selected = activeTool?.name === tool.name;
                  return (
                    <button
                      key={tool.name}
                      type="button"
                      onClick={() => {
                        setSelectedToolName(tool.name);
                        setSection("tools");
                      }}
                      className="flex w-full items-center gap-3 border-b px-3.5 py-3 text-left transition-colors last:border-b-0"
                      style={{
                        borderColor: "var(--border)",
                        background: selected ? "var(--accent-soft)" : "transparent",
                        boxShadow: selected ? "inset 3px 0 0 var(--accent)" : undefined,
                      }}
                    >
                      <span
                        className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[6px] border"
                        style={{
                          background: selected ? "var(--surface)" : "var(--surface-subtle)",
                          borderColor: selected ? "var(--accent)" : "var(--border)",
                          color: selected ? "var(--accent)" : "var(--text-secondary)",
                        }}
                      >
                        <Zap className="h-3.5 w-3.5" strokeWidth={1.8} />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div
                          className="truncate font-mono-tab text-[13px] font-semibold"
                          style={{ color: "var(--text)" }}
                          title={tool.name}
                        >
                          {tool.name}
                        </div>
                        <div className="mt-1 flex items-center gap-2 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          <span>
                            {tool.param_count} {tool.param_count === 1 ? "param" : "params"}
                          </span>
                          <span
                            className="rounded-[3px] border px-1.5 py-0.5 font-mono-tab text-[10px]"
                            style={{
                              background: "var(--surface-subtle)",
                              borderColor: "var(--border)",
                              color: "var(--text-secondary)",
                            }}
                          >
                            {formatTokenCount(tool.estimated_tokens)} tokens
                          </span>
                        </div>
                      </div>
                      <ChevronRight
                        className="h-4 w-4 shrink-0"
                        style={{ color: selected ? "var(--accent)" : "var(--text-muted)" }}
                        strokeWidth={1.7}
                      />
                    </button>
                  );
                })
              )}
            </div>
          </div>
        )}
      </aside>

      {/* Right Workspace Panel */}
      <div className="min-h-0 min-w-0 lg:h-full lg:overflow-y-auto lg:overscroll-contain lg:pr-1 lg:pb-6">
        {section === "audit" ? (
          <div className="space-y-5">{auditPanel}</div>
        ) : loading ? (
          <div className="apple-card flex min-h-[340px] flex-col items-center justify-center gap-3 p-10 text-center">
            <Loader2 className="h-6 w-6 animate-spin" style={{ color: "var(--accent)" }} strokeWidth={1.8} />
            <div className="text-[15px] font-medium" style={{ color: "var(--text)" }}>
              Connecting to {app.name}
            </div>
            <div className="font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
              {app.endpoint}
            </div>
          </div>
        ) : loadError ? (
          <div className="apple-card space-y-4 p-8">
            <div className="flex items-center gap-2.5 text-[15px] font-semibold" style={{ color: "var(--danger)" }}>
              <ShieldAlert className="h-5 w-5" strokeWidth={1.7} />
              Could not inspect MCP server
            </div>
            <p className="text-[14px]" style={{ color: "var(--text-secondary)" }}>
              {loadError}
            </p>
            <button type="button" onClick={() => void loadInspect()} className="apple-btn-secondary">
              <RefreshCw className="h-4 w-4" strokeWidth={1.6} />
              Retry connection
            </button>
          </div>
        ) : section === "prompts" ? (
          <div className="apple-card p-6 sm:p-8">
            <h2 className="font-display text-[20px] font-semibold" style={{ color: "var(--text)" }}>
              Prompts ({inspected?.prompts_count ?? 0})
            </h2>
            {(inspected?.prompts ?? []).length === 0 ? (
              <p className="mt-3 text-[14px]" style={{ color: "var(--text-secondary)" }}>
                This server does not expose any MCP prompt templates.
              </p>
            ) : (
              <ul className="mt-4 space-y-2">
                {inspected!.prompts.map((p) => (
                  <li
                    key={p}
                    className="rounded-[4px] border px-4 py-3 font-mono-tab text-[13px]"
                    style={{ background: "var(--surface-subtle)", borderColor: "var(--border)", color: "var(--text)" }}
                  >
                    {p}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ) : section === "resources" ? (
          <div className="apple-card p-6 sm:p-8">
            <h2 className="font-display text-[20px] font-semibold" style={{ color: "var(--text)" }}>
              Resources ({inspected?.resources_count ?? 0})
            </h2>
            {(inspected?.resources ?? []).length === 0 ? (
              <p className="mt-3 text-[14px]" style={{ color: "var(--text-secondary)" }}>
                This server does not expose any MCP resources.
              </p>
            ) : (
              <ul className="mt-4 space-y-2">
                {inspected!.resources.map((r) => (
                  <li
                    key={r}
                    className="rounded-[4px] border px-4 py-3 font-mono-tab text-[13px]"
                    style={{ background: "var(--surface-subtle)", borderColor: "var(--border)", color: "var(--text)" }}
                  >
                    {r}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ) : section === "info" ? (
          <div className="apple-card space-y-6 p-6 sm:p-8">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="font-display text-[20px] font-semibold" style={{ color: "var(--text)" }}>
                  {inspected?.server_info?.name || app.name}
                </h2>
                <p className="mt-1 font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
                  {app.endpoint}
                </p>
              </div>
              <button type="button" onClick={() => void loadInspect()} className="apple-btn-secondary">
                <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.6} />
                Refresh
              </button>
            </div>

            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <div className="apple-card-soft p-4">
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Protocol</div>
                <div className="mt-1 font-mono-tab text-[14px] font-semibold" style={{ color: "var(--text)" }}>
                  {inspected?.protocol_version || "stateless"}
                </div>
              </div>
              <div className="apple-card-soft p-4">
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Transport</div>
                <div className="mt-1 font-mono-tab text-[14px] font-semibold" style={{ color: "var(--text)" }}>
                  {inspected?.protocol || "mcp"}
                </div>
              </div>
              <div className="apple-card-soft p-4">
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Handshake latency</div>
                <div className="mt-1 font-mono-tab text-[14px] font-semibold" style={{ color: "var(--text)" }}>
                  {Math.round(inspected?.latency_ms ?? 0)} ms
                </div>
              </div>
              <div className="apple-card-soft p-4">
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>HTTPS / HSTS</div>
                <div className="mt-1 font-mono-tab text-[14px] font-semibold" style={{ color: "var(--ok)" }}>
                  {inspected?.security_headers?.https ? "Yes" : "No"} /{" "}
                  {inspected?.security_headers?.hsts ? "Yes" : "No"}
                </div>
              </div>
            </div>

            <div>
              <h3 className="mb-2.5 text-[13px] font-semibold" style={{ color: "var(--text)" }}>
                Protocol handshake log
              </h3>
              <div className="overflow-hidden rounded-[4px] border" style={{ borderColor: "var(--border)" }}>
                {(inspected?.protocol_log ?? []).map((entry, idx) => (
                  <div
                    key={`${entry.method}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5 font-mono-tab text-[12px] last:border-b-0"
                    style={{ borderColor: "var(--border)", background: "var(--surface-subtle)" }}
                  >
                    <span className="font-medium" style={{ color: "var(--text)" }}>
                      {entry.method}
                    </span>
                    <div className="flex items-center gap-3" style={{ color: "var(--text-secondary)" }}>
                      <span>HTTP {entry.http_status}</span>
                      <span>{entry.format.toUpperCase()}</span>
                      <span>{entry.latency_ms.toFixed(0)} ms</span>
                      <span style={{ color: entry.ok ? "var(--ok)" : "var(--warn)" }}>
                        {entry.ok ? "OK" : "Fallback"}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="mb-2.5 text-[13px] font-semibold" style={{ color: "var(--text)" }}>
                SHA-256 tool manifest pins
              </h3>
              <div className="space-y-2">
                {tools.map((t) => (
                  <div
                    key={t.name}
                    className="flex flex-col gap-1 rounded-[4px] border px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between"
                    style={{ borderColor: "var(--border)", background: "var(--surface-subtle)" }}
                  >
                    <span className="font-mono-tab text-[12px] font-medium" style={{ color: "var(--text)" }}>
                      {t.name}
                    </span>
                    <span className="truncate font-mono-tab text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {t.sha256_pin}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : !activeTool ? (
          <div className="apple-card p-8 text-[14px]" style={{ color: "var(--text-secondary)" }}>
            Select a tool from the left list to inspect parameters and run it live.
          </div>
        ) : (
          /* Main Tool Inspector Card — mirrors sample screenshot layout */
          <div className="apple-card overflow-hidden">
            {/* Tool Header Bar */}
            <div
              className="flex flex-wrap items-center justify-between gap-4 border-b px-6 py-5"
              style={{ borderColor: "var(--border)" }}
            >
              <div className="flex min-w-0 flex-1 items-center gap-3.5">
                <span
                  className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[6px] border"
                  style={{
                    background: "var(--ok-soft)",
                    borderColor: "var(--ok-border)",
                    color: "var(--ok)",
                  }}
                >
                  <Zap className="h-5 w-5" strokeWidth={1.8} />
                </span>
                <div className="min-w-0">
                  <h2
                    className="truncate font-mono-tab text-[18px] font-semibold"
                    style={{ color: "var(--text)" }}
                  >
                    {activeTool.name}
                  </h2>
                  <p
                    className="mt-0.5 line-clamp-1 text-[13px]"
                    style={{ color: "var(--text-secondary)" }}
                    title={activeTool.description}
                  >
                    {activeTool.description || "No description provided by server."}
                  </p>
                </div>
              </div>

              <button
                type="button"
                disabled={running}
                onClick={() => void executeTool()}
                className="apple-btn-primary h-10 px-5 text-[14px]"
              >
                {running ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.8} />
                    Running...
                  </>
                ) : (
                  <>
                    <Play className="h-3.5 w-3.5" strokeWidth={2} />
                    Run Tool
                  </>
                )}
              </button>
            </div>

            {/* Parameters / Response Underline Tabs */}
            <div
              className="flex items-center gap-6 border-b px-6"
              style={{ borderColor: "var(--border)" }}
            >
              <button
                type="button"
                onClick={() => setSubTab("params")}
                className="relative py-3.5 text-[14px] font-medium transition-colors"
                style={{ color: subTab === "params" ? "var(--text)" : "var(--text-secondary)" }}
              >
                Parameters{" "}
                <span className="font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
                  ({activeTool.param_count})
                </span>
                {subTab === "params" && (
                  <span
                    className="absolute inset-x-0 bottom-0 h-[2px]"
                    style={{ background: "var(--accent)" }}
                  />
                )}
              </button>
              <button
                type="button"
                onClick={() => setSubTab("response")}
                className="relative py-3.5 text-[14px] font-medium transition-colors"
                style={{ color: subTab === "response" ? "var(--text)" : "var(--text-secondary)" }}
              >
                Response
                {lastResponse && (
                  <span
                    className="ml-2 inline-block h-2 w-2 rounded-full"
                    style={{ background: lastResponse.is_error ? "var(--danger)" : "var(--ok)" }}
                  />
                )}
                {subTab === "response" && (
                  <span
                    className="absolute inset-x-0 bottom-0 h-[2px]"
                    style={{ background: "var(--accent)" }}
                  />
                )}
              </button>
            </div>

            {subTab === "params" ? (
              <div className="space-y-5 p-6">
                {/* Form | JSON switcher + Fill example + shortcut */}
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div
                    className="inline-flex rounded-[4px] border p-0.5"
                    style={{ background: "var(--surface-subtle)", borderColor: "var(--border)" }}
                  >
                    {(["form", "json"] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setParamMode(m)}
                        className="rounded-[3px] px-3.5 py-1.5 text-[12px] font-semibold transition-colors"
                        style={{
                          background: paramMode === m ? "var(--text)" : "transparent",
                          color: paramMode === m ? "var(--bg)" : "var(--text-secondary)",
                        }}
                      >
                        {m === "form" ? "Form" : "JSON"}
                      </button>
                    ))}
                  </div>

                  <div className="flex items-center gap-4 text-[12px]">
                    <button
                      type="button"
                      onClick={handleFillExample}
                      className="font-medium hover:underline"
                      style={{ color: "var(--accent)" }}
                    >
                      Fill example
                    </button>
                    <span className="font-mono-tab hidden sm:inline" style={{ color: "var(--text-muted)" }}>
                      Ctrl/⌘ + Enter to run
                    </span>
                  </div>
                </div>

                {/* Required parameter banner */}
                {missingRequired.length > 0 && (
                  <div
                    className="flex flex-wrap items-center justify-between gap-3 rounded-[4px] border px-4 py-3 text-[13px]"
                    style={{
                      background: "var(--warn-soft)",
                      borderColor: "var(--warn-border)",
                      color: "var(--warn)",
                    }}
                  >
                    <span>
                      Fill in the required parameter{missingRequired.length > 1 ? "s" : ""}:{" "}
                      <strong className="font-mono-tab">{missingRequired.join(", ")}</strong>.
                    </span>
                    <button
                      type="button"
                      onClick={() => void executeTool()}
                      className="font-medium underline"
                      style={{ color: "var(--warn)" }}
                    >
                      Run anyway
                    </button>
                  </div>
                )}

                {runError && (
                  <div
                    role="alert"
                    className="rounded-[4px] border px-4 py-3 text-[13px]"
                    style={{
                      background: "var(--danger-soft)",
                      borderColor: "var(--danger-border)",
                      color: "var(--danger)",
                    }}
                  >
                    {runError}
                  </div>
                )}

                {paramMode === "json" ? (
                  <textarea
                    value={jsonText}
                    onChange={(e) => setJsonText(e.target.value)}
                    spellCheck={false}
                    rows={12}
                    aria-label="JSON tool arguments"
                    className="w-full rounded-[4px] border p-4 font-mono-tab text-[13px] leading-relaxed"
                    style={{
                      background: "var(--code-bg)",
                      borderColor: "var(--border-strong)",
                      color: "var(--code-ink)",
                    }}
                  />
                ) : propsEntries.length === 0 ? (
                  <p className="py-4 text-[14px]" style={{ color: "var(--text-secondary)" }}>
                    This tool takes no parameters. Click <strong>Run Tool</strong> to invoke it live.
                  </p>
                ) : (
                  <div className="space-y-6">
                    {propsEntries.map(([key, rawProp]) => {
                      const prop = rawProp ?? {};
                      const isReq = requiredSet.has(key);
                      const typeLabel = schemaTypeLabel(prop);
                      const val = formValues[key] ?? "";
                      const isMissing = isReq && !val.trim();
                      const inputId = `param-${activeTool.name}-${key}`;
                      const desc = typeof prop.description === "string" ? prop.description : "";

                      return (
                        <div key={key} className="space-y-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <label
                              htmlFor={inputId}
                              className="font-mono-tab text-[14px] font-semibold"
                              style={{ color: "var(--text)" }}
                            >
                              {key}
                            </label>
                            <span
                              className="rounded-[3px] px-2 py-0.5 text-[10px] font-semibold"
                              style={
                                isReq
                                  ? {
                                      background: "var(--danger)",
                                      color: "#ffffff",
                                    }
                                  : {
                                      background: "var(--surface-subtle)",
                                      border: "1px solid var(--border)",
                                      color: "var(--text-secondary)",
                                    }
                              }
                            >
                              {isReq ? "REQUIRED" : "Optional"}
                            </span>
                            <span
                              className="rounded-[3px] border px-2 py-0.5 font-mono-tab text-[11px]"
                              style={{
                                background: "var(--accent-soft)",
                                borderColor: "var(--border)",
                                color: "var(--accent)",
                              }}
                            >
                              {typeLabel}
                            </span>
                          </div>

                          {desc && (
                            <p className="text-[13px] leading-snug" style={{ color: "var(--text-secondary)" }}>
                              {desc}
                            </p>
                          )}

                          {isObjectLike(prop) ? (
                            <textarea
                              id={inputId}
                              rows={5}
                              value={val}
                              onChange={(e) => handleFieldChange(key, e.target.value)}
                              placeholder={`Enter ${key} JSON...`}
                              spellCheck={false}
                              className="w-full rounded-[4px] border p-3.5 font-mono-tab text-[13px] leading-relaxed"
                              style={{
                                background: "var(--surface-subtle)",
                                borderColor: isMissing ? "var(--danger)" : "var(--border-strong)",
                                color: "var(--text)",
                              }}
                            />
                          ) : isBoolLike(prop) ? (
                            <select
                              id={inputId}
                              value={val || "false"}
                              onChange={(e) => handleFieldChange(key, e.target.value)}
                              className="apple-select w-full max-w-[220px]"
                            >
                              <option value="false">false</option>
                              <option value="true">true</option>
                            </select>
                          ) : Array.isArray(prop.enum) ? (
                            <select
                              id={inputId}
                              value={val}
                              onChange={(e) => handleFieldChange(key, e.target.value)}
                              className="apple-select w-full max-w-[280px]"
                            >
                              <option value="">Select {key}...</option>
                              {prop.enum.map((opt) => (
                                <option key={String(opt)} value={String(opt)}>
                                  {String(opt)}
                                </option>
                              ))}
                            </select>
                          ) : (
                            <input
                              id={inputId}
                              type={isNumberLike(prop) ? "number" : "text"}
                              value={val}
                              onChange={(e) => handleFieldChange(key, e.target.value)}
                              placeholder={`Enter ${key}...`}
                              spellCheck={false}
                              className="apple-select h-11 w-full px-3.5 text-[13px]"
                              style={{
                                background: "var(--surface-subtle)",
                                borderColor: isMissing ? "var(--danger)" : "var(--border-strong)",
                              }}
                            />
                          )}

                          {"default" in prop && (
                            <div className="font-mono-tab text-[11px]" style={{ color: "var(--text-muted)" }}>
                              default {JSON.stringify(prop.default)}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ) : (
              /* Response Tab */
              <div className="space-y-4 p-6">
                {running ? (
                  <div className="flex items-center gap-2.5 py-8 text-[14px]" style={{ color: "var(--text-secondary)" }}>
                    <Loader2 className="h-4 w-4 animate-spin" style={{ color: "var(--accent)" }} />
                    Calling <strong className="font-mono-tab">{activeTool.name}</strong> on {app.endpoint}...
                  </div>
                ) : runError ? (
                  <div
                    role="alert"
                    className="rounded-[4px] border px-4 py-3 text-[13px]"
                    style={{
                      background: "var(--danger-soft)",
                      borderColor: "var(--danger-border)",
                      color: "var(--danger)",
                    }}
                  >
                    {runError}
                  </div>
                ) : !lastResponse ? (
                  <div className="py-10 text-center text-[14px]" style={{ color: "var(--text-secondary)" }}>
                    Click <strong>Run Tool</strong> to execute this MCP tool live and inspect its response here.
                  </div>
                ) : (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2 font-mono-tab text-[12px]">
                        <span
                          className="rounded-[3px] border px-2 py-0.5 font-semibold"
                          style={
                            lastResponse.is_error
                              ? {
                                  background: "var(--danger-soft)",
                                  borderColor: "var(--danger-border)",
                                  color: "var(--danger)",
                                }
                              : {
                                  background: "var(--ok-soft)",
                                  borderColor: "var(--ok-border)",
                                  color: "var(--ok)",
                                }
                          }
                        >
                          {lastResponse.is_error ? "Error" : "Success"}
                        </span>
                        {lastResponse.http_status !== null && (
                          <span style={{ color: "var(--text-secondary)" }}>HTTP {lastResponse.http_status}</span>
                        )}
                        <span style={{ color: "var(--text-secondary)" }}>{Math.round(lastResponse.latency_ms)} ms</span>
                        <span style={{ color: "var(--text-muted)" }}>{lastResponse.format.toUpperCase()}</span>
                        {lastResponse.injection_scan && (
                          <span
                            className="inline-flex items-center gap-1 rounded-[3px] border px-2 py-0.5"
                            style={
                              lastResponse.injection_scan.suspicious
                                ? {
                                    background: "var(--danger-soft)",
                                    borderColor: "var(--danger-border)",
                                    color: "var(--danger)",
                                  }
                                : {
                                    background: "var(--ok-soft)",
                                    borderColor: "var(--ok-border)",
                                    color: "var(--ok)",
                                  }
                            }
                          >
                            {lastResponse.injection_scan.suspicious ? (
                              <ShieldAlert className="h-3 w-3" strokeWidth={1.7} />
                            ) : (
                              <ShieldCheck className="h-3 w-3" strokeWidth={1.7} />
                            )}
                            {lastResponse.injection_scan.suspicious ? "Injection signal detected" : "Prompt-scan clean"}
                          </span>
                        )}
                      </div>

                      <button type="button" onClick={() => void handleCopyJson()} className="apple-btn-secondary h-8 px-3 text-[12px]">
                        <Copy className="h-3.5 w-3.5" strokeWidth={1.6} />
                        {copied ? "Copied" : "Copy JSON"}
                      </button>
                    </div>

                    {lastResponse.rpc_error && (
                      <div
                        className="rounded-[4px] border px-4 py-3 font-mono-tab text-[12px]"
                        style={{
                          background: "var(--danger-soft)",
                          borderColor: "var(--danger-border)",
                          color: "var(--danger)",
                        }}
                      >
                        {lastResponse.rpc_error}
                      </div>
                    )}

                    <pre className="code-block max-h-[480px]">
                      {JSON.stringify(
                        lastResponse.result ?? lastResponse.raw_excerpt ?? lastResponse,
                        null,
                        2
                      )}
                    </pre>
                  </>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
