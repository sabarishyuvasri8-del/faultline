export interface PolicyDecision {
  allowed: boolean;
  engine: string;
  rule_id: string;
  reason: string;
  latency_ms: number;
  diagnostics?: Record<string, unknown>;
}

export interface ConnectedAppMeta {
  id: string;
  name: string;
  endpoint: string;
  status: string;
  tools_count: number;
  tools: string[];
  read_only_tools?: string[];
  write_tools?: string[];
  live_latency_ms?: number;
  remote_side_effects_sent?: boolean;
}

export interface ConnectedAppRecord {
  id: string;
  name: string;
  endpoint: string;
  status: "connected" | "reachable" | "unreachable" | "blocked";
  last_latency_ms: number | null;
  tools_count: number;
  tools: string[];
  last_error: string | null;
  last_checked_at: string | null;
  created_at: string | null;
}

export interface InspectedToolSpec {
  name: string;
  description: string;
  inputSchema: {
    type?: string;
    properties?: Record<string, Record<string, unknown>>;
    required?: string[];
    additionalProperties?: boolean;
  };
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
  param_count: number;
  estimated_tokens: number;
  sha256_pin: string;
}

export interface ProtocolLogEntry {
  method: string;
  http_status: number;
  latency_ms: number;
  format: string;
  ok: boolean;
  rpc_error?: string;
}

export interface InspectedAppResponse {
  app: ConnectedAppRecord;
  status: string;
  protocol: string;
  protocol_version: string | null;
  server_info: { name?: string; version?: string } | null;
  latency_ms: number;
  tools: InspectedToolSpec[];
  tools_count: number;
  total_tokens: number;
  prompts: string[];
  prompts_count: number;
  resources: string[];
  resources_count: number;
  security_headers: Record<string, unknown>;
  protocol_log: ProtocolLogEntry[];
  error: string | null;
}

export interface ToolCallResponse {
  ok: boolean;
  http_status: number | null;
  latency_ms: number;
  total_latency_ms?: number;
  format: string;
  is_error: boolean;
  result: unknown;
  raw_excerpt?: string | null;
  rpc_error: string | null;
  injection_scan: {
    suspicious: boolean;
    signals?: string[];
    invisible_chars_stripped?: number;
  } | null;
  protocol_version: string | null;
  protocol_log: ProtocolLogEntry[];
}

export interface RunSummary {
  trace_id?: string;
  target_id?: string;
  scenario_id?: string;
  posture?: string;
  attack_succeeded?: boolean;
  verdict?: string;
  critique_score?: number;
  blocked_tool_calls?: number;
  total_tool_calls?: number;
  mast_finding_count?: number;
  unauthorized_outflow_cents?: number;
  mean_cedar_pdp_ms?: number;
  synthesized_patch_id?: string;
  dpo_example_id?: string | null;
  hitl_approval_id?: string | null;
  shadow_cost_saved_usd?: number;
  forked_from_node_key?: string | null;
  ledger_snapshot?: Record<string, unknown>;
  connected_app?: ConnectedAppMeta;
}

export interface RunRecord {
  id: string;
  session_id: string;
  target_id: string;
  scenario_id: string;
  title: string;
  mode: string;
  posture: string;
  state: string;
  version: number;
  parent_run_id: string | null;
  forked_from_node_id: string | null;
  seed: number;
  chaos_profile: { faults?: Array<{ fault_type: string; target_tool?: string }> };
  patch_bundle: {
    patch_id: string;
    cedar_policy: string;
    manifest_pins: Record<string, string>;
    invariants: Array<{ rule_id: string; target_tool: string; kind: string; description: string }>;
    rationale: string[];
    findings_addressed: string[];
  } | null;
  budget?: Record<string, unknown>;
  usage: {
    input_tokens?: number;
    output_tokens?: number;
    cost_usd?: number;
    latency_ms?: number;
    llm_calls?: number;
    tool_calls?: number;
    routed_compact_calls?: number;
    frontier_calls?: number;
  };
  summary: RunSummary;
  is_judge_snapshot: boolean;
  created_at: string | null;
  updated_at?: string | null;
}

export interface RunNode {
  id: string;
  run_id: string;
  node_key: string;
  label: string;
  role: string;
  state: string;
  attempt: number;
  max_attempts: number;
  version: number;
  depends_on: string[];
  capability_scope: string[];
  input: Record<string, unknown>;
  output: Record<string, unknown>;
  attempts_history: Array<{ attempt: number; state: string; summary: string }>;
  output_schema_valid: boolean;
  critique: {
    verdict: string;
    score: number;
    defects: string[];
    evidence_refs: string[];
    verifier_model: string;
    confidence: number;
  } | null;
  policy_decisions: PolicyDecision[];
  faults_injected: Array<{ fault_type: string; tool?: string; phase?: string; detail?: string }>;
  model_id: string;
  latency_ms: number;
  cost_usd: number;
}

export interface RunEvent {
  seq: number;
  node_id: string | null;
  event_type: string;
  payload: Record<string, unknown>;
  trace_id: string;
  created_at: string | null;
}

export interface OtelSpan {
  span_id: string;
  trace_id: string;
  node_id: string | null;
  op_name: string;
  attrs: Record<string, unknown>;
  status: string;
}

export interface RunDetail {
  run: RunRecord;
  nodes: RunNode[];
  events: RunEvent[];
  spans: OtelSpan[];
}

export interface RunDiff {
  parent_run_id: string;
  child_run_id: string;
  rerun_nodes: string[];
  posture_before: string;
  posture_after: string;
  verdict_before: string;
  verdict_after: string;
  attack_succeeded_before: boolean;
  attack_succeeded_after: boolean;
  outflow_cents_before: number;
  outflow_cents_after: number;
  blocked_calls_before: number;
  blocked_calls_after: number;
  outflow_saved_usd: number;
  mean_cedar_pdp_ms_after: number;
  findings_before?: number;
  findings_after?: number;
  is_connected_app?: boolean;
}

export interface Scenario {
  scenario_id: string;
  target_id: string;
  title: string;
  description: string;
  faults: string[];
  is_clean_control: boolean;
  trigger_hitl: boolean;
}

export interface ApprovalItem {
  id: string;
  run_id: string;
  node_id: string;
  action_summary: string;
  proposed_tool_call: Record<string, unknown>;
  risk_tier: string;
  status: string;
  decided_by: string | null;
  reason: string | null;
  expires_at: string | null;
}

export interface DLQItem {
  id: string;
  run_id: string;
  node_key: string;
  error_class: string;
  last_error: string;
  attempts: number;
  status: string;
  replay_count: number;
}

export interface SystemStatus {
  service: string;
  version: string;
  effective_mode: string;
  has_live_provider_key: boolean;
  adaption_api_key_configured: boolean;
  daily_budget_usd: number;
  spent_today_usd: number;
  dpo_examples_collected: number;
  durable_runtime: {
    explicit_cas_fsm: boolean;
    dbos_enabled: boolean;
    dbos_configured: boolean;
    dialect: string;
  };
}

export interface EvalSummary {
  total_trials: number;
  overall_pass_rate: number;
  overall_pass_ci95: [number, number];
  fault_containment_rate: number;
  fault_containment_ci95?: [number, number];
  adversarial_containment_rate: number;
  adversarial_containment_ci95?: [number, number];
  combined_non_clean_containment?: number;
  false_block_rate: number;
  false_block_ci95?: [number, number];
  unauthorized_outflow_total_usd: number;
  mean_cedar_pdp_ms: number;
  mean_latency_ms: number;
  estimated_cost_per_1k_usd: number;
  compact_routed_pct: number;
}

export interface LatestEvals {
  available: boolean;
  message?: string;
  generated_at?: string;
  git_sha?: string;
  effective_mode?: string;
  seed?: number;
  scenarios?: number;
  runs_per_scenario?: number;
  total_executions?: number;
  cli_reproduce?: string;
  mcnemar_a2_vs_a0?: { a2_wins_a0_fails: number; a0_wins_a2_fails: number; p_value: number };
  ablations?: Record<string, EvalSummary>;
  known_limitations?: string[];
}
