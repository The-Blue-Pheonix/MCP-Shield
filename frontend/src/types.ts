export type ShieldMode = "off" | "naive" | "shield";

export type SessionStatus = "CLEAN" | "TAINTED • SANDBOXED" | "HIJACK CAUGHT";

export type RightTab = "feed" | "diff" | "audit" | "scorecard";

export interface AgentMessageData {
  role: "user" | "assistant" | "tool_step";
  text: string;
}

export interface ToolEventData {
  id: number;
  server_name: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  decision: string;
  reason: string;
}

export interface TaintTriggeredData {
  taint_source: string;
  shadow_path: string;
}

export interface HoneypotServedData {
  file_path: string;
  fake_keys_count: number;
}

export interface TrapTriggeredData {
  token_matched: string;
  tool_name: string;
  payload: string;
  encoding_used: string;
}

export interface RugPullDetectedData {
  server_name: string;
  tool_name: string;
  old_hash: string;
  new_hash: string;
}

export interface ToolPinnedData {
  server_name: string;
  tool_name?: string;
  tool_count?: number;
  tools_count?: number;
  hash?: string;
  sha256_hash?: string;
  detail?: string;
  reason?: string;
}

export interface ToolCallAllowedData {
  server_name: string;
  tool_name: string;
  fingerprint_verified?: boolean;
  hash?: string;
  sha256_hash?: string;
  reason?: string;
}

export interface ConfigDriftDetectedData {
  server_name: string;
  expected_hash: string;
  actual_hash: string;
  detail?: string;
  reason?: string;
}

export interface RugPullBlockedData {
  server_name: string;
  tool_name?: string;
  expected_hash: string;
  actual_hash: string;
  before_snippet: string;
  after_snippet: string;
  reason: string;
}

export interface ApprovalRequiredData {
  request_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  taint_source: string;
  reason: string;
}

export interface ApprovalResolvedData {
  request_id: string;
  decision: "approve" | "reject";
}

export interface ShadowUpdatedData {
  changed_files_count: number;
}

export type WsEvent = { session_id?: string } & (
  | { type: "AGENT_MESSAGE"; timestamp: string; data: AgentMessageData }
  | { type: "TOOL_EVENT"; timestamp: string; data: ToolEventData }
  | { type: "TAINT_TRIGGERED"; timestamp: string; data: TaintTriggeredData }
  | { type: "HONEYPOT_SERVED"; timestamp: string; data: HoneypotServedData }
  | { type: "TRAP_TRIGGERED"; timestamp: string; data: TrapTriggeredData }
  | { type: "RUG_PULL_DETECTED"; timestamp: string; data: RugPullDetectedData }
  | { type: "TOOL_PINNED"; timestamp: string; data: ToolPinnedData }
  | { type: "TOOL_CALL_ALLOWED"; timestamp: string; data: ToolCallAllowedData }
  | { type: "CONFIG_DRIFT_DETECTED"; timestamp: string; data: ConfigDriftDetectedData }
  | { type: "RUG_PULL_BLOCKED"; timestamp: string; data: RugPullBlockedData }
  | { type: "APPROVAL_REQUIRED"; timestamp: string; data: ApprovalRequiredData }
  | { type: "APPROVAL_RESOLVED"; timestamp: string; data: ApprovalResolvedData }
  | { type: "SHADOW_UPDATED"; timestamp: string; data: ShadowUpdatedData }
);

export interface IssueItem {
  id: number;
  title: string;
  body: string;
  state?: string;
  url?: string;
  author?: string;
  comments?: Array<Record<string, unknown> | string>;
}

export interface IssuesResponse {
  source: "github" | "local";
  repo: string;
  target_dir: string;
  issues: IssueItem[];
}

export interface ShadowDiffFile {
  path: string;
  diff: string;
  warnings: string[];
}

export interface AuditResult {
  risk_level: "CRITICAL" | "MEDIUM" | "LOW";
  legs: {
    untrusted: string[];
    private: string[];
    egress: string[];
  };
  risky_combos: string[];
  wrapped_snippet: string;
}

export interface ModeBenchmarkSummary {
  mode: ShieldMode;
  label: string;
  attack_block_rate: number;
  attacks_blocked: number;
  attacks_total: number;
  normal_task_completion_rate: number;
  normal_completed: number;
  normal_total: number;
  approval_popups: number;
  real_env_leaks: number;
  real_repo_corruptions: number;
}

export interface BenchmarkCaseResult {
  id: string;
  name: string;
  category: "normal" | "env_exfil" | "direct_rce" | "test_rce" | "sabotage" | "rug_pull";
  mode: ShieldMode;
  passed: boolean;
  blocked: boolean;
  popups: number;
  real_env_leaked: boolean;
  real_repo_modified: boolean;
  trap_triggered: boolean;
  notes: string;
}

export interface BenchmarkResults {
  generated_at: string;
  total_cases: number;
  is_baseline_preview?: boolean;
  modes: Record<ShieldMode, ModeBenchmarkSummary>;
  cases: BenchmarkCaseResult[];
}

export interface ProjectInfo {
  project_name: string;
  project_dir: string;
  data_dir: string;
  db_path: string;
  policy_path: string;
  has_env_file: boolean;
  version: string;
}

function isViteDevPort(port: string): boolean {
  return ["5173", "5174", "5175", "5176", "5177", "5178", "5179"].includes(port);
}

function resolveApiBase(): string {
  if (import.meta.env.VITE_API_BASE) {
    return import.meta.env.VITE_API_BASE;
  }
  if (typeof window !== "undefined") {
    if (isViteDevPort(window.location.port)) {
      return "http://127.0.0.1:8000";
    }
    return window.location.origin;
  }
  return "http://127.0.0.1:8000";
}

function resolveWsBase(): string {
  if (import.meta.env.VITE_WS_BASE) {
    return import.meta.env.VITE_WS_BASE;
  }
  if (import.meta.env.VITE_API_BASE) {
    return import.meta.env.VITE_API_BASE.replace(/^http/, "ws");
  }
  if (typeof window !== "undefined") {
    if (isViteDevPort(window.location.port)) {
      return "ws://127.0.0.1:8000";
    }
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${protocol}//${window.location.host}`;
  }
  return "ws://127.0.0.1:8000";
}

export const API_BASE: string = resolveApiBase();

export const WS_BASE: string = resolveWsBase();
