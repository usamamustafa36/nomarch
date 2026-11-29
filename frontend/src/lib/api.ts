export const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
export const DEFAULT_ORG_ID = process.env.NEXT_PUBLIC_ORG_ID || "org-demo";

/**
 * Org id for client components.
 *
 * SECURITY (Brief Part II §8): this previously read a client-writable `org_id`
 * cookie, so a user could retarget requests at another tenant by editing it.
 * The cookie is now httpOnly and is NOT authority. The server derives tenant
 * scope from the verified session; this value is a display fallback only and
 * must never be used to select data server-side.
 */
export function clientOrgId(): string {
  return DEFAULT_ORG_ID;
}

const isServer = typeof window === "undefined";

// Server components call the backend directly with the API key; the browser
// goes through /api/backend, which injects the key server-side so it never
// reaches the client bundle.
function baseUrl(): string {
  return isServer ? `${API_URL}/v1` : "/api/backend";
}

function authHeaders(): Record<string, string> {
  if (isServer && process.env.BACKEND_API_KEY) {
    return { "X-Api-Key": process.env.BACKEND_API_KEY };
  }
  return {};
}

export async function api<T>(path: string, options?: RequestInit): Promise<T> {
  // Accept both "/v1/orgs/..." (legacy call sites) and "/orgs/..."
  const cleanPath = path.startsWith("/v1/") ? path.slice(3) : path;
  const res = await fetch(`${baseUrl()}${cleanPath}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...authHeaders(),
      ...options?.headers,
    },
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`API error: ${res.status} ${path}`);
  }
  return res.json();
}

export interface StandardBreakdown {
  standard: string;
  compliant: number;
  non_compliant: number;
  partial: number;
}

export interface Dashboard {
  org_id: string;
  agent_count: number;
  agents_online: number;
  total_runs: number;
  compliant_runs: number;
  non_compliant_runs: number;
  latest_states: number;
  latest_compliant: number;
  compliance_score: number;
  by_standard?: StandardBreakdown[];
  repairs_needing_review?: number;
}

export interface Enrollment {
  org_id: string;
  org_name: string;
  api_url: string;
  gateway_url: string;
  gateway_api_key: string;
  enrollment_token: string;
}

export interface Policy {
  id: string;
  name: string;
  description: string;
  standard: string;
  control_ids: string[];
  version: string;
}

export interface Agent {
  id: string;
  hostname: string;
  os_version: string;
  os_build?: string;
  version?: string;
  status: string;
  ip_address?: string | null;
  last_seen_at: string | null;
}

export interface CustomPolicy {
  id: string;
  name: string;
  description: string;
  standard: string;
  control_ids: string[];
  criteria: Record<string, unknown>;
  version: string;
  custom: boolean;
}

export interface CustomStandard {
  id: string;
  name: string;
  description: string;
  based_on: string | null;
  policy_count: number;
  created_at: string;
  policies?: CustomPolicy[];
}

export interface ExecutionResult {
  command_id?: string;
  exit_code: number;
  stdout?: string;
  stderr?: string;
  duration_ms?: number;
  elevated?: boolean;
}

export interface Run {
  id: string;
  agent_id: string;
  agent_hostname?: string;
  agent_ip?: string | null;
  policy_id: string;
  policy_version?: string;
  status: string;
  findings: Finding[];
  execution_results?: ExecutionResult[];
  error_message?: string;
  started_at: string;
}

export interface Finding {
  id?: string;
  status: string;
  title: string;
  description: string;
  expected?: string;
  actual?: string;
  severity: string;
  remediation_actions?: RemediationAction[];
  analyzed_by?: string;
  analysis_model?: string;
  run_id?: string;
  agent_id?: string;
  agent_hostname?: string;
  agent_ip?: string | null;
  policy_id?: string;
}

export interface ComplianceRow {
  agent_id: string;
  agent_hostname: string;
  agent_ip?: string | null;
  agent_status: string;
  policy_id: string;
  status: string;
  title: string;
  description: string;
  severity: string;
  expected?: string | null;
  actual?: string | null;
  finding_id?: string;
  remediation_actions?: RemediationAction[];
  run_id: string;
  checked_at: string;
}

export interface ComplianceCycle {
  t: string;
  total: number;
  compliant: number;
  partial: number;
  non_compliant: number;
  error: number;
}

export interface RemediationAction {
  id: string;
  title: string;
  description: string;
  template_id?: string;
  requires_approval: boolean;
}

export interface RemediationJob {
  id: string;
  agent_id: string;
  finding_id: string;
  action_id: string;
  run_id?: string | null;
  policy_id?: string | null;
  action_title?: string | null;
  template_id?: string | null;
  shell: string;
  status: string;
  approved_by?: string | null;
  exit_code?: number | null;
  output?: string | null;
  error_message?: string | null;
  created_at: string;
  started_at?: string | null;
  completed_at?: string | null;
}

export interface RepairAttempt {
  id: string;
  policy_id: string;
  policy_name: string;
  run_id?: string | null;
  attempt_no: number;
  status: "repaired" | "failed" | "needs_review" | string;
  detail?: string | null;
  new_version?: string | null;
  created_at: string;
}

export interface OrgSummary {
  id: string;
  name: string;
  enrollment_token: string;
  api_key: string;
  gateway_url: string;
  gemini_key_set: boolean;
  auto_repair_enabled: boolean;
  agent_count: number;
  user_count: number;
  created_at: string;
}

export interface AuditEvent {
  id: string;
  org_id?: string | null;
  actor: string;
  action: string;
  detail: Record<string, unknown>;
  created_at: string;
}
