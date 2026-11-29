import { getLlmHeaders } from "./settings";

const isServer = typeof window === "undefined";

// Server components hit the gateway directly; the browser goes through the
// same-origin /api/gateway proxy so it never needs to reach :8100 itself
// (avoids CORS, LAN-IP, and HTTPS mixed-content problems).
export const GATEWAY_URL =
  process.env.GATEWAY_URL || "http://localhost:8100";
// SECURITY (Brief Part II §6): NEXT_PUBLIC_* is inlined into the browser bundle,
// so the old value shipped a live service credential (defaulting to the
// well-known "dev-gateway-key") to every visitor. Server-side env only; the
// browser reaches the gateway exclusively through the /api/gateway proxy.
export const GATEWAY_API_KEY = process.env.GATEWAY_API_KEY || "";

function gatewayBase(): string {
  return isServer ? GATEWAY_URL : "/api/gateway";
}

export async function gateway<T>(
  path: string,
  options?: RequestInit
): Promise<T> {
  const res = await fetch(`${gatewayBase()}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      // On the server the key is added here; in the browser the proxy injects it.
      ...(isServer ? { "X-Org-Api-Key": GATEWAY_API_KEY } : {}),
      ...getLlmHeaders(),
      ...options?.headers,
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Gateway error ${res.status}: ${text || path}`);
  }
  return res.json();
}

export interface GatewayHealth {
  status: string;
  llm_available: boolean;
  llm_provider?: string;
  llm_model?: string;
  llm_configured?: boolean;
  gemini_available?: boolean;
  gemini_model?: string;
  gemini_configured?: boolean;
  standards?: number;
  policies_loaded: number;
  templates_loaded: number;
  generate_policies: boolean;
}

export interface StandardInfo {
  key: string;
  label: string;
  yaml_value: string;
}

export const FALLBACK_STANDARDS: StandardInfo[] = [
  { key: "ISO27001", label: "ISO/IEC 27001", yaml_value: "ISO27001" },
  { key: "ISO27002", label: "ISO/IEC 27002", yaml_value: "ISO27002" },
  { key: "ISO27005", label: "ISO/IEC 27005", yaml_value: "ISO27005" },
  { key: "ISO27017", label: "ISO/IEC 27017", yaml_value: "ISO27017" },
  { key: "ISO27018", label: "ISO/IEC 27018", yaml_value: "ISO27018" },
  { key: "ISO27035", label: "ISO/IEC 27035", yaml_value: "ISO27035" },
  { key: "ISO27701", label: "ISO/IEC 27701", yaml_value: "ISO27701" },
  { key: "ISO22301", label: "ISO 22301", yaml_value: "ISO22301" },
  { key: "ISO20000", label: "ISO/IEC 20000-1", yaml_value: "ISO20000-1" },
  { key: "NIST", label: "NIST SP 800-53", yaml_value: "NIST-800-53" },
];

export interface TemplateMeta {
  id: string;
  shell: string;
  line_count: number;
  preview: string;
}

export interface TemplateDetail {
  id: string;
  content: string;
}

export interface PolicyFile {
  id: string;
  content: string;
  policy: Record<string, unknown> | null;
}

export interface GeneratedPolicy {
  policy_id: string;
  policy_name: string;
  control_ids: string[];
  policy_yaml: string;
  template_id: string;
  powershell_script: string;
  saved_policy_path: string | null;
  saved_template_path: string | null;
}

export interface GeneratePoliciesResult {
  policies: GeneratedPolicy[];
  model: string;
  llm_provider: string;
  standard?: string;
  notes: string | null;
}
