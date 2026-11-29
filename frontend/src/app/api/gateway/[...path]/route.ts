import { NextRequest, NextResponse } from "next/server";
import {
  verifySession,
  canMutate,
  sameOrigin,
} from "@/lib/session";

const GATEWAY_URL = process.env.GATEWAY_URL || "http://localhost:8100";

/**
 * Server-side proxy to the org gateway.
 *
 * SECURITY (Brief Part II §6):
 *  - The key no longer falls back to NEXT_PUBLIC_GATEWAY_API_KEY (which Next.js
 *    inlines into the browser bundle) or to the literal "dev-gateway-key".
 *  - Caller-supplied LLM and org credentials are NO LONGER forwarded. Previously
 *    x-llm-api-key / x-gemini-api-key / x-org-api-key were passed straight
 *    through from the browser, so provider keys lived in client storage and any
 *    caller could override the org identity.
 *  - Provider credentials are now resolved server-side from env only.
 */
function gatewayKey(): string | null {
  return process.env.GATEWAY_API_KEY || null;
}

/** Non-secret model-selection hints the browser may still influence. */
const SAFE_PASS_THROUGH = ["x-llm-provider", "x-llm-model", "x-gemini-model"];

async function proxy(req: NextRequest, path: string[]): Promise<NextResponse> {
  const principal = verifySession(req.cookies.get("session")?.value);
  if (!principal) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }
  if (!sameOrigin(req)) {
    return NextResponse.json({ detail: "Cross-origin request refused" }, { status: 403 });
  }
  if (req.method !== "GET" && req.method !== "HEAD" && !canMutate(principal)) {
    return NextResponse.json({ detail: "Insufficient role" }, { status: 403 });
  }

  const key = gatewayKey();
  if (!key) {
    // Fail closed rather than silently using a well-known default key.
    return NextResponse.json(
      { detail: "GATEWAY_API_KEY is not configured on the server." },
      { status: 503 },
    );
  }

  const search = req.nextUrl.search || "";
  const url = `${GATEWAY_URL}/${path.join("/")}${search}`;

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Org-Api-Key": key,
  };
  // Tenant identity is derived from the verified session, never from the caller.
  if (principal.orgId) headers["X-Org-Id"] = principal.orgId;

  for (const h of SAFE_PASS_THROUGH) {
    const v = req.headers.get(h);
    if (v) headers[h] = v;
  }

  // Provider credentials come from server env only.
  const llmKey = process.env.LLM_API_KEY || process.env.GEMINI_API_KEY || process.env.XAI_API_KEY;
  if (llmKey) headers["X-Llm-Api-Key"] = llmKey;

  const init: RequestInit = { method: req.method, headers, cache: "no-store" };
  if (req.method !== "GET" && req.method !== "HEAD") {
    init.body = await req.text();
  }

  try {
    const res = await fetch(url, init);
    const body = await res.text();
    return new NextResponse(body, {
      status: res.status,
      headers: {
        "Content-Type": res.headers.get("Content-Type") || "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      { detail: "Gateway unreachable from the server." },
      { status: 502 },
    );
  }
}

export async function GET(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, (await ctx.params).path);
}
export async function POST(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, (await ctx.params).path);
}
export async function PUT(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, (await ctx.params).path);
}
export async function DELETE(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, (await ctx.params).path);
}
