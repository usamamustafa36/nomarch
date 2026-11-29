import { NextRequest, NextResponse } from "next/server";
import {
  verifySession,
  canMutate,
  sameOrigin,
  FORBIDDEN_INBOUND_HEADERS,
} from "@/lib/session";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

/**
 * Server-side proxy to the backend control plane.
 *
 * SECURITY (Brief Part II §6). This route previously:
 *   - was reachable anonymously (middleware listed "/api/" as public), and
 *   - injected process.env.BACKEND_API_KEY as X-Api-Key on EVERY request.
 * Because backend `require_org_key` accepts the admin key for any org_id, that
 * combination handed anonymous callers cross-tenant admin authority.
 *
 * Now: every request must carry a cryptographically verified session; the
 * session is forwarded as the ONLY authorization; caller-supplied auth/tenant
 * headers are stripped; and the admin key is never attached to browser traffic.
 */
async function proxy(req: NextRequest, path: string[]): Promise<NextResponse> {
  // 1. Authenticate server-side from a verified signature, not cookie presence.
  const principal = verifySession(req.cookies.get("session")?.value);
  if (!principal) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  // 2. CSRF: state-changing requests must be same-origin.
  if (!sameOrigin(req)) {
    return NextResponse.json({ detail: "Cross-origin request refused" }, { status: 403 });
  }

  // 3. Coarse role gate. The backend remains the authority for per-object checks.
  if (req.method !== "GET" && req.method !== "HEAD" && !canMutate(principal)) {
    return NextResponse.json({ detail: "Insufficient role" }, { status: 403 });
  }

  const search = req.nextUrl.search || "";
  const url = `${API_URL}/v1/${path.join("/")}${search}`;

  const headers: Record<string, string> = { "Content-Type": "application/json" };

  const fwdHost = req.headers.get("x-forwarded-host") || req.headers.get("host");
  if (fwdHost) headers["X-Forwarded-Host"] = fwdHost;
  const fwdProto =
    req.headers.get("x-forwarded-proto") || req.nextUrl.protocol.replace(":", "");
  if (fwdProto) headers["X-Forwarded-Proto"] = fwdProto;

  // 4. The verified session is the only credential forwarded. No admin key.
  headers["Authorization"] = `Bearer ${req.cookies.get("session")!.value}`;

  // 5. Defence in depth: a caller must not be able to smuggle its own authority.
  for (const h of FORBIDDEN_INBOUND_HEADERS) delete headers[h];

  const init: RequestInit = { method: req.method, headers, cache: "no-store" };
  if (req.method !== "GET" && req.method !== "HEAD") {
    init.body = await req.text();
  }

  const res = await fetch(url, init);
  const body = await res.text();
  return new NextResponse(body, {
    status: res.status,
    headers: {
      "Content-Type": res.headers.get("Content-Type") || "application/json",
      "Cache-Control": "no-store",
    },
  });
}

export async function GET(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, (await ctx.params).path);
}
export async function POST(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, (await ctx.params).path);
}
export async function PATCH(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, (await ctx.params).path);
}
export async function DELETE(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return proxy(req, (await ctx.params).path);
}
