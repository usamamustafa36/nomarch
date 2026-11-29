import { NextRequest, NextResponse } from "next/server";

/**
 * Public paths (Brief Part II §6: "Enumerate only the minimum login/bootstrap
 * endpoints as public").
 *
 * SECURITY: "/api/" was previously listed here and matched with startsWith(),
 * which made EVERY proxy route — including /api/backend/** — reachable without a
 * session. Combined with the proxy injecting an admin API key, that granted
 * anonymous callers cross-tenant admin authority. Only exact auth/bootstrap
 * endpoints are public now.
 */
const PUBLIC_EXACT = new Set([
  "/login",
  "/signup",
  "/welcome",
  "/favicon.ico",
  "/api/auth/login",
  "/api/auth/register",
  "/api/auth/logout",
]);

const PUBLIC_PREFIX = ["/_next/"];

function isPublic(pathname: string): boolean {
  if (PUBLIC_EXACT.has(pathname)) return true;
  return PUBLIC_PREFIX.some((p) => pathname.startsWith(p));
}

export function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;
  const hasSession = !!req.cookies.get("session")?.value;

  if (isPublic(pathname)) return NextResponse.next();

  // API routes must never redirect to a login page — return 401 so callers
  // (and tests) see an authentication failure rather than an HTML body.
  if (pathname.startsWith("/api/")) {
    if (!hasSession) {
      return NextResponse.json(
        { detail: "Authentication required" },
        { status: 401 },
      );
    }
    return NextResponse.next();
  }

  // Logged-out visitor at the root sees the marketing landing, not an empty dashboard.
  if (pathname === "/" && !hasSession) {
    const url = req.nextUrl.clone();
    url.pathname = "/welcome";
    return NextResponse.redirect(url);
  }

  // SECURITY: login enforcement is now the default. It was previously gated behind
  // REQUIRE_LOGIN=true, so an unset env var silently disabled all page auth.
  if (process.env.REQUIRE_LOGIN !== "false" && !hasSession) {
    const url = req.nextUrl.clone();
    url.pathname = "/login";
    return NextResponse.redirect(url);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image).*)"],
};
