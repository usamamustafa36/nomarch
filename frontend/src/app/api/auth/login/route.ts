import { NextRequest, NextResponse } from "next/server";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export async function POST(req: NextRequest) {
  const body = await req.text();
  const res = await fetch(`${API_URL}/v1/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
    cache: "no-store",
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    return NextResponse.json(
      { detail: data.detail || "Login failed" },
      { status: res.status }
    );
  }

  const response = NextResponse.json({
    email: data.email,
    role: data.role,
    org_id: data.org_id,
  });
  const maxAge = 60 * 60 * 24; // matches backend token TTL
  const secure = process.env.NODE_ENV === "production";

  // SECURITY (Brief Part II §6): the session is the ONLY authority-bearing cookie.
  response.cookies.set("session", data.token, {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge,
  });

  // SECURITY: org_id / role were previously written as readable, client-WRITABLE
  // cookies and then trusted for tenant selection and UI authority. A user could
  // edit them in devtools to point at another tenant. They are now httpOnly and
  // are display hints only — every server-side decision derives org and role from
  // the verified JWT (see lib/session.ts), never from these values.
  const hint = { httpOnly: true, secure, sameSite: "strict" as const, path: "/", maxAge };
  response.cookies.set("org_id", data.org_id, hint);
  response.cookies.set("role", data.role, hint);
  response.cookies.set("user_email", data.email, hint);
  return response;
}
