import { NextRequest, NextResponse } from "next/server";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

// Self-service org signup: create a new organization + its admin user on the
// backend, then set the same session cookies as login so the user lands signed in.
export async function POST(req: NextRequest) {
  const body = await req.text();
  const res = await fetch(`${API_URL}/v1/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
    cache: "no-store",
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    return NextResponse.json(
      { detail: data.detail || "Sign up failed" },
      { status: res.status }
    );
  }

  const response = NextResponse.json({
    email: data.email,
    role: data.role,
    org_id: data.org_id,
  });
  const maxAge = 60 * 60 * 24; // matches backend token TTL
  response.cookies.set("session", data.token, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge,
  });
  response.cookies.set("org_id", data.org_id, { sameSite: "lax", path: "/", maxAge });
  response.cookies.set("role", data.role, { sameSite: "lax", path: "/", maxAge });
  response.cookies.set("user_email", data.email, { sameSite: "lax", path: "/", maxAge });
  return response;
}
