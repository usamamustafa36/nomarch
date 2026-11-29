import { NextResponse } from "next/server";

export async function POST() {
  const response = NextResponse.json({ ok: true });
  for (const name of ["session", "org_id", "role", "user_email"]) {
    response.cookies.set(name, "", { path: "/", maxAge: 0 });
  }
  return response;
}
