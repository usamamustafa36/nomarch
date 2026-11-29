/**
 * Server-side session verification (Brief Part II §6, §7).
 *
 * The backend signs sessions as HS256 JWTs (`backend/app/auth.py:create_token`).
 * We verify them here with Node's built-in crypto so authorization is derived
 * from a cryptographically verified token rather than from readable cookies.
 *
 * SERVER ONLY. Never import from a "use client" module.
 */

import crypto from "crypto";
import { cookies } from "next/headers";
import { DEFAULT_ORG_ID } from "./api";

export interface Principal {
  userId: string;
  email: string;
  role: string;
  orgId: string | null;
}

/** Roles that may perform state-changing operations. */
const MUTATING_ROLES = new Set(["superadmin", "org_admin", "operator", "approver"]);

function b64urlDecode(part: string): Buffer {
  return Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

function timingSafeEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function secret(): string | null {
  // Must match the backend's SECRET_KEY. Server-side env only — never NEXT_PUBLIC_.
  return process.env.SESSION_SECRET || process.env.BACKEND_SECRET_KEY || null;
}

/**
 * Verify an HS256 JWT and return its principal, or null if the token is absent,
 * malformed, unsigned, wrongly signed, or expired.
 *
 * Fails CLOSED: if no secret is configured we refuse to trust any token.
 */
export function verifySession(token: string | undefined): Principal | null {
  if (!token) return null;

  const key = secret();
  if (!key) {
    console.error(
      "[session] SESSION_SECRET is not set — refusing to trust any session token.",
    );
    return null;
  }

  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;

  let header: { alg?: string; typ?: string };
  try {
    header = JSON.parse(b64urlDecode(headerB64).toString("utf8"));
  } catch {
    return null;
  }
  // Reject "alg: none" and any algorithm confusion attempt.
  if (header.alg !== "HS256") return null;

  const expected = crypto
    .createHmac("sha256", key)
    .update(`${headerB64}.${payloadB64}`)
    .digest();
  if (!timingSafeEqual(expected, b64urlDecode(sigB64))) return null;

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(b64urlDecode(payloadB64).toString("utf8"));
  } catch {
    return null;
  }

  const exp = payload.exp;
  if (typeof exp !== "number" || exp * 1000 <= Date.now()) return null;

  const sub = payload.sub;
  const email = payload.email;
  const role = payload.role;
  if (typeof sub !== "string" || typeof email !== "string" || typeof role !== "string") {
    return null;
  }

  return {
    userId: sub,
    email,
    role,
    orgId: typeof payload.org_id === "string" ? payload.org_id : null,
  };
}

/** True when this principal may perform a state-changing request. */
export function canMutate(p: Principal): boolean {
  return MUTATING_ROLES.has(p.role);
}

/**
 * Same-origin check for state-changing browser requests (CSRF defence).
 * Lax cookies already block most cross-site POSTs; this closes the rest.
 */
export function sameOrigin(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return true;

  const origin = req.headers.get("origin");
  if (!origin) return false; // state-changing request with no Origin: refuse

  const host = req.headers.get("x-forwarded-host") || req.headers.get("host");
  if (!host) return false;

  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

/** Headers a caller must never be able to set on proxied traffic. */
export const FORBIDDEN_INBOUND_HEADERS = [
  "x-api-key",
  "authorization",
  "x-org-api-key",
  "x-admin-api-key",
  "x-org-id",
  "x-tenant-id",
  "x-user-id",
  "x-role",
  "x-llm-api-key",
  "x-gemini-api-key",
];

/**
 * Organisation scope for server components, taken from the verified session
 * token. Falls back to the demo organisation when no verified org is present.
 */
export async function getOrgId(): Promise<string> {
  const token = (await cookies()).get("session")?.value;
  return verifySession(token)?.orgId || DEFAULT_ORG_ID;
}

/** Forward the login token on server-side backend calls, only if it verifies. */
export async function authHeader(): Promise<Record<string, string>> {
  const token = (await cookies()).get("session")?.value;
  return token && verifySession(token) ? { Authorization: `Bearer ${token}` } : {};
}
