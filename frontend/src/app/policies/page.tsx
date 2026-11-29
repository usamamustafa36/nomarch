import Link from "next/link";
import { api, type Policy } from "@/lib/api";
import { authHeader, getOrgId } from "@/lib/session";
import AssignPolicyForm from "./AssignPolicyForm";

export default async function PoliciesPage() {
  let policies: Policy[] = [];
  try {
    policies = await api<Policy[]>(`/v1/orgs/${await getOrgId()}/policies`, { headers: await authHeader() });
  } catch {
    policies = [];
  }

  return (
    <div>
      <h1 className="page-title">Policy Management</h1>
      <p className="hero-sub" style={{ marginBottom: "1rem" }}>
        Assign policy packs to agents, or generate new ones with Gemini in the AI Studio.
      </p>

      <div className="quick-links">
        <Link href="/studio" className="btn">
          AI Policy Studio
        </Link>
        <Link href="/templates" className="btn secondary">
          View all policies & templates
        </Link>
      </div>

      <ul className="policy-list">
        {policies.map((policy) => (
          <li key={policy.id}>
            <div>
              <h3>{policy.name}</h3>
              <p>{policy.description?.slice(0, 150)}</p>
              <p style={{ marginTop: "0.25rem", fontSize: "0.8rem" }}>
                {policy.standard} · {policy.control_ids.join(", ")} · v{policy.version}
              </p>
            </div>
            <Link href={`/policies/${policy.id}`} className="btn">
              Assign
            </Link>
          </li>
        ))}
      </ul>

      <div className="card" style={{ marginTop: "1.5rem" }}>
        <h2>Quick Assign</h2>
        <AssignPolicyForm policies={policies} />
      </div>
    </div>
  );
}
