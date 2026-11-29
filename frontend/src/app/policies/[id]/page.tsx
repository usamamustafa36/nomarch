import { api, type Agent, type Policy } from "@/lib/api";
import { authHeader, getOrgId } from "@/lib/session";
import PolicyDetailClient from "./PolicyDetailClient";

export default async function PolicyDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  let policy: Policy | null = null;
  let agents: Agent[] = [];

  try {
    const policies = await api<Policy[]>(`/v1/orgs/${await getOrgId()}/policies`, { headers: await authHeader() });
    policy = policies.find((p) => p.id === id) || null;
    agents = await api<Agent[]>(`/v1/orgs/${await getOrgId()}/agents`, { headers: await authHeader() });
  } catch {
    policy = null;
  }

  if (!policy) {
    return <div className="card">Policy not found.</div>;
  }

  return (
    <div>
      <h1 className="page-title">{policy.name}</h1>
      <div className="card">
        <p>{policy.description}</p>
        <p style={{ marginTop: "0.5rem", color: "#9db0c9" }}>
          Standard: {policy.standard} · Controls: {policy.control_ids.join(", ")}
        </p>
      </div>
      <PolicyDetailClient policyId={policy.id} agents={agents} />
    </div>
  );
}
