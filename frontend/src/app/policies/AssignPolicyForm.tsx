"use client";

import { useState } from "react";
import { api, clientOrgId, type Policy } from "@/lib/api";

export default function AssignPolicyForm({ policies }: { policies: Policy[] }) {
  const [policyId, setPolicyId] = useState(policies[0]?.id || "");
  const [message, setMessage] = useState("");

  async function handleAssign() {
    setMessage("");
    try {
      const data = await api<{ assignment_id: string }>(`/orgs/${clientOrgId()}/assignments`, {
        method: "POST",
        body: JSON.stringify({ policy_id: policyId }),
      });
      setMessage(`Assigned successfully: ${data.assignment_id}`);
    } catch (e) {
      setMessage(`Error: ${e}`);
    }
  }

  return (
    <div style={{ display: "flex", gap: "0.75rem", alignItems: "center", flexWrap: "wrap" }}>
      <select
        value={policyId}
        onChange={(e) => setPolicyId(e.target.value)}
        style={{ padding: "0.5rem", background: "#0f1419", color: "#fff", border: "1px solid #2d3a4d", borderRadius: "6px" }}
      >
        {policies.map((p) => (
          <option key={p.id} value={p.id}>{p.name}</option>
        ))}
      </select>
      <button className="btn" onClick={handleAssign}>Assign to All Agents</button>
      {message && <span style={{ color: "#3dd68c", fontSize: "0.85rem" }}>{message}</span>}
    </div>
  );
}
