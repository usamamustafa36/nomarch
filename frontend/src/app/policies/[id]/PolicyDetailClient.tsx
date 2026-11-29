"use client";

import { useState } from "react";
import { api, clientOrgId, type Agent } from "@/lib/api";

export default function PolicyDetailClient({
  policyId,
  agents,
}: {
  policyId: string;
  agents: Agent[];
}) {
  const [selectedAgent, setSelectedAgent] = useState("");
  const [message, setMessage] = useState("");

  async function assign(targetAll: boolean) {
    setMessage("");
    try {
      const body = targetAll
        ? { policy_id: policyId }
        : { policy_id: policyId, agent_id: selectedAgent };

      const data = await api<{ assignment_id: string }>(`/orgs/${clientOrgId()}/assignments`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setMessage(`Policy assigned: ${data.assignment_id}`);
    } catch (e) {
      setMessage(`Error: ${e}`);
    }
  }

  return (
    <div className="card">
      <h2>Distribute to Agents</h2>
      <div style={{ display: "flex", gap: "0.75rem", marginTop: "1rem", flexWrap: "wrap" }}>
        <select
          value={selectedAgent}
          onChange={(e) => setSelectedAgent(e.target.value)}
          style={{ padding: "0.5rem", background: "#0f1419", color: "#fff", border: "1px solid #2d3a4d", borderRadius: "6px" }}
        >
          <option value="">Select agent...</option>
          {agents.map((a) => (
            <option key={a.id} value={a.id}>{a.hostname} ({a.status})</option>
          ))}
        </select>
        <button className="btn" onClick={() => assign(false)} disabled={!selectedAgent}>
          Assign to Agent
        </button>
        <button className="btn secondary" onClick={() => assign(true)}>
          Assign to All Agents
        </button>
      </div>
      {message && <p style={{ marginTop: "0.75rem", color: "#3dd68c" }}>{message}</p>}
    </div>
  );
}
