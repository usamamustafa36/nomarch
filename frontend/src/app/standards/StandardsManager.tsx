"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { api, clientOrgId, type Agent } from "@/lib/api";

interface StandardGroup {
  standard: string;
  policies: {
    id: string;
    name: string;
    description: string;
    control_ids: string[];
  }[];
}

export default function StandardsManager() {
  const [standards, setStandards] = useState<StandardGroup[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [target, setTarget] = useState<Record<string, string>>({});
  const [expanded, setExpanded] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const org = clientOrgId();

  const load = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([
        api<StandardGroup[]>(`/orgs/${org}/standards`),
        api<Agent[]>(`/orgs/${org}/agents`).catch(() => []),
      ]);
      setStandards(s);
      setAgents(a);
    } catch {
      setError("Could not load standards — is the backend running and are you signed in?");
    }
  }, [org]);

  useEffect(() => {
    load();
  }, [load]);

  async function deploy(standard: string, count: number) {
    setBusy(standard);
    setNotice("");
    setError("");
    const agentId = target[standard] || "";
    try {
      const res = await api<{ assigned: number }>(`/orgs/${org}/assignments/by-standard`, {
        method: "POST",
        body: JSON.stringify({
          standard,
          agent_id: agentId || null,
        }),
      });
      const where = agentId
        ? agents.find((a) => a.id === agentId)?.hostname || "the selected agent"
        : "the whole fleet";
      setNotice(
        `Deployed ${res.assigned} ${standard} policies to ${where}. Agents will run them on their next poll.`
      );
    } catch {
      setError(`Failed to deploy ${standard} (${count} policies).`);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div>
      <h1 className="page-title">Compliance Standards</h1>
      <p className="hero-sub" style={{ marginBottom: "1.25rem" }}>
        Each standard ships with a full Windows policy pack (firewall, Defender,
        BitLocker, accounts, hardening, logging). Pick an agent and deploy the
        whole standard in one click — or leave the agent blank to roll it out
        fleet-wide.
      </p>

      {notice && <div className="toast">{notice}</div>}
      {error && <div className="toast error">{error}</div>}

      {standards.map((group) => (
        <div key={group.standard} className="card">
          <div className="card-head">
            <div>
              <h2 style={{ textTransform: "none", color: "var(--text)", fontSize: "1.05rem" }}>
                {group.standard}
              </h2>
              <p className="muted small">{group.policies.length} Windows policies</p>
            </div>
            <div className="btn-row" style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
              <select
                className="std-agent-select"
                value={target[group.standard] || ""}
                onChange={(e) =>
                  setTarget((t) => ({ ...t, [group.standard]: e.target.value }))
                }
              >
                <option value="">All agents (fleet)</option>
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn"
                disabled={busy === group.standard}
                onClick={() => deploy(group.standard, group.policies.length)}
              >
                {busy === group.standard
                  ? "Deploying…"
                  : `Deploy all ${group.policies.length}`}
              </button>
              <button
                type="button"
                className="btn secondary small"
                onClick={() =>
                  setExpanded(expanded === group.standard ? null : group.standard)
                }
              >
                {expanded === group.standard ? "Hide policies" : "View policies"}
              </button>
            </div>
          </div>

          {expanded === group.standard && (
            <ul className="policy-list" style={{ marginTop: "0.75rem" }}>
              {group.policies.map((policy) => (
                <li key={policy.id}>
                  <div>
                    <h3>{policy.name}</h3>
                    <p>{policy.description?.slice(0, 120)}…</p>
                    <p className="muted small" style={{ marginTop: "0.25rem" }}>
                      Controls: {policy.control_ids.join(", ")}
                    </p>
                  </div>
                  <Link href={`/policies/${policy.id}`} className="btn secondary small">
                    Configure
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}

      {standards.length === 0 && !error && (
        <div className="card">Loading standards…</div>
      )}
    </div>
  );
}
