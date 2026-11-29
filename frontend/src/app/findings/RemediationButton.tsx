"use client";

import { useState } from "react";
import { api, clientOrgId, type RemediationJob } from "@/lib/api";

const APPROVER = process.env.NEXT_PUBLIC_APPROVER_EMAIL || "admin@demo.org";

const STATUS_COLORS: Record<string, string> = {
  approved: "#e3b341",
  running: "#58a6ff",
  completed: "#3dd68c",
  failed: "#f85149",
  manual: "#9db0c9",
};

export default function RemediationButton({
  findingId,
  actionId,
  agentId,
  runId,
  job,
}: {
  findingId: string;
  actionId: string;
  agentId: string;
  runId?: string;
  job?: RemediationJob | null;
}) {
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);

  const inFlight = job && ["approved", "running"].includes(job.status);
  const done = job && ["completed", "failed", "manual"].includes(job.status);

  async function approve() {
    setBusy(true);
    try {
      const data = await api<{ job_id: string; status: string }>(
        `/orgs/${clientOrgId()}/remediation`,
        {
          method: "POST",
          body: JSON.stringify({
            finding_id: findingId,
            action_id: actionId,
            agent_id: agentId,
            run_id: runId,
            approved_by: APPROVER,
          }),
        }
      );
      setStatus(`Remediation ${data.status}: ${data.job_id.slice(0, 8)}… — the agent applies it on its next poll`);
    } catch (e) {
      setStatus(`Error: ${e}`);
    } finally {
      setBusy(false);
    }
  }

  if (job) {
    return (
      <div style={{ marginTop: "0.5rem" }}>
        <span
          style={{
            fontSize: "0.8rem",
            fontWeight: 600,
            color: STATUS_COLORS[job.status] || "#9db0c9",
          }}
        >
          {job.status === "running" ? "⟳ running on agent…" : `Remediation ${job.status}`}
          {job.status === "failed" && job.error_message ? ` — ${job.error_message}` : ""}
        </span>
        {done && job.output && (
          <details style={{ marginTop: "0.35rem" }}>
            <summary style={{ fontSize: "0.75rem", color: "#9db0c9", cursor: "pointer" }}>
              Script output
            </summary>
            <pre
              style={{
                fontSize: "0.72rem",
                background: "#0f1419",
                padding: "0.5rem",
                borderRadius: "6px",
                overflowX: "auto",
                maxHeight: "12rem",
              }}
            >
              {job.output}
            </pre>
          </details>
        )}
        {job.status === "failed" && !inFlight && (
          <button className="btn" onClick={approve} disabled={busy} style={{ marginTop: "0.4rem" }}>
            Retry Remediation
          </button>
        )}
      </div>
    );
  }

  return (
    <div style={{ marginTop: "0.5rem" }}>
      <button className="btn" onClick={approve} disabled={busy}>
        {busy ? "Queuing…" : "Apply Remediation"}
      </button>
      {status && (
        <span style={{ marginLeft: "0.75rem", fontSize: "0.85rem", color: "#3dd68c" }}>{status}</span>
      )}
    </div>
  );
}
