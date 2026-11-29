"use client";

import { Fragment, useCallback, useEffect, useState } from "react";
import { api, clientOrgId, type Agent } from "@/lib/api";
import EnrollPanel from "./EnrollPanel";
import EmptyState from "@/components/EmptyState";

function relTime(iso: string | null): string {
  if (!iso) return "never";
  const secs = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (secs < 15) return "just now";
  if (secs < 60) return `${secs}s ago`;
  const m = Math.floor(secs / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export default function AgentsManager() {
  const org = clientOrgId();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [updated, setUpdated] = useState<Date | null>(null);

  const load = useCallback(async () => {
    try {
      const a = await api<Agent[]>(`/orgs/${org}/agents`);
      setAgents(a);
      setUpdated(new Date());
      setError("");
    } catch {
      setError("Could not load agents — is the backend running?");
    }
  }, [org]);

  useEffect(() => {
    load();
    const t = setInterval(load, 8000); // live refresh so online dots stay current
    return () => clearInterval(t);
  }, [load]);

  const onlineCount = agents.filter((a) => a.status === "online").length;

  return (
    <div>
      <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", flexWrap: "wrap", gap: ".5rem" }}>
        <h1 className="page-title">Agent Fleet</h1>
        <span className="muted small">
          {onlineCount} online / {agents.length} total
          {updated ? ` · refreshed ${updated.toLocaleTimeString()}` : ""}
        </span>
      </div>

      <EnrollPanel org={org} />

      {error && <div className="toast error">{error}</div>}

      {agents.length === 0 && !error ? (
        <EmptyState
          glyph="◎"
          title="No agents enrolled"
          hint="Click ＋ Add an agent above to get this org's enrollment token and setup steps. Your first machine appears here within seconds."
        />
      ) : (
      <div className="card">
        <div className="twrap">
          <table className="agent-table">
            <thead>
              <tr>
                <th></th>
                <th>Machine</th>
                <th>IP address</th>
                <th>OS</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {agents.map((a) => {
                const online = a.status === "online";
                const isOpen = open === a.id;
                return (
                  <Fragment key={a.id}>
                    <tr
                      onClick={() => setOpen(isOpen ? null : a.id)}
                      style={{ cursor: "pointer" }}
                      title="Click for details"
                    >
                      <td style={{ width: 26 }}>
                        <span className={`dot ${online ? "on" : "off"}`} />
                      </td>
                      <td>
                        <strong>{a.hostname}</strong>{" "}
                        <span className="muted mono small">#{a.id.slice(0, 8)}</span>
                      </td>
                      <td className="mono">{a.ip_address || "—"}</td>
                      <td className="muted small">
                        Windows {a.os_version}
                        {a.os_build ? ` (${a.os_build})` : ""}
                      </td>
                      <td>
                        <span className={online ? "ok-text" : "muted"}>{relTime(a.last_seen_at)}</span>
                      </td>
                    </tr>
                    {isOpen && (
                      <tr key={a.id + "-d"} className="agent-detail-row">
                        <td></td>
                        <td colSpan={4}>
                          <div className="agent-detail">
                            <span><b>Status</b> {a.status}</span>
                            <span><b>IP</b> {a.ip_address || "unknown"}</span>
                            <span><b>Agent ID</b> <span className="mono">{a.id}</span></span>
                            <span><b>Agent version</b> {a.version || "—"}</span>
                            <span><b>OS build</b> {a.os_build || "—"}</span>
                            <span><b>Last seen</b> {a.last_seen_at ? new Date(a.last_seen_at).toLocaleString() : "never"}</span>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
      )}
    </div>
  );
}
