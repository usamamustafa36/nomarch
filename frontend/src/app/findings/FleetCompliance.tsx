"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  clientOrgId,
  type ComplianceRow,
  type ComplianceCycle,
  type RemediationJob,
} from "@/lib/api";
import RemediationButton from "./RemediationButton";
import Timeline from "./Timeline";

interface Machine {
  agent_id: string;
  hostname: string;
  ip: string | null;
  online: boolean;
  rows: ComplianceRow[];
  ok: number;
  partial: number;
  failing: number;
  error: number;
}

const ISSUE = new Set(["non_compliant", "partial", "error"]);

export default function FleetCompliance() {
  const org = clientOrgId();
  const [rows, setRows] = useState<ComplianceRow[]>([]);
  const [jobs, setJobs] = useState<RemediationJob[]>([]);
  const [history, setHistory] = useState<Record<string, ComplianceCycle[]>>({});
  const [q, setQ] = useState("");
  const [issuesOnly, setIssuesOnly] = useState(true);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(async () => {
    try {
      const [c, j, h] = await Promise.all([
        api<ComplianceRow[]>(`/orgs/${org}/compliance`),
        api<RemediationJob[]>(`/orgs/${org}/remediation`).catch(() => []),
        api<Record<string, ComplianceCycle[]>>(`/orgs/${org}/compliance/history`).catch(() => ({})),
      ]);
      setRows(c);
      setJobs(j);
      setHistory(h);
      setError("");
    } catch {
      setError("Could not load compliance state — is the backend running?");
    } finally {
      setLoaded(true);
    }
  }, [org]);

  useEffect(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [load]);

  const latestJob = useMemo(() => {
    const m = new Map<string, RemediationJob>();
    for (const j of jobs) {
      const k = `${j.finding_id}:${j.action_id}`;
      if (!m.has(k)) m.set(k, j);
    }
    return m;
  }, [jobs]);

  const machines = useMemo<Machine[]>(() => {
    const byAgent = new Map<string, Machine>();
    for (const r of rows) {
      let m = byAgent.get(r.agent_id);
      if (!m) {
        m = {
          agent_id: r.agent_id,
          hostname: r.agent_hostname,
          ip: r.agent_ip ?? null,
          online: r.agent_status === "online",
          rows: [],
          ok: 0,
          partial: 0,
          failing: 0,
          error: 0,
        };
        byAgent.set(r.agent_id, m);
      }
      m.rows.push(r);
      if (r.status === "compliant") m.ok++;
      else if (r.status === "partial") m.partial++;
      else if (r.status === "error") m.error++;
      else m.failing++;
    }
    let list = [...byAgent.values()];
    // search by hostname or IP
    const needle = q.trim().toLowerCase();
    if (needle) {
      list = list.filter(
        (m) =>
          m.hostname.toLowerCase().includes(needle) ||
          (m.ip || "").includes(needle)
      );
    }
    if (issuesOnly) list = list.filter((m) => m.partial + m.failing + m.error > 0);
    // sort each machine's rows: issues first, then title
    for (const m of list) {
      m.rows.sort((a, b) => {
        const ai = ISSUE.has(a.status) ? 0 : 1;
        const bi = ISSUE.has(b.status) ? 0 : 1;
        return ai - bi || a.title.localeCompare(b.title);
      });
    }
    // problem machines first, then by hostname
    list.sort(
      (a, b) =>
        b.failing + b.error - (a.failing + a.error) ||
        b.partial - a.partial ||
        a.hostname.localeCompare(b.hostname)
    );
    return list;
  }, [rows, q, issuesOnly]);

  const fleetIssues = machines.reduce((n, m) => n + m.failing + m.partial + m.error, 0);
  const totalMachines = new Set(rows.map((r) => r.agent_id)).size;

  return (
    <div>
      <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", flexWrap: "wrap", gap: ".5rem" }}>
        <h1 className="page-title">Compliance</h1>
        <span className="muted small">
          {totalMachines} machines · {fleetIssues} open issue{fleetIssues === 1 ? "" : "s"}
        </span>
      </div>

      <div className="fleet-controls">
        <input
          className="std-agent-select"
          style={{ flex: "1 1 240px", minWidth: 180 }}
          placeholder="Search machine by hostname or IP…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <label className="issues-toggle">
          <input type="checkbox" checked={issuesOnly} onChange={(e) => setIssuesOnly(e.target.checked)} />
          Issues only
        </label>
      </div>

      {error && <div className="toast error">{error}</div>}

      {machines.map((m) => {
        const isOpen = open[m.agent_id] ?? (m.failing + m.error + m.partial > 0);
        const total = m.rows.length;
        return (
          <div key={m.agent_id} className="machine-card">
            <button
              type="button"
              className="machine-head"
              onClick={() => setOpen((o) => ({ ...o, [m.agent_id]: !isOpen }))}
            >
              <span className={`dot ${m.online ? "on" : "off"}`} />
              <span className="machine-name">
                {m.hostname}
                {m.ip && <span className="mono muted small"> · {m.ip}</span>}
              </span>
              <span className="machine-counts">
                {m.failing > 0 && <span className="cnt fail">{m.failing} failing</span>}
                {m.partial > 0 && <span className="cnt partial">{m.partial} partial</span>}
                {m.error > 0 && <span className="cnt err">{m.error} error</span>}
                <span className="cnt ok">{m.ok}/{total} OK</span>
              </span>
              <span className="chev">{isOpen ? "▾" : "▸"}</span>
            </button>

            {isOpen && (
              <div className="machine-body">
                {(history[m.agent_id]?.length ?? 0) > 1 && (
                  <div className="machine-trend">
                    <div className="trend-label">Compliance over time
                      <span className="trend-key">
                        <i className="k green" /> compliant <i className="k amber" /> partial <i className="k red" /> failing
                      </span>
                    </div>
                    <Timeline cycles={history[m.agent_id]} />
                  </div>
                )}
                {m.rows
                  .filter((r) => !issuesOnly || ISSUE.has(r.status))
                  .map((r) => (
                    <div key={r.policy_id} className="policy-row">
                      <div className="policy-main">
                        <span className={`badge ${r.status}`}>{r.status.replace("_", "-")}</span>
                        <div>
                          <div className="policy-title">{r.title}</div>
                          {ISSUE.has(r.status) && r.actual && (
                            <div className="muted small">
                              expected <code>{r.expected}</code> · got <code>{r.actual}</code>
                            </div>
                          )}
                        </div>
                      </div>
                      {r.status === "non_compliant" &&
                        r.remediation_actions?.map((a) => (
                          <RemediationButton
                            key={a.id}
                            findingId={r.finding_id || ""}
                            actionId={a.id}
                            agentId={r.agent_id}
                            runId={r.run_id}
                            job={latestJob.get(`${r.finding_id}:${a.id}`) || null}
                          />
                        ))}
                    </div>
                  ))}
                {issuesOnly && m.rows.every((r) => !ISSUE.has(r.status)) && (
                  <p className="muted small" style={{ padding: ".4rem" }}>All checks passing.</p>
                )}
              </div>
            )}
          </div>
        );
      })}

      {loaded && machines.length === 0 && (
        <div className="card">
          {rows.length === 0
            ? "No compliance data yet. Deploy checks to your agents."
            : issuesOnly
            ? "🎉 No open issues — every machine is compliant. Untick “Issues only” to see all."
            : "No machines match your search."}
        </div>
      )}
    </div>
  );
}
