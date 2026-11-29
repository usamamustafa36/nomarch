"use client";

import { useEffect, useState } from "react";
import type { Run, Finding } from "@/lib/api";
import EmptyState from "@/components/EmptyState";

/** Human label for how a verdict was reached (provenance). */
function analyzerLabel(f?: Finding): string | null {
  if (!f?.analyzed_by) return null;
  if (f.analyzed_by === "llm")
    return `AI · ${f.analysis_model || "LLM"}`;
  if (f.analyzed_by === "rules") return "Rule engine (no AI)";
  return f.analyzed_by;
}

export default function RunsTable({ runs }: { runs: Run[] }) {
  const [selected, setSelected] = useState<Run | null>(null);

  useEffect(() => {
    if (!selected) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSelected(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selected]);

  // Group runs by machine, newest-active machine first.
  const groups = new Map<
    string,
    { hostname: string; ip?: string | null; runs: Run[] }
  >();
  for (const r of runs) {
    let g = groups.get(r.agent_id);
    if (!g) {
      g = { hostname: r.agent_hostname || r.agent_id.slice(0, 8), ip: r.agent_ip, runs: [] };
      groups.set(r.agent_id, g);
    }
    g.runs.push(r);
  }
  const machineList = [...groups.values()].sort((a, b) => a.hostname.localeCompare(b.hostname));

  // The immediately-previous run of the same policy on the same machine — used
  // to show "was partial → now compliant" transitions in the detail view.
  const priorRun = selected
    ? runs
        .filter(
          (r) =>
            r.agent_id === selected.agent_id &&
            r.policy_id === selected.policy_id &&
            r.id !== selected.id &&
            new Date(r.started_at).getTime() <
              new Date(selected.started_at).getTime(),
        )
        .sort(
          (a, b) =>
            new Date(b.started_at).getTime() - new Date(a.started_at).getTime(),
        )[0]
    : undefined;
  const selectedAnalyzer = analyzerLabel(selected?.findings?.[0]);
  const priorAnalyzer = analyzerLabel(priorRun?.findings?.[0]);
  const statusChanged =
    priorRun && priorRun.status !== selected?.status;

  return (
    <>
      {runs.length === 0 && (
        <EmptyState
          glyph="▣"
          title="No compliance runs yet"
          hint="Assign a standard to an agent — its checks land here grouped by machine, newest first."
        />
      )}

      {machineList.map((g) => (
        <div key={g.hostname + g.ip} className="machine-card">
          <div className="machine-head" style={{ cursor: "default" }}>
            <span className="machine-name">
              {g.hostname}
              {g.ip && <span className="mono muted small"> · {g.ip}</span>}
            </span>
            <span className="machine-counts">
              <span className="cnt ok">{g.runs.length} run{g.runs.length === 1 ? "" : "s"}</span>
            </span>
          </div>
          <div className="twrap">
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                {g.runs.map((run) => (
                  <tr key={run.id}>
                    <td>
                      <button type="button" className="link-btn" onClick={() => setSelected(run)}>
                        {run.policy_id}
                      </button>
                    </td>
                    <td>
                      <span className={`badge ${run.status}`}>{run.status}</span>
                    </td>
                    <td>{run.findings?.length || 0}</td>
                    <td>{new Date(run.started_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ))}

      {selected && (
        <div className="modal-overlay" onClick={() => setSelected(null)}>
          <div
            className="modal-panel"
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-head">
              <div>
                <h2>{selected.policy_id}</h2>
                <span className={`badge ${selected.status}`}>{selected.status}</span>
              </div>
              <button
                type="button"
                className="modal-close"
                aria-label="Close"
                onClick={() => setSelected(null)}
              >
                ×
              </button>
            </div>

            <div className="detail-grid">
              <div>
                <span className="detail-label">Agent</span>
                <span>
                  {selected.agent_hostname || selected.agent_id}
                  {selected.agent_ip ? ` · ${selected.agent_ip}` : ""}
                </span>
              </div>
              <div>
                <span className="detail-label">Started</span>
                <span>{new Date(selected.started_at).toLocaleString()}</span>
              </div>
              <div>
                <span className="detail-label">Run ID</span>
                <span className="mono">{selected.id}</span>
              </div>
              <div>
                <span className="detail-label">Findings</span>
                <span>{selected.findings?.length || 0}</span>
              </div>
            </div>

            {(selectedAnalyzer || statusChanged) && (
              <div className="verdict-provenance">
                {selectedAnalyzer && (
                  <div>
                    <span className="detail-label">Judged by</span>
                    <span>
                      {selectedAnalyzer}
                      {selected.policy_version && (
                        <span className="mono muted small">
                          {" "}· policy v{selected.policy_version}
                        </span>
                      )}
                    </span>
                  </div>
                )}
                {statusChanged && priorRun && (
                  <div className="verdict-transition">
                    <span className="detail-label">Changed from</span>
                    <span>
                      <span className={`badge ${priorRun.status}`}>
                        {priorRun.status}
                      </span>{" "}
                      → <span className={`badge ${selected.status}`}>{selected.status}</span>
                      <span className="muted small">
                        {" "}(prev judged by {priorAnalyzer || "rule engine"} ·{" "}
                        {new Date(priorRun.started_at).toLocaleString()})
                      </span>
                    </span>
                  </div>
                )}
              </div>
            )}

            {selected.error_message && (
              <div className="toast error">{selected.error_message}</div>
            )}

            <h3 className="modal-section-title">
              {selected.findings?.length
                ? "Findings"
                : "No findings recorded for this run."}
            </h3>
            {(selected.findings || []).map((f, i) => (
              <div key={f.id || i} className="modal-finding">
                <div className="modal-finding-head">
                  <strong>{f.title}</strong>
                  <span className={`badge ${f.status}`}>{f.status}</span>
                  {f.severity && <span className="badge partial">{f.severity}</span>}
                </div>
                {analyzerLabel(f) && (
                  <p className="finding-detail muted small">
                    Verdict reached by {analyzerLabel(f)}
                    {f.analyzed_by === "llm"
                      ? " — the AI read the probe output below and judged it against the policy criteria."
                      : " — matched against built-in rules."}
                  </p>
                )}
                {f.description && <p>{f.description}</p>}
                {f.expected && (
                  <p className="finding-detail">
                    <strong>Expected:</strong> {f.expected}
                  </p>
                )}
                {f.actual && (
                  <p className="finding-detail">
                    <strong>Actual:</strong> {f.actual}
                  </p>
                )}
                {(f.remediation_actions?.length || 0) > 0 && (
                  <p className="finding-detail">
                    <strong>Remediation:</strong>{" "}
                    {f.remediation_actions!.map((a) => a.title).join(" · ")}{" "}
                    <span className="muted">(approve on the Findings page)</span>
                  </p>
                )}
              </div>
            ))}

            {(selected.execution_results?.length || 0) > 0 && (
              <details className="run-log">
                <summary>Command &amp; full probe output</summary>
                {selected.execution_results!.map((e, i) => (
                  <div key={e.command_id || i} className="run-log-block">
                    <div className="muted small">
                      exit code {e.exit_code}
                      {typeof e.duration_ms === "number" && ` · ${e.duration_ms} ms`}
                      {e.elevated ? " · elevated" : ""}
                    </div>
                    {e.stdout && (
                      <>
                        <div className="detail-label">stdout</div>
                        <pre className="code-block">{e.stdout}</pre>
                      </>
                    )}
                    {e.stderr && (
                      <>
                        <div className="detail-label">stderr</div>
                        <pre className="code-block">{e.stderr}</pre>
                      </>
                    )}
                  </div>
                ))}
              </details>
            )}
          </div>
        </div>
      )}
    </>
  );
}
