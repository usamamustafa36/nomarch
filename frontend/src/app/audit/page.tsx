import { api, type AuditEvent } from "@/lib/api";
import { authHeader, getOrgId } from "@/lib/session";

export default async function AuditPage() {
  const orgId = await getOrgId();
  let events: AuditEvent[] = [];
  try {
    events = await api<AuditEvent[]>(`/v1/orgs/${orgId}/audit`, {
      headers: await authHeader(),
    });
  } catch {
    events = [];
  }

  return (
    <div>
      <h1 className="page-title">Audit Log</h1>
      <p className="hero-sub" style={{ marginBottom: "1rem" }}>
        Who did what, when — logins, approvals, self-healing repairs, policy reloads.
      </p>
      <div className="card">
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.id}>
                <td style={{ whiteSpace: "nowrap" }}>
                  {new Date(e.created_at).toLocaleString()}
                </td>
                <td>{e.actor}</td>
                <td>
                  <span className="mono">{e.action}</span>
                </td>
                <td style={{ maxWidth: "460px" }}>
                  <span className="muted small">
                    {Object.entries(e.detail || {})
                      .map(([k, v]) => `${k}: ${String(v)}`)
                      .join(" · ") || "—"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {events.length === 0 && (
          <p style={{ padding: "1rem", color: "#9db0c9" }}>No audit events yet.</p>
        )}
      </div>
    </div>
  );
}
