import { api, type RepairAttempt } from "@/lib/api";
import { authHeader, getOrgId } from "@/lib/session";

const STATUS_BADGE: Record<string, string> = {
  repaired: "compliant",
  failed: "error",
  needs_review: "partial",
};

export default async function HealingPage() {
  let attempts: RepairAttempt[] = [];
  try {
    attempts = await api<RepairAttempt[]>(`/v1/orgs/${await getOrgId()}/repairs`, { headers: await authHeader() });
  } catch {
    attempts = [];
  }

  const needsReview = attempts.filter((a) => a.status === "needs_review");

  return (
    <div>
      <h1 className="page-title">Self-Healing</h1>
      <p className="hero-sub" style={{ marginBottom: "1rem" }}>
        When a probe script errors on an endpoint, Gemini repairs it automatically,
        the fix is validated and redeployed, and the agent re-runs the check. After
        three failed repairs a policy is flagged for human review.
      </p>

      {needsReview.length > 0 && (
        <div className="toast error" style={{ marginBottom: "1rem" }}>
          {needsReview.length} polic{needsReview.length === 1 ? "y" : "ies"} exhausted
          the automatic repair budget and need{needsReview.length === 1 ? "s" : ""} human
          review: {[...new Set(needsReview.map((a) => a.policy_id))].join(", ")}
        </div>
      )}

      <div className="card">
        <table>
          <thead>
            <tr>
              <th>Policy</th>
              <th>Attempt</th>
              <th>Status</th>
              <th>New version</th>
              <th>Detail</th>
              <th>When</th>
            </tr>
          </thead>
          <tbody>
            {attempts.map((a) => (
              <tr key={a.id}>
                <td>
                  <strong>{a.policy_name}</strong>
                  <div className="muted small">{a.policy_id}</div>
                </td>
                <td>#{a.attempt_no}</td>
                <td>
                  <span className={`badge ${STATUS_BADGE[a.status] ?? "partial"}`}>
                    {a.status.replace("_", " ")}
                  </span>
                </td>
                <td>{a.new_version ? `v${a.new_version}` : "—"}</td>
                <td style={{ maxWidth: "420px" }}>
                  <span className="muted small">{a.detail || "—"}</span>
                </td>
                <td>{new Date(a.created_at).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {attempts.length === 0 && (
          <p style={{ padding: "1rem", color: "#9db0c9" }}>
            No repair attempts yet — everything is executing cleanly.
          </p>
        )}
      </div>
    </div>
  );
}
