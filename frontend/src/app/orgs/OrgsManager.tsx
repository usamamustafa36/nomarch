"use client";

import { useCallback, useEffect, useState } from "react";
import { api, type OrgSummary } from "@/lib/api";
import RbCard from "@/components/RbCard";
import RbButton from "@/components/RbButton";

export default function OrgsManager() {
  const [orgs, setOrgs] = useState<OrgSummary[]>([]);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [geminiKey, setGeminiKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [revealed, setRevealed] = useState<string | null>(null);
  const [userOrg, setUserOrg] = useState<string | null>(null);
  const [userEmail, setUserEmail] = useState("");
  const [userPassword, setUserPassword] = useState("");
  const [userRole, setUserRole] = useState("org_admin");
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    try {
      setOrgs(await api<OrgSummary[]>("/admin/orgs"));
      setError("");
    } catch {
      setError(
        "Could not load organizations — sign in as a superadmin (or set BACKEND_API_KEY to the admin key)."
      );
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function createOrg(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setNotice("");
    try {
      await api("/admin/orgs", {
        method: "POST",
        body: JSON.stringify({ name, gemini_api_key: geminiKey || null }),
      });
      setName("");
      setGeminiKey("");
      setNotice("Organization created — share its enrollment token with the agent installer.");
      await load();
    } catch {
      setError("Failed to create organization");
    } finally {
      setBusy(false);
    }
  }

  async function patchOrg(orgId: string, body: Record<string, unknown>) {
    try {
      await api(`/admin/orgs/${orgId}`, { method: "PATCH", body: JSON.stringify(body) });
      await load();
    } catch {
      setError("Update failed");
    }
  }

  async function addUser(e: React.FormEvent) {
    e.preventDefault();
    if (!userOrg) return;
    setBusy(true);
    setNotice("");
    try {
      await api(`/admin/orgs/${userOrg}/users`, {
        method: "POST",
        body: JSON.stringify({ email: userEmail, password: userPassword, role: userRole }),
      });
      setNotice(`User ${userEmail} added to ${userOrg}.`);
      setUserEmail("");
      setUserPassword("");
      setUserOrg(null);
      await load();
    } catch {
      setError("Failed to add user (password must be at least 8 characters, email unique)");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <h1 className="page-title">Organizations</h1>
      <p className="hero-sub" style={{ marginBottom: "1rem" }}>
        Provision customer organizations: each gets its own API key, enrollment token,
        users and Gemini key. Agents enroll with the org token and stay isolated.
      </p>

      {error && <div className="toast error">{error}</div>}
      {notice && <div className="toast">{notice}</div>}

      <RbCard>
        <h2 className="card-title">Create organization</h2>
        <form onSubmit={createOrg} className="inline-fields" style={{ alignItems: "flex-end" }}>
          <label className="field" style={{ flex: 2 }}>
            <span>Name</span>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Contoso GmbH"
              required
              minLength={2}
            />
          </label>
          <label className="field" style={{ flex: 2 }}>
            <span>Gemini API key (optional)</span>
            <input
              type="password"
              value={geminiKey}
              onChange={(e) => setGeminiKey(e.target.value)}
              placeholder="AIza… (for autonomous self-healing)"
            />
          </label>
          <RbButton disabled={busy || !name}>Create</RbButton>
        </form>
      </RbCard>

      {orgs.map((org) => (
        <RbCard key={org.id}>
          <div className="card-head">
            <div>
              <h2 className="card-title" style={{ marginBottom: "0.15rem" }}>
                {org.name}
              </h2>
              <p className="muted small">
                {org.id} · {org.agent_count} agent{org.agent_count === 1 ? "" : "s"} ·{" "}
                {org.user_count} user{org.user_count === 1 ? "" : "s"}
              </p>
            </div>
            <div className="btn-row">
              <button
                type="button"
                className="btn secondary small"
                onClick={() => setRevealed(revealed === org.id ? null : org.id)}
              >
                {revealed === org.id ? "Hide credentials" : "Show credentials"}
              </button>
              <button
                type="button"
                className="btn secondary small"
                onClick={() => setUserOrg(userOrg === org.id ? null : org.id)}
              >
                Add user
              </button>
            </div>
          </div>

          <div className="detail-grid" style={{ marginTop: "0.75rem" }}>
            <div>
              <span className="detail-label">Self-healing</span>
              <label className="checkbox-field">
                <input
                  type="checkbox"
                  checked={org.auto_repair_enabled}
                  onChange={(e) =>
                    patchOrg(org.id, { auto_repair_enabled: e.target.checked })
                  }
                />
                {org.auto_repair_enabled ? "Automatic" : "Off"}
              </label>
            </div>
            <div>
              <span className="detail-label">Gemini key</span>
              <span>{org.gemini_key_set ? "Configured" : "Not set"}</span>
            </div>
            <div>
              <span className="detail-label">Gateway</span>
              <span className="mono">{org.gateway_url}</span>
            </div>
            <div>
              <span className="detail-label">Created</span>
              <span>{new Date(org.created_at).toLocaleDateString()}</span>
            </div>
          </div>

          {revealed === org.id && (
            <div className="detail-grid" style={{ marginTop: "0.75rem" }}>
              <div>
                <span className="detail-label">Enrollment token (agents)</span>
                <span className="mono">{org.enrollment_token}</span>
              </div>
              <div>
                <span className="detail-label">Org API key</span>
                <span className="mono">{org.api_key}</span>
              </div>
              <div style={{ gridColumn: "1 / -1" }}>
                <span className="detail-label">Set / replace Gemini key</span>
                <GeminiKeyEditor onSave={(key) => patchOrg(org.id, { gemini_api_key: key })} />
              </div>
            </div>
          )}

          {userOrg === org.id && (
            <form onSubmit={addUser} className="inline-fields" style={{ marginTop: "0.75rem", alignItems: "flex-end" }}>
              <label className="field" style={{ flex: 2 }}>
                <span>Email</span>
                <input
                  type="email"
                  value={userEmail}
                  onChange={(e) => setUserEmail(e.target.value)}
                  required
                />
              </label>
              <label className="field" style={{ flex: 2 }}>
                <span>Password (min 8 chars)</span>
                <input
                  type="password"
                  value={userPassword}
                  onChange={(e) => setUserPassword(e.target.value)}
                  minLength={8}
                  required
                />
              </label>
              <label className="field compact">
                <span>Role</span>
                <select value={userRole} onChange={(e) => setUserRole(e.target.value)}>
                  <option value="org_admin">Org admin</option>
                  <option value="viewer">Viewer</option>
                </select>
              </label>
              <RbButton disabled={busy}>Add</RbButton>
            </form>
          )}
        </RbCard>
      ))}
    </div>
  );
}

function GeminiKeyEditor({ onSave }: { onSave: (key: string) => void }) {
  const [key, setKey] = useState("");
  return (
    <span style={{ display: "flex", gap: "0.5rem" }}>
      <input
        type="password"
        value={key}
        onChange={(e) => setKey(e.target.value)}
        placeholder="AIza…"
        style={{ flex: 1 }}
      />
      <button
        type="button"
        className="btn secondary small"
        onClick={() => {
          onSave(key);
          setKey("");
        }}
        disabled={!key}
      >
        Save
      </button>
    </span>
  );
}
