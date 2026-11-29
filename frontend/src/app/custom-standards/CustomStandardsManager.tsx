"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  clientOrgId,
  type Agent,
  type CustomStandard,
} from "@/lib/api";

interface BuiltinGroup {
  standard: string;
  policies: { id: string; name: string; description: string; control_ids: string[] }[];
}

export default function CustomStandardsManager() {
  const org = clientOrgId();
  const [list, setList] = useState<CustomStandard[]>([]);
  const [builtins, setBuiltins] = useState<BuiltinGroup[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selected, setSelected] = useState<CustomStandard | null>(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  // Create form
  const [newName, setNewName] = useState("");
  const [seedFrom, setSeedFrom] = useState("");

  const flatPolicies = useMemo(
    () => builtins.flatMap((g) => g.policies.map((p) => ({ ...p, standard: g.standard }))),
    [builtins]
  );

  const loadList = useCallback(async () => {
    try {
      const [cs, std, ag] = await Promise.all([
        api<CustomStandard[]>(`/orgs/${org}/custom-standards`),
        api<BuiltinGroup[]>(`/orgs/${org}/standards`).catch(() => []),
        api<Agent[]>(`/orgs/${org}/agents`).catch(() => []),
      ]);
      setList(cs);
      setBuiltins(std);
      setAgents(ag);
    } catch {
      setError("Could not load custom standards — is the backend running and are you signed in?");
    }
  }, [org]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  async function openDetail(id: string) {
    setError("");
    try {
      const cs = await api<CustomStandard>(`/orgs/${org}/custom-standards/${id}`);
      setSelected(cs);
    } catch {
      setError("Could not open that custom standard.");
    }
  }

  async function refreshSelected() {
    if (selected) await openDetail(selected.id);
    await loadList();
  }

  async function createStandard() {
    if (!newName.trim()) return;
    setBusy(true);
    setNotice("");
    setError("");
    try {
      const body: Record<string, unknown> = { name: newName.trim() };
      if (seedFrom) body.based_on = seedFrom;
      const cs = await api<CustomStandard>(`/orgs/${org}/custom-standards`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setNewName("");
      setSeedFrom("");
      setNotice(`Created "${cs.name}" with ${cs.policy_count} policies.`);
      await loadList();
      setSelected(cs);
    } catch {
      setError("Failed to create the custom standard.");
    } finally {
      setBusy(false);
    }
  }

  async function deleteStandard(cs: CustomStandard) {
    if (!confirm(`Delete "${cs.name}"? Assignments already deployed are not removed.`)) return;
    await api(`/orgs/${org}/custom-standards/${cs.id}`, { method: "DELETE" });
    if (selected?.id === cs.id) setSelected(null);
    await loadList();
  }

  return (
    <div>
      <h1 className="page-title">Custom Standards</h1>
      <p className="hero-sub" style={{ marginBottom: "1.25rem" }}>
        Build your own Windows baseline: pick from the {flatPolicies.length} built-in
        checks, clone one and tweak its thresholds, or author a brand-new check —
        then deploy the whole baseline to an agent or your fleet in one click.
      </p>

      {notice && <div className="toast">{notice}</div>}
      {error && <div className="toast error">{error}</div>}

      <div style={{ display: "grid", gridTemplateColumns: "minmax(280px, 360px) 1fr", gap: "1.25rem", alignItems: "start" }}>
        {/* Left: list + create */}
        <div>
          <div className="card">
            <h2 style={{ textTransform: "none", color: "var(--text)", fontSize: "1rem" }}>
              New baseline
            </h2>
            <input
              className="std-agent-select"
              style={{ width: "100%", marginTop: "0.5rem" }}
              placeholder="Name (e.g. Acme Windows Baseline)"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
            />
            <select
              className="std-agent-select"
              style={{ width: "100%", marginTop: "0.5rem" }}
              value={seedFrom}
              onChange={(e) => setSeedFrom(e.target.value)}
            >
              <option value="">Start empty</option>
              {builtins.map((g) => (
                <option key={g.standard} value={g.standard}>
                  Seed from {g.standard} ({g.policies.length})
                </option>
              ))}
            </select>
            <button
              className="btn"
              style={{ marginTop: "0.6rem", width: "100%" }}
              disabled={busy || !newName.trim()}
              onClick={createStandard}
            >
              {busy ? "Creating…" : "Create"}
            </button>
          </div>

          {list.map((cs) => (
            <div
              key={cs.id}
              className="card"
              style={{
                cursor: "pointer",
                borderColor: selected?.id === cs.id ? "var(--accent)" : undefined,
              }}
              onClick={() => openDetail(cs.id)}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div>
                  <h3 style={{ margin: 0 }}>{cs.name}</h3>
                  <p className="muted small">
                    {cs.policy_count} policies{cs.based_on ? ` · from ${cs.based_on}` : ""}
                  </p>
                </div>
                <button
                  className="btn secondary small"
                  onClick={(e) => {
                    e.stopPropagation();
                    deleteStandard(cs);
                  }}
                >
                  Delete
                </button>
              </div>
            </div>
          ))}
          {list.length === 0 && (
            <p className="muted small" style={{ padding: "0.5rem" }}>
              No custom standards yet — create one above.
            </p>
          )}
        </div>

        {/* Right: detail */}
        <div>
          {selected ? (
            <CustomStandardDetail
              org={org}
              standard={selected}
              builtins={builtins}
              flatPolicies={flatPolicies}
              agents={agents}
              onChange={refreshSelected}
              onNotice={setNotice}
              onError={setError}
            />
          ) : (
            <div className="card">
              <p className="muted">Select a custom standard on the left, or create one, to edit its checks and deploy it.</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function CustomStandardDetail({
  org,
  standard,
  builtins,
  flatPolicies,
  agents,
  onChange,
  onNotice,
  onError,
}: {
  org: string;
  standard: CustomStandard;
  builtins: BuiltinGroup[];
  flatPolicies: { id: string; name: string; standard: string }[];
  agents: Agent[];
  onChange: () => void;
  onNotice: (s: string) => void;
  onError: (s: string) => void;
}) {
  const [tab, setTab] = useState<"members" | "add" | "clone" | "author" | "deploy">("members");
  const memberIds = new Set((standard.policies || []).map((p) => p.id));

  return (
    <div className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <h2 style={{ textTransform: "none", color: "var(--text)", fontSize: "1.1rem", margin: 0 }}>
            {standard.name}
          </h2>
          <p className="muted small">{standard.policy_count} policies</p>
        </div>
      </div>

      <div className="btn-row" style={{ display: "flex", gap: "0.4rem", margin: "0.75rem 0", flexWrap: "wrap" }}>
        {(["members", "add", "clone", "author", "deploy"] as const).map((t) => (
          <button
            key={t}
            className={`btn ${tab === t ? "" : "secondary"} small`}
            onClick={() => setTab(t)}
            style={{ textTransform: "capitalize" }}
          >
            {t}
          </button>
        ))}
      </div>

      {tab === "members" && (
        <ul className="policy-list">
          {(standard.policies || []).map((p) => (
            <li key={p.id}>
              <div>
                <h3>
                  {p.name}{" "}
                  {p.custom && <span className="badge">custom</span>}
                </h3>
                <p className="muted small">
                  {p.standard} · {p.control_ids.join(", ") || "—"}
                  {p.criteria && Object.keys(p.criteria).length > 0
                    ? ` · ${JSON.stringify(p.criteria)}`
                    : ""}
                </p>
              </div>
              <button
                className="btn secondary small"
                onClick={async () => {
                  await api(`/orgs/${org}/custom-standards/${standard.id}/members/${p.id}`, {
                    method: "DELETE",
                  });
                  onChange();
                }}
              >
                Remove
              </button>
            </li>
          ))}
          {(standard.policies || []).length === 0 && (
            <p className="muted small">No policies yet — add, clone, or author checks.</p>
          )}
        </ul>
      )}

      {tab === "add" && (
        <AddMembers
          org={org}
          standard={standard}
          builtins={builtins}
          memberIds={memberIds}
          onChange={onChange}
        />
      )}

      {tab === "clone" && (
        <ClonePolicy
          org={org}
          standard={standard}
          flatPolicies={flatPolicies}
          onChange={onChange}
          onNotice={onNotice}
          onError={onError}
        />
      )}

      {tab === "author" && (
        <AuthorPolicy
          org={org}
          standard={standard}
          onChange={onChange}
          onNotice={onNotice}
          onError={onError}
        />
      )}

      {tab === "deploy" && (
        <DeployStandard org={org} standard={standard} agents={agents} onNotice={onNotice} onError={onError} />
      )}
    </div>
  );
}

function AddMembers({
  org,
  standard,
  builtins,
  memberIds,
  onChange,
}: {
  org: string;
  standard: CustomStandard;
  builtins: BuiltinGroup[];
  memberIds: Set<string>;
  onChange: () => void;
}) {
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const toggle = (id: string) =>
    setPicked((s) => {
      const n = new Set(s);
      n.has(id) ? n.delete(id) : n.add(id);
      return n;
    });

  return (
    <div>
      <p className="muted small" style={{ marginBottom: "0.5rem" }}>
        Pick built-in checks to add to this baseline.
      </p>
      <div style={{ maxHeight: 360, overflowY: "auto", border: "1px solid var(--border)", borderRadius: 8, padding: "0.5rem" }}>
        {builtins.map((g) => (
          <div key={g.standard} style={{ marginBottom: "0.5rem" }}>
            <div className="nav-section" style={{ margin: "0.25rem 0" }}>{g.standard}</div>
            {g.policies.map((p) => {
              const already = memberIds.has(p.id);
              return (
                <label key={p.id} style={{ display: "flex", gap: "0.5rem", alignItems: "center", padding: "0.15rem 0", opacity: already ? 0.5 : 1 }}>
                  <input
                    type="checkbox"
                    disabled={already}
                    checked={already || picked.has(p.id)}
                    onChange={() => toggle(p.id)}
                  />
                  <span className="small">{p.name}{already ? " (in baseline)" : ""}</span>
                </label>
              );
            })}
          </div>
        ))}
      </div>
      <button
        className="btn"
        style={{ marginTop: "0.6rem" }}
        disabled={picked.size === 0}
        onClick={async () => {
          await api(`/orgs/${org}/custom-standards/${standard.id}/members`, {
            method: "POST",
            body: JSON.stringify({ policy_ids: [...picked] }),
          });
          setPicked(new Set());
          onChange();
        }}
      >
        Add {picked.size} selected
      </button>
    </div>
  );
}

function ClonePolicy({
  org,
  standard,
  flatPolicies,
  onChange,
  onNotice,
  onError,
}: {
  org: string;
  standard: CustomStandard;
  flatPolicies: { id: string; name: string; standard: string }[];
  onChange: () => void;
  onNotice: (s: string) => void;
  onError: (s: string) => void;
}) {
  const [source, setSource] = useState("");
  const [name, setName] = useState("");
  const [criteria, setCriteria] = useState("{\n  \n}");
  const [busy, setBusy] = useState(false);

  return (
    <div>
      <p className="muted small" style={{ marginBottom: "0.5rem" }}>
        Copy a built-in check into a private, editable version — change its
        thresholds (the criteria JSON) without touching the shared library.
      </p>
      <select
        className="std-agent-select"
        style={{ width: "100%" }}
        value={source}
        onChange={(e) => setSource(e.target.value)}
      >
        <option value="">Choose a check to clone…</option>
        {flatPolicies.map((p) => (
          <option key={p.id} value={p.id}>
            {p.standard} — {p.name}
          </option>
        ))}
      </select>
      <input
        className="std-agent-select"
        style={{ width: "100%", marginTop: "0.5rem" }}
        placeholder="New name (optional)"
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
      <label className="muted small" style={{ display: "block", marginTop: "0.5rem" }}>
        Criteria overrides (JSON)
      </label>
      <textarea
        className="code-area"
        style={{ width: "100%", minHeight: 100, fontFamily: "monospace" }}
        value={criteria}
        onChange={(e) => setCriteria(e.target.value)}
      />
      <button
        className="btn"
        style={{ marginTop: "0.6rem" }}
        disabled={busy || !source}
        onClick={async () => {
          setBusy(true);
          onError("");
          let parsed: Record<string, unknown> = {};
          try {
            parsed = criteria.trim() ? JSON.parse(criteria) : {};
          } catch {
            onError("Criteria must be valid JSON.");
            setBusy(false);
            return;
          }
          try {
            await api(`/orgs/${org}/custom-standards/${standard.id}/clone`, {
              method: "POST",
              body: JSON.stringify({
                source_policy_id: source,
                name: name || undefined,
                criteria: parsed,
              }),
            });
            onNotice("Cloned into an editable, org-owned check.");
            setSource("");
            setName("");
            setCriteria("{\n  \n}");
            onChange();
          } catch {
            onError("Clone failed — check the source and criteria.");
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? "Cloning…" : "Clone with overrides"}
      </button>
    </div>
  );
}

function AuthorPolicy({
  org,
  standard,
  onChange,
  onNotice,
  onError,
}: {
  org: string;
  standard: CustomStandard;
  onChange: () => void;
  onNotice: (s: string) => void;
  onError: (s: string) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [templateId, setTemplateId] = useState("");
  const [controls, setControls] = useState("");
  const [criteria, setCriteria] = useState("{\n  \n}");
  const [busy, setBusy] = useState(false);

  return (
    <div>
      <p className="muted small" style={{ marginBottom: "0.5rem" }}>
        Register a brand-new check. Point it at a probe template the gateway
        serves (generate one first in AI Studio, then use its template id here).
      </p>
      <input className="std-agent-select" style={{ width: "100%" }} placeholder="Check name" value={name} onChange={(e) => setName(e.target.value)} />
      <input className="std-agent-select" style={{ width: "100%", marginTop: "0.5rem" }} placeholder="Description" value={description} onChange={(e) => setDescription(e.target.value)} />
      <input className="std-agent-select" style={{ width: "100%", marginTop: "0.5rem" }} placeholder="Probe template id (e.g. ps_screen_lock_timeout)" value={templateId} onChange={(e) => setTemplateId(e.target.value)} />
      <input className="std-agent-select" style={{ width: "100%", marginTop: "0.5rem" }} placeholder="Control ids, comma-separated (optional)" value={controls} onChange={(e) => setControls(e.target.value)} />
      <label className="muted small" style={{ display: "block", marginTop: "0.5rem" }}>Criteria (JSON)</label>
      <textarea className="code-area" style={{ width: "100%", minHeight: 100, fontFamily: "monospace" }} value={criteria} onChange={(e) => setCriteria(e.target.value)} />
      <button
        className="btn"
        style={{ marginTop: "0.6rem" }}
        disabled={busy || !name || !templateId}
        onClick={async () => {
          setBusy(true);
          onError("");
          let parsed: Record<string, unknown> = {};
          try {
            parsed = criteria.trim() ? JSON.parse(criteria) : {};
          } catch {
            onError("Criteria must be valid JSON.");
            setBusy(false);
            return;
          }
          try {
            await api(`/orgs/${org}/custom-standards/${standard.id}/policies`, {
              method: "POST",
              body: JSON.stringify({
                name,
                description,
                template_id: templateId,
                criteria: parsed,
                control_ids: controls.split(",").map((c) => c.trim()).filter(Boolean),
              }),
            });
            onNotice("Authored a new org-owned check.");
            setName("");
            setDescription("");
            setTemplateId("");
            setControls("");
            setCriteria("{\n  \n}");
            onChange();
          } catch {
            onError("Author failed — check the template id exists on the gateway.");
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? "Saving…" : "Author check"}
      </button>
    </div>
  );
}

function DeployStandard({
  org,
  standard,
  agents,
  onNotice,
  onError,
}: {
  org: string;
  standard: CustomStandard;
  agents: Agent[];
  onNotice: (s: string) => void;
  onError: (s: string) => void;
}) {
  const [agentId, setAgentId] = useState("");
  const [busy, setBusy] = useState(false);

  return (
    <div>
      <p className="muted small" style={{ marginBottom: "0.5rem" }}>
        Deploy all {standard.policy_count} policies. Agents run them on their next
        poll. Re-deploying is safe — it won&apos;t stack duplicates.
      </p>
      <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
        <select className="std-agent-select" value={agentId} onChange={(e) => setAgentId(e.target.value)}>
          <option value="">All agents (fleet)</option>
          {agents.map((a) => (
            <option key={a.id} value={a.id}>
              {a.hostname}
            </option>
          ))}
        </select>
        <button
          className="btn"
          disabled={busy || standard.policy_count === 0}
          onClick={async () => {
            setBusy(true);
            onError("");
            try {
              const res = await api<{ assigned: number }>(
                `/orgs/${org}/assignments/by-custom-standard`,
                {
                  method: "POST",
                  body: JSON.stringify({
                    custom_standard_id: standard.id,
                    agent_id: agentId || null,
                  }),
                }
              );
              const where = agentId
                ? agents.find((a) => a.id === agentId)?.hostname || "the selected agent"
                : "the whole fleet";
              onNotice(`Deployed ${res.assigned} policies to ${where}.`);
            } catch {
              onError("Deploy failed.");
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy ? "Deploying…" : `Deploy all ${standard.policy_count}`}
        </button>
      </div>
    </div>
  );
}
