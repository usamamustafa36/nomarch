"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { motion } from "motion/react";
import { api, clientOrgId, type Dashboard, type Run } from "@/lib/api";
import CountUp from "@/components/reactbits/CountUp/CountUp";
import RbButton from "@/components/RbButton";
import RbCard from "@/components/RbCard";
import EmptyState from "@/components/EmptyState";

function relTime(iso?: string | null): string {
  if (!iso) return "—";
  const s = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

export default function DashboardLanding({ dashboard }: { dashboard: Dashboard }) {
  const online = dashboard.agents_online > 0;
  const liveLabel = online
    ? `${dashboard.agents_online} agent${dashboard.agents_online === 1 ? "" : "s"} online — live`
    : "Waiting for agents";

  return (
    <div className="dash-landing">
      {/* header */}
      <div className="dash-top">
        <div>
          <motion.span
            className={`live-pill ${online ? "" : "offline"}`}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
          >
            <span className="live-dot" />
            {liveLabel}
          </motion.span>
          <motion.h1
            className="dash-headline"
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.05 }}
          >
            Control plane
          </motion.h1>
          <motion.p
            className="dash-lead"
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.1 }}
          >
            Live compliance across your Windows fleet — verified, drift-tracked, and
            self-healing.
          </motion.p>
        </div>
        <div className="dash-top-cta">
          <RbButton href="/studio">AI Studio</RbButton>
          <RbButton href="/agents" variant="secondary">Fleet</RbButton>
        </div>
      </div>

      {(dashboard.repairs_needing_review ?? 0) > 0 && (
        <div className="toast error" style={{ marginTop: "1rem" }}>
          Self-healing exhausted its repair budget on {dashboard.repairs_needing_review}{" "}
          polic{dashboard.repairs_needing_review === 1 ? "y" : "ies"} —{" "}
          <Link href="/healing">review them now</Link>.
        </div>
      )}

      {/* ring + stat tiles */}
      <section className="dash-grid">
        <ComplianceRing dashboard={dashboard} />
        <div className="stat-tiles">
          <StatTile
            label="Agents online"
            value={dashboard.agents_online}
            suffix={`/${dashboard.agent_count}`}
            tone="cyan"
            spark={dashboard.agent_count ? dashboard.agents_online / dashboard.agent_count : 0}
          />
          <StatTile label="Total runs" value={dashboard.total_runs} tone="violet" spark={1} />
          <StatTile
            label="Passed checks"
            value={dashboard.compliant_runs}
            tone="green"
            spark={
              dashboard.total_runs ? dashboard.compliant_runs / dashboard.total_runs : 0
            }
          />
          <StatTile
            label="Open issues"
            value={dashboard.non_compliant_runs}
            tone="red"
            spark={
              dashboard.total_runs ? dashboard.non_compliant_runs / dashboard.total_runs : 0
            }
          />
        </div>
      </section>

      {/* standards + activity */}
      <section className="dash-split">
        <RbCard>
          <h2 className="card-title">Compliance by standard</h2>
          {(dashboard.by_standard?.length ?? 0) > 0 ? (
            <div className="standard-bars">
              {dashboard.by_standard!.map((s) => {
                const total = s.compliant + s.non_compliant + s.partial;
                const pct = total ? Math.round((s.compliant / total) * 100) : 0;
                return (
                  <div key={s.standard} className="standard-bar-row">
                    <span className="standard-bar-label">{s.standard}</span>
                    <div className="standard-bar-track">
                      <div className="standard-bar-fill ok" style={{ width: `${total ? (s.compliant / total) * 100 : 0}%` }} />
                      <div className="standard-bar-fill warn" style={{ width: `${total ? (s.partial / total) * 100 : 0}%` }} />
                      <div className="standard-bar-fill bad" style={{ width: `${total ? (s.non_compliant / total) * 100 : 0}%` }} />
                    </div>
                    <span className="standard-bar-pct">{pct}%</span>
                  </div>
                );
              })}
            </div>
          ) : (
            <EmptyState
              glyph="◇"
              title="No compliance data yet"
              hint="Assign a standard to an agent and its checks will chart here."
            />
          )}
        </RbCard>

        <ActivityFeed />
      </section>

      <section className="dash-actions">
        <RbCard>
          <h2 className="card-title">Quick actions</h2>
          <div className="quick-links">
            <RbButton href="/templates" variant="secondary">Template catalog</RbButton>
            <RbButton href="/standards" variant="secondary">Standards</RbButton>
            <RbButton href="/findings" variant="secondary">Findings</RbButton>
            <RbButton href="/healing" variant="secondary">Self-Healing</RbButton>
            <RbButton href="/settings" variant="secondary">Settings</RbButton>
          </div>
        </RbCard>
      </section>
    </div>
  );
}

function ComplianceRing({ dashboard }: { dashboard: Dashboard }) {
  const pct = Math.max(0, Math.min(100, dashboard.compliance_score));
  const R = 82;
  const C = 2 * Math.PI * R;
  const offset = C * (1 - pct / 100);
  return (
    <motion.div
      className="ring-card"
      initial={{ opacity: 0, scale: 0.96 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
    >
      <span className="ring-eyebrow">FLEET COMPLIANCE</span>
      <div className="ring-wrap">
        <svg viewBox="0 0 200 200" className="ring-svg">
          <defs>
            <linearGradient id="ringgrad" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#2ee6c6" />
              <stop offset="100%" stopColor="#7c6cff" />
            </linearGradient>
          </defs>
          <circle cx="100" cy="100" r={R} className="ring-track" />
          <motion.circle
            cx="100"
            cy="100"
            r={R}
            className="ring-prog"
            strokeDasharray={C}
            initial={{ strokeDashoffset: C }}
            animate={{ strokeDashoffset: offset }}
            transition={{ duration: 1.4, ease: [0.22, 1, 0.36, 1], delay: 0.2 }}
            transform="rotate(-90 100 100)"
          />
        </svg>
        <div className="ring-center">
          <strong><CountUp to={pct} duration={1.6} />%</strong>
          <span>{dashboard.latest_compliant}/{dashboard.latest_states} states</span>
        </div>
      </div>
      <div className="ring-legend">
        <span><i className="dot ok" /> Compliant</span>
        <span><i className="dot warn" /> Partial</span>
        <span><i className="dot bad" /> Non-compliant</span>
      </div>
    </motion.div>
  );
}

function StatTile({
  label,
  value,
  suffix = "",
  tone,
  spark,
}: {
  label: string;
  value: number;
  suffix?: string;
  tone: string;
  spark: number;
}) {
  return (
    <motion.div
      className={`stat-tile tone-${tone}`}
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      whileHover={{ y: -4 }}
      transition={{ type: "spring", stiffness: 260, damping: 20 }}
    >
      <span className="stat-tile-label">{label}</span>
      <span className="stat-tile-value">
        <CountUp to={value} duration={1.4} />
        {suffix && <span className="stat-tile-suffix">{suffix}</span>}
      </span>
      <span className="stat-tile-bar">
        <span style={{ width: `${Math.round(Math.max(0, Math.min(1, spark)) * 100)}%` }} />
      </span>
    </motion.div>
  );
}

function ActivityFeed() {
  const [runs, setRuns] = useState<Run[] | null>(null);
  useEffect(() => {
    let live = true;
    const load = () =>
      api<Run[]>(`/orgs/${clientOrgId()}/runs`)
        .then((r) => live && setRuns(r.slice(0, 8)))
        .catch(() => live && setRuns([]));
    load();
    const t = setInterval(load, 10000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, []);

  return (
    <RbCard>
      <div className="card-head">
        <h2 className="card-title" style={{ margin: 0 }}>Live activity</h2>
        <span className="feed-live"><span className="live-dot" /> streaming</span>
      </div>
      {runs === null ? (
        <p className="muted small" style={{ padding: "0.5rem" }}>Loading…</p>
      ) : runs.length === 0 ? (
        <EmptyState
          glyph="⧗"
          title="No activity yet"
          hint="Once agents run checks, results stream in here in real time."
        />
      ) : (
        <ul className="feed">
          {runs.map((r) => (
            <li key={r.id} className="feed-row">
              <span className={`feed-dot ${r.status}`} />
              <span className="feed-host">{r.agent_hostname || r.agent_id.slice(0, 8)}</span>
              <span className="feed-policy mono">{r.policy_id}</span>
              <span className={`badge ${r.status}`}>{r.status.replace("_", " ")}</span>
              <span className="feed-time">{relTime(r.started_at)}</span>
            </li>
          ))}
        </ul>
      )}
    </RbCard>
  );
}
