"use client";

import { useCallback, useEffect, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import Link from "next/link";
import HeroSection from "@/components/HeroSection";
import AnimatedCard from "@/components/AnimatedCard";
import {
  gateway,
  type PolicyFile,
  type TemplateDetail,
  type TemplateMeta,
} from "@/lib/gateway";
import { api, clientOrgId, type Policy } from "@/lib/api";

type Tab = "policies" | "templates";

export default function CatalogBrowser() {
  const [tab, setTab] = useState<Tab>("policies");
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [templates, setTemplates] = useState<TemplateMeta[]>([]);
  const [selectedPolicy, setSelectedPolicy] = useState<PolicyFile | null>(null);
  const [selectedTemplate, setSelectedTemplate] = useState<TemplateDetail | null>(
    null
  );
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [p, t] = await Promise.all([
        api<Policy[]>(`/v1/orgs/${clientOrgId()}/policies`),
        gateway<TemplateMeta[]>("/v1/templates"),
      ]);
      setPolicies(p);
      setTemplates(t);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function openPolicy(id: string) {
    const detail = await gateway<PolicyFile>(`/v1/policy_files/${id}`);
    setSelectedPolicy(detail);
    setSelectedTemplate(null);
  }

  async function openTemplate(id: string) {
    const detail = await gateway<TemplateDetail>(`/v1/templates/${id}`);
    setSelectedTemplate(detail);
    setSelectedPolicy(null);
  }

  return (
    <div>
      <HeroSection
        badge="Policy catalog"
        title="Policies & Templates"
        subtitle="Browse all compliance packs from the control plane and PowerShell probes from the gateway."
      />

      <div className="tab-bar">
        {(["policies", "templates"] as Tab[]).map((t) => (
          <button
            key={t}
            type="button"
            className={tab === t ? "tab active" : "tab"}
            onClick={() => setTab(t)}
          >
            {t === "policies" ? `Policies (${policies.length})` : `Templates (${templates.length})`}
          </button>
        ))}
        <Link href="/studio" className="btn small" style={{ marginLeft: "auto" }}>
          + Generate new
        </Link>
      </div>

      <div className="split-grid">
        <AnimatedCard>
          {loading ? (
            <p className="muted">Loading…</p>
          ) : tab === "policies" ? (
            <ul className="file-list">
              {policies.map((p, i) => (
                <motion.li
                  key={p.id}
                  className="file-item"
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: i * 0.03 }}
                >
                  <button
                    type="button"
                    className="file-btn"
                    onClick={() => openPolicy(p.id)}
                  >
                    <strong>{p.name}</strong>
                    <span className="muted small">
                      {p.control_ids.join(", ")} · v{p.version}
                    </span>
                  </button>
                  <Link href={`/policies/${p.id}`} className="btn secondary small">
                    Assign
                  </Link>
                </motion.li>
              ))}
            </ul>
          ) : (
            <ul className="file-list">
              {templates.map((t, i) => (
                <motion.li
                  key={t.id}
                  className="file-item"
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: i * 0.03 }}
                >
                  <button
                    type="button"
                    className="file-btn"
                    onClick={() => openTemplate(t.id)}
                  >
                    <strong>{t.id}</strong>
                    <span className="muted small">
                      {t.shell} · {t.line_count} lines
                    </span>
                  </button>
                </motion.li>
              ))}
            </ul>
          )}
        </AnimatedCard>

        <AnimatedCard delay={0.06}>
          <AnimatePresence mode="wait">
            {selectedPolicy ? (
              <motion.div
                key={selectedPolicy.id}
                initial={{ opacity: 0, x: 12 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0 }}
              >
                <h2>{selectedPolicy.id}</h2>
                <pre className="code-block">{selectedPolicy.content}</pre>
              </motion.div>
            ) : selectedTemplate ? (
              <motion.div
                key={selectedTemplate.id}
                initial={{ opacity: 0, x: 12 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0 }}
              >
                <h2>{selectedTemplate.id}</h2>
                <pre className="code-block">{selectedTemplate.content}</pre>
              </motion.div>
            ) : (
              <motion.p
                key="empty"
                className="muted"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
              >
                Select a {tab === "policies" ? "policy" : "template"} to preview.
              </motion.p>
            )}
          </AnimatePresence>
        </AnimatedCard>
      </div>
    </div>
  );
}
