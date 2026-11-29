"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { motion, AnimatePresence } from "framer-motion";
import HeroSection from "@/components/HeroSection";
import RbCard from "@/components/RbCard";
import RbButton from "@/components/RbButton";
import type { GeneratePoliciesResult, GatewayHealth, StandardInfo } from "@/lib/gateway";
import { FALLBACK_STANDARDS, gateway } from "@/lib/gateway";
import { loadSettings, type AppSettings } from "@/lib/settings";
import { api, clientOrgId } from "@/lib/api";

const EXAMPLES = [
  "create a policy for minimum password length on Windows 11",
  "create a policy for BitLocker disk encryption on Windows endpoints",
  "generate 2 policies related to Active Directory password policy",
];

export default function PolicyStudio() {
  const [prompt, setPrompt] = useState(EXAMPLES[0]);
  const [count, setCount] = useState(2);
  const [saveToDisk, setSaveToDisk] = useState(true);
  const [standard, setStandard] = useState("ISO27001");
  const [standards, setStandards] = useState<StandardInfo[]>(FALLBACK_STANDARDS);
  const [result, setResult] = useState<GeneratePoliciesResult | null>(null);
  const [health, setHealth] = useState<GatewayHealth | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [appSettings, setAppSettings] = useState<AppSettings | null>(null);

  const isGrok = appSettings?.llmProvider === "grok";
  const providerLabel = isGrok ? "Grok" : "Gemini";
  const activeModel = isGrok ? appSettings?.grokModel : appSettings?.geminiModel;
  const activeKey = isGrok ? appSettings?.grokApiKey : appSettings?.geminiApiKey;
  // Only judge the key once settings have loaded on the client, so we don't
  // flash a "no key" error during the first (settings-less) render.
  const needsKey = appSettings != null && !activeKey;

  useEffect(() => {
    setAppSettings(loadSettings());
    gateway<StandardInfo[]>("/v1/standards")
      .then((list) => list.length && setStandards(list))
      .catch(() => null);
  }, []);

  async function generate() {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const h = await gateway<GatewayHealth>("/health");
      setHealth(h);
      const data = await gateway<GeneratePoliciesResult>("/v1/generate_policies", {
        method: "POST",
        body: JSON.stringify({
          prompt,
          count,
          save_to_disk: saveToDisk,
          standard,
        }),
      });
      setResult(data);
      if (saveToDisk) {
        await api(`/orgs/${clientOrgId()}/policies/reload`, {
          method: "POST",
        }).catch(() => null);
      }
      if (data.policies[0]) setExpanded(data.policies[0].policy_id);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Generation failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <HeroSection
        badge={providerLabel}
        title="AI Policy Studio"
        subtitle="Generate compliance policies and PowerShell probes for ten standards — ISO 27001 through NIST SP 800-53. Set your API key in Settings."
      />

      <div className={`studio-banner ${isGrok ? "grok" : "gemini"}`}>
        <span>
          Provider: <strong>{providerLabel}</strong>
          {activeModel && <> · {activeModel}</>}
        </span>
        <RbButton href="/settings" variant="secondary" size="small">
          Change in Settings
        </RbButton>
      </div>

      {needsKey && (
        <div className="toast error">
          No {providerLabel} API key is set.{" "}
          <Link href="/settings">Add your key in Settings</Link>.
        </div>
      )}

      <RbCard>
        <h2 className="card-title">Generate policies & templates</h2>
        <label className="field">
          <span>Prompt</span>
          <textarea
            rows={4}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
          />
        </label>
        <div className="chip-row">
          {EXAMPLES.map((ex) => (
            <button
              key={ex}
              type="button"
              className="chip"
              onClick={() => setPrompt(ex)}
            >
              {ex.slice(0, 48)}…
            </button>
          ))}
        </div>
        <div className="inline-fields">
          <label className="field compact">
            <span>Count</span>
            <input
              type="number"
              min={1}
              max={5}
              value={count}
              onChange={(e) => setCount(Number(e.target.value))}
            />
          </label>
          <label className="field compact">
            <span>Standard</span>
            <select
              value={standard}
              onChange={(e) => setStandard(e.target.value)}
            >
              {standards.map((s) => (
                <option key={s.key} value={s.key}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>
          <label className="checkbox-field">
            <input
              type="checkbox"
              checked={saveToDisk}
              onChange={(e) => setSaveToDisk(e.target.checked)}
            />
            Save YAML + PowerShell to disk
          </label>
        </div>
        <p className="muted small">
          {providerLabel} generates policies aligned with{" "}
          {standards.find((s) => s.key === standard)?.label ?? standard} and validates
          every PowerShell probe before it can be saved.
        </p>
        <div className="generate-row">
          <RbButton
            onClick={generate}
            disabled={busy || needsKey}
            className="generate-btn"
          >
            {busy ? `Generating with ${providerLabel}…` : `Generate with ${providerLabel}`}
          </RbButton>
        </div>
        {health && (
          <p className="muted small">
            Model: {result?.model || activeModel || health.gemini_model}
            {result?.llm_provider && ` · via ${result.llm_provider}`}
          </p>
        )}
        {error && <div className="toast error">{error}</div>}
      </RbCard>

      <AnimatePresence>
        {result && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
          >
            {result.notes && <div className="toast">{result.notes}</div>}
            <p className="muted small" style={{ marginBottom: "1rem" }}>
              {result.standard && <>Standard: {result.standard} · </>}
              Generated with {result.llm_provider === "grok" ? "Grok" : result.llm_provider === "gemini" ? "Gemini" : providerLabel}
            </p>
            {result.policies.map((p, i) => (
              <RbCard key={p.policy_id} delay={i * 0.06}>
                <button
                  type="button"
                  className="accordion-head"
                  onClick={() =>
                    setExpanded(expanded === p.policy_id ? null : p.policy_id)
                  }
                >
                  <div>
                    <h3>{p.policy_name}</h3>
                    <p className="muted small">
                      {p.policy_id} · {p.control_ids.join(", ")} · {p.template_id}
                    </p>
                  </div>
                  <span>{expanded === p.policy_id ? "−" : "+"}</span>
                </button>
                <AnimatePresence>
                  {expanded === p.policy_id && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: "auto", opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      className="accordion-body"
                    >
                      <h4>Policy YAML</h4>
                      <pre className="code-block">{p.policy_yaml}</pre>
                      <h4>PowerShell — {p.template_id}</h4>
                      <pre className="code-block">{p.powershell_script}</pre>
                      {p.saved_policy_path && (
                        <p className="muted small">Saved: {p.saved_policy_path}</p>
                      )}
                    </motion.div>
                  )}
                </AnimatePresence>
              </RbCard>
            ))}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
