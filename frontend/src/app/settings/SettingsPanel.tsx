"use client";

import { useEffect, useState } from "react";
import HeroSection from "@/components/HeroSection";
import RbCard from "@/components/RbCard";
import RbButton from "@/components/RbButton";
import { loadSettings, saveSettings, type AppSettings } from "@/lib/settings";
import type { GatewayHealth } from "@/lib/gateway";
import { gateway } from "@/lib/gateway";

export default function SettingsPanel() {
  const [settings, setSettings] = useState<AppSettings>(loadSettings());
  const [health, setHealth] = useState<GatewayHealth | null>(null);
  const [testResult, setTestResult] = useState("");
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    gateway<GatewayHealth>("/health").then(setHealth).catch(() => null);
  }, [settings.geminiApiKey, settings.grokApiKey, settings.llmProvider]);

  function update<K extends keyof AppSettings>(key: K, value: AppSettings[K]) {
    setSettings((s) => ({ ...s, [key]: value }));
    setSaved(false);
  }

  function handleSave() {
    saveSettings(settings);
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }

  async function testLlm() {
    // Persist first so the gateway call carries the current provider/key headers.
    saveSettings(settings);
    setTestResult("Testing…");
    try {
      const r = await gateway<{ available: boolean; model: string; provider: string }>(
        "/v1/llm/test",
        { method: "POST" }
      );
      setTestResult(
        r.available
          ? `✓ ${r.provider} ready (${r.model})`
          : `✗ ${r.provider} not available — check API key`
      );
    } catch (e) {
      setTestResult(e instanceof Error ? e.message : "Test failed");
    }
  }

  const isGrok = settings.llmProvider === "grok";

  return (
    <div>
      <HeroSection
        badge="Configuration"
        title="Settings"
        subtitle="Choose your LLM provider (Gemini or Grok) and key for AI Studio."
      />

      <div className="settings-grid">
        <RbCard>
          <h2 className="card-title">LLM Provider</h2>
          <p className="card-desc">
            Policy generation and self-healing call the provider you pick, with
            your key. Stored in your browser only.
          </p>
          <label className="field">
            <span>Provider</span>
            <select
              value={settings.llmProvider}
              onChange={(e) => update("llmProvider", e.target.value as AppSettings["llmProvider"])}
            >
              <option value="gemini">Google Gemini</option>
              <option value="grok">xAI Grok</option>
            </select>
          </label>

          {isGrok ? (
            <>
              <p className="card-desc">
                Get a key from{" "}
                <a href="https://console.x.ai" target="_blank" rel="noreferrer">
                  console.x.ai
                </a>
                .
              </p>
              <label className="field">
                <span>xAI API Key</span>
                <input
                  type="password"
                  value={settings.grokApiKey}
                  onChange={(e) => update("grokApiKey", e.target.value)}
                  placeholder="xai-…"
                  autoComplete="off"
                />
              </label>
              <label className="field">
                <span>Model</span>
                <select
                  value={settings.grokModel}
                  onChange={(e) => update("grokModel", e.target.value)}
                >
                  <option value="grok-4.5">grok-4.5 (recommended)</option>
                  <option value="grok-4.3">grok-4.3</option>
                </select>
              </label>
            </>
          ) : (
            <>
              <p className="card-desc">
                Get a key from{" "}
                <a href="https://aistudio.google.com/apikey" target="_blank" rel="noreferrer">
                  Google AI Studio
                </a>
                .
              </p>
              <label className="field">
                <span>Gemini API Key</span>
                <input
                  type="password"
                  value={settings.geminiApiKey}
                  onChange={(e) => update("geminiApiKey", e.target.value)}
                  placeholder="AIza…"
                  autoComplete="off"
                />
              </label>
              <label className="field">
                <span>Model</span>
                <select
                  value={settings.geminiModel}
                  onChange={(e) => update("geminiModel", e.target.value)}
                >
                  <option value="gemini-2.0-flash">gemini-2.0-flash (recommended)</option>
                  <option value="gemini-1.5-flash">gemini-1.5-flash</option>
                  <option value="gemini-1.5-pro">gemini-1.5-pro</option>
                </select>
              </label>
            </>
          )}

          <div className="btn-row">
            <RbButton onClick={handleSave}>
              {saved ? "Saved ✓" : "Save settings"}
            </RbButton>
            <RbButton variant="secondary" onClick={testLlm}>
              Test {isGrok ? "Grok" : "Gemini"}
            </RbButton>
          </div>
          {testResult && <p className="test-result">{testResult}</p>}
        </RbCard>

        {health && (
          <RbCard delay={0.06} className="status-card">
            <h2 className="card-title">System status</h2>
            <div className="status-grid">
              <StatusPill label="Standards" value={String(health.standards ?? 10)} ok />
              <StatusPill
                label={health.llm_provider || "LLM"}
                value={health.llm_model || health.gemini_model || "—"}
                ok={health.llm_available ?? health.gemini_available}
              />
              <StatusPill label="Policies" value={String(health.policies_loaded)} ok />
            </div>
          </RbCard>
        )}
      </div>
    </div>
  );
}

function StatusPill({
  label,
  value,
  ok,
}: {
  label: string;
  value: string;
  ok?: boolean;
}) {
  return (
    <div className={`status-pill ${ok ? "ok" : ok === false ? "warn" : ""}`}>
      <span className="status-label">{label}</span>
      <span className="status-value">{value}</span>
    </div>
  );
}
