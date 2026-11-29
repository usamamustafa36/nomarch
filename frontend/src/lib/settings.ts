export type LlmProvider = "gemini" | "grok";

export interface AppSettings {
  llmProvider: LlmProvider;
  geminiApiKey: string;
  geminiModel: string;
  grokApiKey: string;
  grokModel: string;
}

const STORAGE_KEY = "compliance-app-settings";

const DEFAULTS: AppSettings = {
  llmProvider: "gemini",
  geminiApiKey: "",
  geminiModel: "gemini-2.0-flash",
  grokApiKey: "",
  grokModel: "grok-4.5",
};

export function loadSettings(): AppSettings {
  if (typeof window === "undefined") return DEFAULTS;
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULTS;
    return { ...DEFAULTS, ...JSON.parse(raw) };
  } catch {
    return DEFAULTS;
  }
}

export function saveSettings(settings: AppSettings): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
}

/** Provider-agnostic headers the gateway understands (X-LLM-*). */
export function getLlmHeaders(): Record<string, string> {
  const s = loadSettings();
  const headers: Record<string, string> = {};
  if (s.llmProvider === "grok") {
    if (s.grokApiKey) headers["X-LLM-Api-Key"] = s.grokApiKey;
    if (s.grokModel) headers["X-LLM-Model"] = s.grokModel;
    headers["X-LLM-Provider"] = "grok";
  } else {
    if (s.geminiApiKey) headers["X-LLM-Api-Key"] = s.geminiApiKey;
    if (s.geminiModel) headers["X-LLM-Model"] = s.geminiModel;
    headers["X-LLM-Provider"] = "gemini";
  }
  return headers;
}
