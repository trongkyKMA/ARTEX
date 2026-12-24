// Provider presets for the "New model config" form (System -> LLM).
//
// A preset only pre-fills the request format + base URL and offers suggested model
// IDs to click instead of typing them. Everything stays editable, and the refresh
// button next to the model field still loads the exact, live model list from the
// provider (/models) - that list is authoritative; the suggestions below are a
// snapshot (Dec 2026) and providers rename/retire models regularly.
//
// Base URL rules (see agent/provider.go ConfigFrom): the backend appends
//   format "anthropic"        -> {base}/v1/messages
//   format "openai"           -> {base}/chat/completions
//   format "openai-responses" -> {base}/responses
// so each URL below is the API base for that format, without the endpoint path.

export type LLMFormat = "anthropic" | "openai" | "openai-responses";

export type LLMPreset = {
  id: string;
  label: string;
  /** Base URL per supported format. The first key is the preset's default format. */
  endpoints: Partial<Record<LLMFormat, string>>;
  /** Suggested model IDs, most capable / recommended first. */
  models: string[];
  /** Optional caveat shown under the preset selector. */
  note?: string;
};

export const CUSTOM_PRESET = "custom";

export const LLM_PRESETS: LLMPreset[] = [
  {
    id: "deepseek",
    label: "DeepSeek",
    endpoints: {
      openai: "https://api.deepseek.com",
      anthropic: "https://api.deepseek.com/anthropic",
    },
    models: ["deepseek-flash", "deepseek-v4-pro"],
    note: "deepseek-flash always points to the latest Flash version. deepseek-v4-flash is only redirected to it for now, and deepseek-chat / deepseek-reasoner no longer exist.",
  },
  {
    id: "zhipu",
    label: "Zhipu GLM (BigModel, China)",
    endpoints: {
      openai: "https://open.bigmodel.cn/api/paas/v4",
      anthropic: "https://open.bigmodel.cn/api/anthropic",
    },
    models: ["glm-5.4", "glm-5.3", "glm-5.3-flash", "glm-5.2"],
    note: "Use a standard API key. Coding Plan keys are created and billed separately, use the base URL …/api/coding/paas/v4 for the OpenAI format, and BigModel allows them only in the tools it lists.",
  },
  {
    id: "zai",
    label: "Z.ai GLM (international)",
    endpoints: {
      openai: "https://api.z.ai/api/paas/v4",
      anthropic: "https://api.z.ai/api/anthropic",
    },
    models: ["glm-5.4", "glm-5.3", "glm-5.3-flash", "glm-5.2"],
    note: "Use a standard API key. Coding Plan keys are created and billed separately and use the base URL …/api/coding/paas/v4 for the OpenAI format.",
  },
  {
    id: "anthropic",
    label: "Anthropic (Claude)",
    endpoints: {
      anthropic: "https://api.anthropic.com",
    },
    models: ["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5", "claude-fable-5-2"],
    note: "Thinking counts towards the output limit. With Output limit 0, ARTEX sends 8192 to Claude; raise it if replies are cut off.",
  },
  {
    id: "openai",
    label: "OpenAI",
    endpoints: {
      "openai-responses": "https://api.openai.com/v1",
      openai: "https://api.openai.com/v1",
    },
    models: ["gpt-6.2-sol", "gpt-6.3-astra", "gpt-6.1-terra", "gpt-6-luna"],
    note: "Keep the Responses API format: from GPT-5.4 on, OpenAI does not accept tool calls with reasoning through Chat Completions.",
  },
];

export function findPreset(id: string): LLMPreset | undefined {
  return LLM_PRESETS.find((p) => p.id === id);
}

/** Default format of a preset = its first endpoint key. */
export function presetDefaultFormat(p: LLMPreset): LLMFormat {
  return Object.keys(p.endpoints)[0] as LLMFormat;
}

function norm(u: string): string {
  return u.trim().replace(/\/+$/, "").toLowerCase();
}

/**
 * Detects which preset an existing config belongs to from its base URL (any of the
 * preset's endpoints). Empty base URL with the anthropic format maps to Anthropic,
 * which is the backend's default endpoint. Returns CUSTOM_PRESET when nothing matches.
 */
export function detectPreset(format: LLMFormat, baseUrl: string): string {
  const b = norm(baseUrl);
  if (!b) return format === "anthropic" ? "anthropic" : CUSTOM_PRESET;
  for (const p of LLM_PRESETS) {
    if (Object.values(p.endpoints).some((u) => u && norm(u) === b)) return p.id;
  }
  return CUSTOM_PRESET;
}

/** Light sanity check for a model ID; returns a warning string or "" when it looks fine. */
export function modelIdWarning(model: string): string {
  if (!model) return "";
  if (model !== model.trim()) return "The model ID has leading/trailing spaces (they are trimmed on save).";
  if (/\s/.test(model)) return "Model IDs normally contain no spaces.";
  if (/[^\x21-\x7e]/.test(model))
    return "The model ID contains non-ASCII characters (e.g. full-width punctuation); check the exact ID.";
  return "";
}

/**
 * Warns when the model will not work in the chosen format, or its name is on the way
 * out. Test connection does not catch the format case: it sends no tools.
 */
export function modelFormatWarning(format: LLMFormat, model: string, baseUrl: string): string {
  const m = model.trim().toLowerCase();
  if (format === "openai" && /(^|\/)gpt-(5\.[4-9]|[6-9])/.test(m))
    return "OpenAI accepts tool calls with reasoning from this model only through the Responses API. Test connection can pass here while agents fail; choose the format OpenAI (Responses API).";
  if (/^https?:\/\/api\.deepseek\.com(\/|$)/.test(norm(baseUrl))) {
    if (m === "deepseek-chat" || m === "deepseek-reasoner")
      return "DeepSeek retired this name in July 2026; use deepseek-flash or deepseek-v4-pro.";
    if (m.startsWith("deepseek-v4-flash")) return "DeepSeek only redirects this name for now; use deepseek-flash.";
    if (/^deepseek-v[\d.]+-(flash|pro)-\d{4}$/.test(m))
      return "This is a version name, not a model ID of DeepSeek's API; use deepseek-flash or deepseek-v4-pro.";
  }
  return "";
}

/** Warns about a thinking switch / effort the model is documented to reject. */
export function thinkingWarning(format: LLMFormat, model: string, thinkingType: string, effort: string): string {
  const m = model.trim().toLowerCase();
  const off = thinkingType === "disabled";
  if (/glm-5\.[34]/.test(m)) {
    if (off) return "This model cannot turn thinking off and rejects Off; use Do not send or On.";
    if (effort === "medium" || effort === "xhigh") return "This model supports only the efforts low, high and max.";
  }
  if (off && format === "anthropic" && /claude-(fable|mythos)-|claude-(opus|sonnet)-5[-.][5-9]/.test(m))
    return "This model cannot turn thinking off and rejects Off; use On.";
  if (off && format === "openai-responses" && /gpt-6(\.\d+)?-astra|gpt-6\.[1-9]\d*-sol/.test(m))
    return "This model does not accept the effort none that Off sends; use Do not send with the effort low.";
  return "";
}
