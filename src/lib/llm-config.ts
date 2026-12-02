export type Provider = "openai";

export interface LlmConfig {
  provider: Provider;
  apiKey: string;
  model: string;
}

export interface ProviderModel {
  id: string;
  label: string;
  note: string;
}

export const PROVIDER_MODELS: Record<Provider, ProviderModel[]> = {
  openai: [
    {
      id: "gpt-5.5",
      label: "GPT-5.5",
      note: "Latest - Internal enterprise model",
    },
  ],
};

export const DEFAULT_MODEL: Record<Provider, string> = {
  openai: "gpt-5.5",
};

export const ALLOWED_MODELS: Record<Provider, ReadonlySet<string>> = {
  openai: new Set(PROVIDER_MODELS.openai.map((m) => m.id)),
};

export function isConfigured(c: LlmConfig | null | undefined): c is LlmConfig {
  return !!c && !!c.apiKey && !!c.provider && !!c.model;
}

const MAX_API_KEY_LENGTH = 512;
const INVALID_API_KEY_CHAR_RE = /[\s\x00-\x1F\x7F]/;

export function validateConfig(raw: unknown): LlmConfig | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const c = raw as Partial<LlmConfig>;
  if (c.provider !== "openai") return null;
  if (typeof c.apiKey !== "string") return null;
  const trimmedKey = c.apiKey.trim();
  if (
    trimmedKey.length < 10 ||
    trimmedKey.length > MAX_API_KEY_LENGTH ||
    INVALID_API_KEY_CHAR_RE.test(trimmedKey)
  ) {
    return null;
  }
  if (typeof c.model !== "string") return null;
  if (!ALLOWED_MODELS[c.provider].has(c.model)) return null;
  return {
    provider: c.provider,
    apiKey: trimmedKey,
    model: c.model,
  };
}
