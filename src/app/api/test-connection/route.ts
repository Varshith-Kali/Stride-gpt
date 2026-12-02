import { NextRequest } from "next/server";
import { DEFAULT_MODEL, validateConfig } from "@/lib/llm-config";
import { readJsonRequest, handleError, checkRateLimit } from "@/lib/api-utils";

export const runtime = "nodejs";
export const maxDuration = 30;

export async function POST(req: NextRequest) {
  const rateLimitError = checkRateLimit(req);
  if (rateLimitError) return rateLimitError;

  try {
    const parsed = await readJsonRequest<{
      config?: { provider?: string; apiKey?: string; model?: string };
    }>(req);
    if (!parsed.ok) return parsed.error;

    let { config } = parsed;
    if (!config) {
      const body = parsed.data as Record<string, unknown>;
      const rawConfig = body?.config;
      if (rawConfig && typeof rawConfig === "object" && !Array.isArray(rawConfig)) {
        const candidate = rawConfig as Record<string, unknown>;
        config = validateConfig({
          provider: candidate.provider,
          apiKey: candidate.apiKey,
          model:
            typeof candidate.model === "string" && candidate.model.length > 0
              ? candidate.model
              : DEFAULT_MODEL.openai,
        });
      }
    }

    if (!config) {
      return Response.json(
        {
          ok: false,
          error: "Invalid config. Provider must be 'openai' with a valid API key.",
        },
        { status: 200 }
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15_000);
    let res: Response;
    try {
      res = await fetch("https://api.openai.com/v1/responses", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${config.apiKey}`,
        },
        body: JSON.stringify({
          model: config.model,
          input: [{ role: "user", content: "ping" }],
          max_output_tokens: 16,
          store: false,
        }),
        signal: controller.signal,
      });
    } catch {
      clearTimeout(timer);
      return Response.json(
        {
          ok: false,
          error: "Network error reaching OpenAI. Check your network connection and try again.",
        },
        { status: 200 }
      );
    }
    clearTimeout(timer);

    if (res.ok) {
      return Response.json({
        ok: true,
        message: `Connected to OpenAI successfully. Model "${config.model}" is accessible.`,
      });
    }

    if (res.status === 401) {
      return Response.json({
        ok: false,
        error: "Invalid API key (401). Verify the key is correct and hasn't been revoked.",
        status: res.status,
      });
    }

    if (res.status === 403) {
      return Response.json({
        ok: false,
        error: `Access denied (403). Your API key may not have permission to access "${config.model}". Check your OpenAI organization settings.`,
        status: res.status,
      });
    }

    if (res.status === 404) {
      return Response.json({
        ok: false,
        error: `Model "${config.model}" not found (404). Ensure this model is provisioned for your API key.`,
        status: res.status,
      });
    }

    if (res.status === 429) {
      return Response.json({
        ok: false,
        error: "Rate limited (429). Wait a moment and try again.",
        status: res.status,
      });
    }

    return Response.json({
      ok: false,
      error: `OpenAI returned status ${res.status}. Verify your API key and model permissions.`,
      status: res.status,
    });
  } catch (e) {
    return handleError(e);
  }
}
