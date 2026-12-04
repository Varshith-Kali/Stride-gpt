import fs from "node:fs";
import path from "node:path";
import { NextRequest, NextResponse } from "next/server";
import { DEFAULT_MODEL, validateConfig, LlmConfig } from "@/lib/llm-config";
import { LlmError } from "@/lib/stride-engine";

function parseEnvFileKey(filePath: string): string | undefined {
  try {
    if (!fs.existsSync(filePath)) return undefined;
    const content = fs.readFileSync(filePath, "utf8");
    const lines = content.split(/\r?\n/);
    let found: string | undefined;
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const normalized = line.startsWith("export ")
        ? line.slice(7).trim()
        : line;
      const eqIdx = normalized.indexOf("=");
      if (eqIdx === -1) continue;
      const key = normalized.slice(0, eqIdx).trim();
      if (key !== "OPENAI_API_KEY") continue;
      let val = normalized.slice(eqIdx + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1).trim();
      }
      found = val;
    }
    return found;
  } catch {
    return undefined;
  }
}

const ENV_CACHE_TTL_MS = 15_000;
let _cachedEnvConfig: LlmConfig | null = null;
let _cachedEnvConfigAt = 0;

export function getEnvConfig(): LlmConfig | null {
  const now = Date.now();
  if (_cachedEnvConfigAt > 0 && now - _cachedEnvConfigAt < ENV_CACHE_TTL_MS) {
    return _cachedEnvConfig;
  }

  const cwd = process.cwd();
  const localFileKey = parseEnvFileKey(path.join(cwd, ".env.local"));
  const envFileKey = parseEnvFileKey(path.join(cwd, ".env"));
  const rawKey =
    (localFileKey !== undefined && localFileKey.length > 0
      ? localFileKey
      : undefined) ??
    (envFileKey !== undefined && envFileKey.length > 0
      ? envFileKey
      : undefined) ??
    process.env.OPENAI_API_KEY;

  if (typeof rawKey !== "string" || rawKey.trim().length === 0) {
    _cachedEnvConfig = null;
    _cachedEnvConfigAt = now;
    return null;
  }

  _cachedEnvConfig = validateConfig({
    provider: "openai",
    apiKey: rawKey,
    model: DEFAULT_MODEL.openai,
  });
  _cachedEnvConfigAt = now;
  return _cachedEnvConfig;
}

const MAX_BODY_BYTES = 20_971_520;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 20;
const MAX_RATE_STORE_ENTRIES = 10_000;

interface RateWindow {
  timestamps: number[];
}
const rateStore = new Map<string, RateWindow>();

const cleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [ip, w] of rateStore) {
    if (now - (w.timestamps.at(-1) ?? 0) > RATE_LIMIT_WINDOW_MS * 10) {
      rateStore.delete(ip);
    }
  }
}, 10 * 60_000);
cleanupTimer.unref?.();

export function checkRateLimit(req: NextRequest): NextResponse | null {
  const ip =
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    req.headers.get("x-real-ip") ??
    "unknown";

  const now = Date.now();
  const existing = rateStore.get(ip);
  const window = existing ?? { timestamps: [] };

  window.timestamps = window.timestamps.filter(
    (t) => now - t < RATE_LIMIT_WINDOW_MS
  );

  if (window.timestamps.length >= RATE_LIMIT_MAX_REQUESTS) {
    rateStore.set(ip, window);
    return NextResponse.json(
      {
        error: `Rate limit exceeded. Maximum ${RATE_LIMIT_MAX_REQUESTS} requests per minute.`,
        retryAfter: Math.ceil(RATE_LIMIT_WINDOW_MS / 1000),
      },
      {
        status: 429,
        headers: {
          "Retry-After": String(Math.ceil(RATE_LIMIT_WINDOW_MS / 1000)),
          "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
          "X-RateLimit-Remaining": "0",
        },
      }
    );
  }

  if (!existing && rateStore.size >= MAX_RATE_STORE_ENTRIES) {
    const oldestKey = rateStore.keys().next().value;
    if (oldestKey !== undefined) {
      rateStore.delete(oldestKey);
    }
  }

  window.timestamps.push(now);
  rateStore.set(ip, window);
  return null;
}

export async function readBodyWithLimit(
  req: NextRequest,
  maxBytes: number
): Promise<{ ok: true; text: string } | { ok: false; tooLarge: boolean }> {
  const contentLengthRaw = req.headers.get("content-length");
  if (contentLengthRaw !== null) {
    const declared = Number(contentLengthRaw);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, tooLarge: true };
    }
  }

  if (!req.body) {
    try {
      const text = await req.text();
      if (new TextEncoder().encode(text).byteLength > maxBytes) {
        return { ok: false, tooLarge: true };
      }
      return { ok: true, text };
    } catch {
      return { ok: false, tooLarge: false };
    }
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, tooLarge: true };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, tooLarge: false };
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return { ok: true, text: new TextDecoder().decode(combined) };
}

export async function readJsonRequest<T = unknown>(
  req: NextRequest
): Promise<
  | { ok: true; data: T; config: LlmConfig | null }
  | { ok: false; error: NextResponse }
> {
  const ct = req.headers.get("content-type") ?? "";
  if (!ct.toLowerCase().includes("application/json")) {
    return {
      ok: false,
      error: NextResponse.json(
        { error: "Content-Type must be application/json." },
        { status: 415 }
      ),
    };
  }

  const bodyResult = await readBodyWithLimit(req, MAX_BODY_BYTES);
  if (!bodyResult.ok) {
    if (bodyResult.tooLarge) {
      return {
        ok: false,
        error: NextResponse.json(
          { error: "Request body too large (max 20 MB)." },
          { status: 413 }
        ),
      };
    }
    return {
      ok: false,
      error: NextResponse.json(
        { error: "Failed to read request body." },
        { status: 400 }
      ),
    };
  }

  let data: unknown;
  try {
    data = JSON.parse(bodyResult.text);
  } catch {
    return {
      ok: false,
      error: NextResponse.json(
        { error: "Invalid JSON in request body." },
        { status: 400 }
      ),
    };
  }

  const config =
    getEnvConfig() ??
    validateConfig(
      data !== null && typeof data === "object"
        ? (data as Record<string, unknown>).config
        : undefined
    );

  return { ok: true, data: data as T, config };
}

export function configRequiredError(): NextResponse {
  return NextResponse.json(
    {
      error:
        "LLM provider not configured. Open Settings and enter your OpenAI API key.",
    },
    { status: 401 }
  );
}

export function handleError(e: unknown): NextResponse {
  const requestId = crypto.randomUUID();
  const safeDetail =
    e instanceof Error ? `${e.name}: ${e.message}` : "Unknown error";
  console.error(`[api] error [${requestId}]: ${safeDetail}`);

  if (e instanceof LlmError) {
    return NextResponse.json(
      { error: e.message, requestId },
      { status: 502 }
    );
  }

  return NextResponse.json(
    { error: "Internal server error. Please try again.", requestId },
    { status: 500 }
  );
}
