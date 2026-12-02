import { NextRequest } from "next/server";
import { generateRecommendations } from "@/lib/stride-engine";
import type { LlmImage } from "@/lib/stride-engine";
import {
  readJsonRequest,
  configRequiredError,
  handleError,
  checkRateLimit,
} from "@/lib/api-utils";
import {
  sanitizeThreats,
  validateImages,
  validateThreatModelInput,
  validateJustifications,
  LIMITS,
} from "@/lib/validation";

export const runtime = "nodejs";
export const maxDuration = 120;

export async function POST(req: NextRequest) {
  const rateLimitError = checkRateLimit(req);
  if (rateLimitError) return rateLimitError;

  try {
    const parsed = await readJsonRequest<{
      threats?: unknown;
      justifications?: unknown;
      appInput?: unknown;
      images?: unknown;
    }>(req);
    if (!parsed.ok) return parsed.error;

    const { config, data } = parsed;
    if (!config) return configRequiredError();

    if (!Array.isArray(data.threats) || data.threats.length === 0) {
      return Response.json(
        { error: "threats array is required and must not be empty." },
        { status: 400 }
      );
    }
    if (data.threats.length > LIMITS.MAX_THREATS) {
      return Response.json(
        { error: `Too many threats (max ${LIMITS.MAX_THREATS}).` },
        { status: 400 }
      );
    }
    const threats = sanitizeThreats(data.threats);
    if (threats.length === 0) {
      return Response.json(
        { error: "No valid threats found after sanitization." },
        { status: 400 }
      );
    }

    const justifications = validateJustifications(data.justifications);

    const appInput = validateThreatModelInput(data.appInput);
    if (!appInput) {
      return Response.json(
        { error: "Valid appInput is required." },
        { status: 400 }
      );
    }

    const images: LlmImage[] = validateImages(data.images);

    const result = await generateRecommendations(
      config,
      threats,
      justifications,
      appInput,
      images
    );
    return Response.json(result);
  } catch (e) {
    return handleError(e);
  }
}
