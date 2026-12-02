import { NextRequest } from "next/server";
import {
  streamGenerateThreatModel,
  LlmError,
  type ThreatModelStreamEvent,
  type LlmImage,
} from "@/lib/stride-engine";
import {
  readJsonRequest,
  configRequiredError,
  checkRateLimit,
} from "@/lib/api-utils";
import { validateThreatModelInput, validateImages } from "@/lib/validation";

export const runtime = "nodejs";
export const maxDuration = 120;

export async function POST(req: NextRequest) {
  const rateLimitError = checkRateLimit(req);
  if (rateLimitError) return rateLimitError;

  const parsed = await readJsonRequest<{
    input?: unknown;
    images?: unknown;
  }>(req).catch(() => null);

  if (!parsed) {
    return Response.json(
      { error: "Invalid request body." },
      { status: 400 }
    );
  }
  if (!parsed.ok) return parsed.error;

  const { config, data } = parsed;
  if (!config) return configRequiredError();

  const input = validateThreatModelInput(data.input);
  if (!input) {
    return Response.json(
      {
        error:
          "Invalid application input. Description must be 10-8000 chars; appType and authentication must be from the allowed sets.",
      },
      { status: 400 }
    );
  }

  const images: LlmImage[] = validateImages(data.images);

  const encoder = new TextEncoder();

  const body = new ReadableStream({
    async start(controller) {
      const send = (evt: ThreatModelStreamEvent | { type: "error"; message: string }) => {
        try {
          controller.enqueue(
            encoder.encode(`data: ${JSON.stringify(evt)}\n\n`)
          );
        } catch {
          return;
        }
      };

      try {
        for await (const event of streamGenerateThreatModel(config, input, images)) {
          send(event);
          if (event.type === "done" || event.type === "error") break;
        }
      } catch (e: unknown) {
        const msg =
          e instanceof LlmError
            ? e.message
            : "Internal server error. Please try again.";
        send({ type: "error", message: msg });
      } finally {
        try {
          controller.close();
        } catch {
          return;
        }
      }
    },
  });

  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-store, no-transform",
      "X-Accel-Buffering": "no",
    },
  });
}
