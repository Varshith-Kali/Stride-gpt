import { NextRequest, NextResponse } from "next/server";
import { checkRateLimit, handleError, readBodyWithLimit } from "@/lib/api-utils";
import { validateInventoryEntry } from "@/lib/inventory";
import { getInventoryRepository } from "@/lib/inventory/server-repository";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_INVENTORY_BODY_BYTES = 262_144;

export async function GET(req: NextRequest) {
  const rateLimitError = checkRateLimit(req);
  if (rateLimitError) return rateLimitError;

  try {
    const repo = getInventoryRepository();
    const entries = await repo.list();
    return NextResponse.json(
      { entries },
      {
        status: 200,
        headers: {
          "Cache-Control": "no-store, no-cache, must-revalidate",
        },
      }
    );
  } catch (e) {
    return handleError(e);
  }
}

export async function POST(req: NextRequest) {
  const rateLimitError = checkRateLimit(req);
  if (rateLimitError) return rateLimitError;

  try {
    const ct = req.headers.get("content-type") ?? "";
    if (!ct.toLowerCase().includes("application/json")) {
      return NextResponse.json(
        { error: "Content-Type must be application/json." },
        { status: 415 }
      );
    }

    const bodyResult = await readBodyWithLimit(req, MAX_INVENTORY_BODY_BYTES);
    if (!bodyResult.ok) {
      return NextResponse.json(
        {
          error: bodyResult.tooLarge
            ? "Inventory entry payload too large (max 256 KB)."
            : "Failed to read request body.",
        },
        { status: bodyResult.tooLarge ? 413 : 400 }
      );
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyResult.text);
    } catch {
      return NextResponse.json(
        { error: "Invalid JSON in request body." },
        { status: 400 }
      );
    }

    const validated = validateInventoryEntry(parsed);
    if (!validated) {
      return NextResponse.json(
        { error: "Invalid inventory entry schema." },
        { status: 400 }
      );
    }

    const repo = getInventoryRepository();
    const saved = await repo.save(validated);
    return NextResponse.json(saved, {
      status: 201,
      headers: {
        "Cache-Control": "no-store, no-cache, must-revalidate",
      },
    });
  } catch (e) {
    return handleError(e);
  }
}

export async function DELETE(req: NextRequest) {
  const rateLimitError = checkRateLimit(req);
  if (rateLimitError) return rateLimitError;

  try {
    const repo = getInventoryRepository();
    await repo.clear();
    return NextResponse.json(
      { ok: true },
      {
        status: 200,
        headers: {
          "Cache-Control": "no-store, no-cache, must-revalidate",
        },
      }
    );
  } catch (e) {
    return handleError(e);
  }
}
