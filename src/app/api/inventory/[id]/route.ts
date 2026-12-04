import { NextRequest, NextResponse } from "next/server";
import { checkRateLimit, handleError } from "@/lib/api-utils";
import { isValidInventoryId } from "@/lib/inventory";
import { getInventoryRepository } from "@/lib/inventory/server-repository";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const rateLimitError = checkRateLimit(req);
  if (rateLimitError) return rateLimitError;

  try {
    const { id } = await context.params;
    if (!isValidInventoryId(id)) {
      return NextResponse.json(
        { error: "Invalid inventory entry ID." },
        { status: 400 }
      );
    }

    const repo = getInventoryRepository();
    const entry = await repo.get(id);
    if (!entry) {
      return NextResponse.json(
        { error: "Inventory entry not found." },
        { status: 404 }
      );
    }

    return NextResponse.json(entry, {
      status: 200,
      headers: {
        "Cache-Control": "no-store, no-cache, must-revalidate",
      },
    });
  } catch (e) {
    return handleError(e);
  }
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const rateLimitError = checkRateLimit(req);
  if (rateLimitError) return rateLimitError;

  try {
    const { id } = await context.params;
    if (!isValidInventoryId(id)) {
      return NextResponse.json(
        { error: "Invalid inventory entry ID." },
        { status: 400 }
      );
    }

    const repo = getInventoryRepository();
    const removed = await repo.remove(id);
    if (!removed) {
      return NextResponse.json(
        { error: "Inventory entry not found." },
        { status: 404 }
      );
    }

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
