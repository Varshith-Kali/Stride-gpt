import { NextResponse } from "next/server";
import { getEnvConfig } from "@/lib/api-utils";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const envConfig = getEnvConfig();
  return NextResponse.json(
    { envConfigured: envConfig !== null },
    {
      headers: {
        "Cache-Control": "no-store, no-cache, must-revalidate",
      },
    }
  );
}
