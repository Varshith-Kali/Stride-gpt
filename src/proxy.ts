import { NextResponse, type NextRequest } from "next/server";

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|icon\\.|robots\\.txt|sitemap\\.xml).*)",
  ],
};

export function proxy(req: NextRequest): NextResponse {
  const requestHeaders = new Headers(req.headers);

  const res = NextResponse.next({
    request: { headers: requestHeaders },
  });

  res.headers.set("X-Request-ID", crypto.randomUUID());

  return res;
}
