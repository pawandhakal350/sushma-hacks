import { NextResponse } from "next/server";
import {
  ADMIN_SESSION_COOKIE,
  ADMIN_SESSION_TTL_SECONDS,
  createAdminSessionToken,
  getAdminSessionToken,
  isSameOriginRequest,
  verifyAdminPassword,
  verifyAdminSessionToken,
} from "@/lib/admin-auth";
import { getLoginRateLimit, recordLoginFailure } from "@/lib/store";

function sessionCookie(value: string, maxAge: number): string {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `${ADMIN_SESSION_COOKIE}=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`;
}

export async function GET(request: Request) {
  return NextResponse.json(
    { authenticated: verifyAdminSessionToken(getAdminSessionToken(request)) },
    { headers: { "cache-control": "no-store" } },
  );
}

export async function POST(request: Request) {
  if (!isSameOriginRequest(request)) {
    return NextResponse.json({ error: "Cross-origin sign-in rejected." }, { status: 403 });
  }

  const contentLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > 4096) {
    return NextResponse.json({ error: "Sign-in request is too large." }, { status: 413 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Send a JSON sign-in request." }, { status: 400 });
  }

  const password =
    body && typeof body === "object" && "password" in body
      ? (body as { password: unknown }).password
      : undefined;
  const clientId = request.headers.get("x-real-ip")?.trim() || "unknown";
  const rateLimitId = `admin-sign-in:${clientId}`;
  const loginLimit = getLoginRateLimit(rateLimitId);
  if (loginLimit.limited) {
    return NextResponse.json(
      { error: "Too many sign-in attempts. Try again shortly." },
      {
        status: 429,
        headers: { "retry-after": String(loginLimit.retryAfterSeconds) },
      },
    );
  }
  if (!verifyAdminPassword(password)) {
    recordLoginFailure(rateLimitId);
    return NextResponse.json({ error: "Admin password is invalid." }, { status: 401 });
  }

  const token = createAdminSessionToken();
  if (!token) {
    return NextResponse.json(
      { error: "Admin sign-in is not configured for this deployment." },
      { status: 503 },
    );
  }

  return NextResponse.json(
    { authenticated: true },
    {
      headers: {
        "cache-control": "no-store",
        "set-cookie": sessionCookie(token, ADMIN_SESSION_TTL_SECONDS),
      },
    },
  );
}

export async function DELETE(request: Request) {
  if (!isSameOriginRequest(request)) {
    return NextResponse.json({ error: "Cross-origin sign-out rejected." }, { status: 403 });
  }

  return NextResponse.json(
    { authenticated: false },
    {
      headers: {
        "cache-control": "no-store",
        "set-cookie": sessionCookie("", 0),
      },
    },
  );
}
