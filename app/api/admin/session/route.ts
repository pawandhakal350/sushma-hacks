import {
  ADMIN_REMEMBERED_SESSION_TTL_SECONDS,
  ADMIN_SESSION_COOKIE,
  ADMIN_SESSION_TTL_SECONDS,
  createAdminSessionToken,
  getAdminSessionToken,
  getAdminSessionTokenClaims,
  isSameOriginRequest,
  verifyAdminPassword,
} from "../../../../lib/admin-auth.ts";
import {
  clearAdminLoginFailures,
  clearAdminSession,
  getAdminLoginHistory,
  getAdminGlobalLoginRateLimit,
  getAdminLoginRateLimit,
  getAdminSession,
  recordAdminLogin,
  recordAdminGlobalLoginFailure,
  recordAdminLoginFailure,
} from "../../../../lib/store.ts";

function sessionCookie(value: string, maxAge: number): string {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `${ADMIN_SESSION_COOKIE}=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`;
}

function sessionForResponse(request: Request) {
  const claims = getAdminSessionTokenClaims(getAdminSessionToken(request));
  const session = getAdminSession();
  if (
    !claims ||
    !session ||
    session.sessionId !== claims.sessionId ||
    session.signedInAt !== claims.signedInAt ||
    session.expiresAt !== claims.expiresAt
  ) {
    return null;
  }
  return session;
}

export async function GET(request: Request) {
  const session = sessionForResponse(request);
  return Response.json(
    {
      authenticated: session !== null,
      session,
      loginHistory: session ? getAdminLoginHistory() : [],
    },
    { headers: { "cache-control": "no-store" } },
  );
}

export async function POST(request: Request) {
  if (!isSameOriginRequest(request)) {
    return Response.json({ error: "Cross-origin sign-in rejected." }, { status: 403 });
  }

  const contentLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > 4096) {
    return Response.json({ error: "Sign-in request is too large." }, { status: 413 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Send a JSON sign-in request." }, { status: 400 });
  }

  const operatorValue =
    body && typeof body === "object" && "operatorName" in body
      ? (body as { operatorName: unknown }).operatorName
      : undefined;
  const operatorName = typeof operatorValue === "string" ? operatorValue.trim() : "";
  if (operatorName.length === 0 || operatorName.length > 80) {
    return Response.json(
      { error: "Enter an operator name or email (up to 80 characters)." },
      { status: 400 },
    );
  }

  const globalLoginLimit = getAdminGlobalLoginRateLimit();
  if (globalLoginLimit.limited) {
    return Response.json(
      { error: "Too many sign-in attempts. Try again shortly." },
      {
        status: 429,
        headers: { "retry-after": String(globalLoginLimit.retryAfterSeconds) },
      },
    );
  }

  const password =
    body && typeof body === "object" && "password" in body
      ? (body as { password: unknown }).password
      : undefined;
  const rememberMe =
    body && typeof body === "object" && "rememberMe" in body
      ? (body as { rememberMe: unknown }).rememberMe === true
      : false;
  const clientId = request.headers.get("x-real-ip")?.trim() || "unknown";
  const rateLimitId = `admin-sign-in:${clientId}`;
  const loginLimit = getAdminLoginRateLimit(rateLimitId);
  if (loginLimit.limited) {
    return Response.json(
      { error: "Too many sign-in attempts. Try again shortly." },
      {
        status: 429,
        headers: { "retry-after": String(loginLimit.retryAfterSeconds) },
      },
    );
  }
  if (!verifyAdminPassword(password)) {
    recordAdminLoginFailure(rateLimitId);
    recordAdminGlobalLoginFailure();
    return Response.json({ error: "Admin password is invalid." }, { status: 401 });
  }

  const signedInAt = Date.now();
  const ttlSeconds = rememberMe
    ? ADMIN_REMEMBERED_SESSION_TTL_SECONDS
    : ADMIN_SESSION_TTL_SECONDS;
  const session = {
    sessionId: crypto.randomUUID(),
    operatorName,
    signedInAt,
    expiresAt: signedInAt + ttlSeconds * 1000,
    rememberMe,
  };
  const token = createAdminSessionToken(signedInAt, session.sessionId, ttlSeconds);
  if (!token) {
    return Response.json(
      { error: "Admin sign-in is not configured for this deployment." },
      { status: 503 },
    );
  }

  recordAdminLogin(session);
  clearAdminLoginFailures(rateLimitId);

  return Response.json(
    { authenticated: true, session },
    {
      headers: {
        "cache-control": "no-store",
        "set-cookie": sessionCookie(token, ttlSeconds),
      },
    },
  );
}

export async function DELETE(request: Request) {
  if (!isSameOriginRequest(request)) {
    return Response.json({ error: "Cross-origin sign-out rejected." }, { status: 403 });
  }

  const claims = getAdminSessionTokenClaims(getAdminSessionToken(request));
  if (claims) clearAdminSession(claims.sessionId);
  return Response.json(
    { authenticated: false, session: null, loginHistory: [] },
    {
      headers: {
        "cache-control": "no-store",
        "set-cookie": sessionCookie("", 0),
      },
    },
  );
}
