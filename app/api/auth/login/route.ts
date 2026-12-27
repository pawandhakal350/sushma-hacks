const NextResponse = Response;
import {
  createAccountSession,
  createAdminSession,
  isAuthenticatedRequest,
  isAuthConfigured,
  isSameOriginRequest,
  sessionCookie,
  verifyAdminCredentials,
} from "../../../../lib/auth.ts";
import {
  findAccountByEmail,
  hashPassword,
  updateAccountPasswordHash,
  verifyPassword,
} from "../../../../lib/accounts.ts";
import { isDatabaseConfigured } from "../../../../lib/database.ts";
import { isRecord, readJsonBody } from "../../../../lib/http.ts";
import { rateLimitRequest } from "../../../../lib/rate-limit.ts";

const attempts = new Map<string, { count: number; resetAt: number }>();

export async function POST(request: Request) {
  if (!isSameOriginRequest(request)) {
    return NextResponse.json({ error: "Request origin is not allowed." }, { status: 403 });
  }
  if (!isAuthConfigured()) {
    return NextResponse.json({ error: "Admin authentication is not configured." }, { status: 503 });
  }

  const retryAfter = rateLimitRequest(request, attempts, { limit: 5, windowMs: 15 * 60 * 1000 });
  if (retryAfter !== null) {
    return NextResponse.json(
      { error: "Too many sign-in attempts. Try again later." },
      { status: 429, headers: { "retry-after": String(retryAfter) } },
    );
  }

  const body = await readJsonBody(request, 4096);
  if (!body.ok) return NextResponse.json({ error: body.error }, { status: body.status });
  if (
    !isRecord(body.value) ||
    !(typeof body.value.email === "string" || typeof body.value.username === "string") ||
    typeof body.value.password !== "string" ||
    String(body.value.email ?? body.value.username).length < 1 ||
    String(body.value.email ?? body.value.username).length > 254 ||
    body.value.password.length > 1024
  ) {
    return NextResponse.json({ error: "Enter a valid username and password." }, { status: 400 });
  }

  try {
    const identity = String(body.value.email ?? body.value.username).trim();
    let token: string | null = null;
    let user: { email: string; displayName: string } | null = null;

    if (isDatabaseConfigured() && identity.includes("@")) {
      const account = await findAccountByEmail(identity.toLowerCase());
      if (account && !account.emailVerified) {
        return NextResponse.json({ error: "Verify your email before signing in." }, { status: 403 });
      }
      if (account && await verifyPassword(body.value.password, account.passwordHash)) {
        if (account.passwordHash.startsWith("scrypt$")) {
          await updateAccountPasswordHash(account.id, await hashPassword(body.value.password));
        }
        token = createAccountSession({
          id: account.id,
          workspaceId: account.workspaceId,
          email: account.email,
          displayName: account.displayName,
          role: "owner",
        });
        user = { email: account.email, displayName: account.displayName };
      }
    } else if (await verifyAdminCredentials(identity, body.value.password)) {
      token = createAdminSession(identity);
      user = { email: identity, displayName: identity };
    }

    if (!token) return NextResponse.json({ error: "Invalid email or password." }, { status: 401 });
    const response = NextResponse.json({ authenticated: true, user });
    response.headers.set("set-cookie", sessionCookie(token));
    response.headers.set("cache-control", "no-store");
    return response;
  } catch {
    return NextResponse.json({ error: "Sign-in is temporarily unavailable." }, { status: 500 });
  }
}