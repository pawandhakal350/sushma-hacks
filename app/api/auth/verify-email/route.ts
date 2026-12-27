const NextResponse = Response;
import { verifyAccountEmail } from "../../../../lib/accounts.ts";
import { isDatabaseConfigured } from "../../../../lib/database.ts";
import { isRecord, readJsonBody } from "../../../../lib/http.ts";
import { rateLimitRequest } from "../../../../lib/rate-limit.ts";

const attempts = new Map<string, { count: number; resetAt: number }>();

export async function POST(request: Request) {
  if (!isDatabaseConfigured()) return NextResponse.json({ error: "Account verification is not configured." }, { status: 503 });
  if (!request.headers.get("origin") || new URL(request.headers.get("origin")!).origin !== new URL(request.url).origin) {
    return NextResponse.json({ error: "Request origin is not allowed." }, { status: 403 });
  }
  const retryAfter = rateLimitRequest(request, attempts, { limit: 10, windowMs: 15 * 60 * 1000 });
  if (retryAfter !== null) return NextResponse.json({ error: "Too many verification attempts." }, { status: 429 });

  const parsed = await readJsonBody(request, 2048);
  if (!parsed.ok) return NextResponse.json({ error: parsed.error }, { status: parsed.status });
  if (!isRecord(parsed.value) || typeof parsed.value.token !== "string" || parsed.value.token.length > 128) {
    return NextResponse.json({ error: "That verification link is invalid or expired." }, { status: 400 });
  }

  try {
    if (!await verifyAccountEmail(parsed.value.token)) {
      return NextResponse.json({ error: "That verification link is invalid or expired." }, { status: 400 });
    }
    return NextResponse.json({ verified: true });
  } catch {
    return NextResponse.json({ error: "Email verification is temporarily unavailable." }, { status: 503 });
  }
}