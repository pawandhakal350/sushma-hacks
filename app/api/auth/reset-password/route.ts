const NextResponse = Response;
import { resetPassword } from "../../../../lib/accounts.ts";
import { isDatabaseConfigured } from "../../../../lib/database.ts";
import { isRecord, readJsonBody } from "../../../../lib/http.ts";
import { rateLimitRequest } from "../../../../lib/rate-limit.ts";

const attempts = new Map<string, { count: number; resetAt: number }>();

export async function POST(request: Request) {
  if (!isDatabaseConfigured()) return NextResponse.json({ error: "Password reset is not configured." }, { status: 503 });
  if (!request.headers.get("origin") || new URL(request.headers.get("origin")!).origin !== new URL(request.url).origin) {
    return NextResponse.json({ error: "Request origin is not allowed." }, { status: 403 });
  }
  const retryAfter = rateLimitRequest(request, attempts, { limit: 10, windowMs: 15 * 60 * 1000 });
  if (retryAfter !== null) return NextResponse.json({ error: "Too many reset attempts. Try again later." }, { status: 429 });

  const parsed = await readJsonBody(request, 4096);
  if (!parsed.ok) return NextResponse.json({ error: parsed.error }, { status: parsed.status });
  if (
    !isRecord(parsed.value) ||
    typeof parsed.value.token !== "string" ||
    typeof parsed.value.password !== "string" ||
    typeof parsed.value.passwordConfirmation !== "string"
  ) {
    return NextResponse.json({ error: "Use the reset link and enter your new password twice." }, { status: 400 });
  }
  if (parsed.value.password.length < 12 || parsed.value.password.length > 128) {
    return NextResponse.json({ error: "Use a password between 12 and 128 characters." }, { status: 400 });
  }
  if (parsed.value.password !== parsed.value.passwordConfirmation) {
    return NextResponse.json({ error: "The passwords do not match." }, { status: 400 });
  }

  try {
    if (!await resetPassword(parsed.value.token, parsed.value.password)) {
      return NextResponse.json({ error: "That reset link is invalid or expired." }, { status: 400 });
    }
    return NextResponse.json({ reset: true, message: "Your password has been reset. Sign in with your new password." });
  } catch {
    return NextResponse.json({ error: "Password reset is temporarily unavailable." }, { status: 503 });
  }
}