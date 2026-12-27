const NextResponse = Response;
import { createPasswordReset, deletePasswordReset } from "../../../../lib/accounts.ts";
import { isDatabaseConfigured } from "../../../../lib/database.ts";
import { isSmtpConfigured, sendPasswordResetEmail } from "../../../../lib/mailer.ts";
import { isRecord, readJsonBody } from "../../../../lib/http.ts";
import { rateLimitRequest } from "../../../../lib/rate-limit.ts";

const attempts = new Map<string, { count: number; resetAt: number }>();
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export async function POST(request: Request) {
  if (!isDatabaseConfigured() || !isSmtpConfigured()) {
    return NextResponse.json({ error: "Password recovery is not configured. Contact the administrator." }, { status: 503 });
  }
  if (!request.headers.get("origin") || new URL(request.headers.get("origin")!).origin !== new URL(request.url).origin) {
    return NextResponse.json({ error: "Request origin is not allowed." }, { status: 403 });
  }
  const retryAfter = rateLimitRequest(request, attempts, { limit: 5, windowMs: 60 * 60 * 1000 });
  if (retryAfter !== null) return NextResponse.json({ error: "Too many reset requests. Try again later." }, { status: 429 });

  const parsed = await readJsonBody(request, 2048);
  if (!parsed.ok) return NextResponse.json({ error: parsed.error }, { status: parsed.status });
  if (!isRecord(parsed.value) || typeof parsed.value.email !== "string") {
    return NextResponse.json({ error: "Enter the email address for your account." }, { status: 400 });
  }
  const email = parsed.value.email.trim().toLowerCase();
  if (email.length > 254 || !EMAIL_PATTERN.test(email)) {
    return NextResponse.json({ error: "Enter a valid email address." }, { status: 400 });
  }

  try {
    const token = await createPasswordReset(email);
    if (token) {
      try {
        await sendPasswordResetEmail(email, token);
      } catch {
        await deletePasswordReset(token);
      }
    }
    return NextResponse.json({
      accepted: true,
      message: "If a verified account exists for that email, a one-time reset link will arrive shortly.",
    }, { status: 202 });
  } catch {
    return NextResponse.json({ error: "Password recovery is temporarily unavailable." }, { status: 503 });
  }
}