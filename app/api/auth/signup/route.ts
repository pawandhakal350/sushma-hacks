const NextResponse = Response;
import { createAccount, deleteUnverifiedAccount } from "../../../../lib/accounts.ts";
import { isAuthConfigured } from "../../../../lib/auth.ts";
import { isDatabaseConfigured } from "../../../../lib/database.ts";
import { isSmtpConfigured, sendVerificationEmail } from "../../../../lib/mailer.ts";
import { isRecord, readJsonBody } from "../../../../lib/http.ts";
import { rateLimitRequest } from "../../../../lib/rate-limit.ts";

const attempts = new Map<string, { count: number; resetAt: number }>();
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export async function POST(request: Request) {
  if (!isAuthConfigured() || !isDatabaseConfigured() || !isSmtpConfigured()) {
    return NextResponse.json({ error: "Account creation is not configured. Contact the administrator." }, { status: 503 });
  }
  if (!request.headers.get("origin") || new URL(request.headers.get("origin")!).origin !== new URL(request.url).origin) {
    return NextResponse.json({ error: "Request origin is not allowed." }, { status: 403 });
  }

  const retryAfter = rateLimitRequest(request, attempts, { limit: 5, windowMs: 60 * 60 * 1000 });
  if (retryAfter !== null) {
    return NextResponse.json({ error: "Too many account requests. Try again later." }, {
      status: 429,
      headers: { "retry-after": String(retryAfter) },
    });
  }

  const parsed = await readJsonBody(request, 4096);
  if (!parsed.ok) return NextResponse.json({ error: parsed.error }, { status: parsed.status });
  if (
    !isRecord(parsed.value) ||
    typeof parsed.value.email !== "string" ||
    typeof parsed.value.displayName !== "string" ||
    typeof parsed.value.password !== "string" ||
    typeof parsed.value.passwordConfirmation !== "string"
  ) {
    return NextResponse.json({ error: "Complete every field to create your account." }, { status: 400 });
  }

  const email = parsed.value.email.trim().toLowerCase();
  const displayName = parsed.value.displayName.trim();
  const password = parsed.value.password;
  if (email.length > 254 || !EMAIL_PATTERN.test(email)) {
    return NextResponse.json({ error: "Enter a valid email address." }, { status: 400 });
  }
  if (!displayName || displayName.length > 80) {
    return NextResponse.json({ error: "Name must be between 1 and 80 characters." }, { status: 400 });
  }
  if (password.length < 12 || password.length > 128) {
    return NextResponse.json({ error: "Use a password between 12 and 128 characters." }, { status: 400 });
  }
  if (parsed.value.passwordConfirmation !== password) {
    return NextResponse.json({ error: "The passwords do not match." }, { status: 400 });
  }

  try {
    const { account, verificationToken } = await createAccount({ email, displayName, password });
    try {
      await sendVerificationEmail(email, verificationToken);
    } catch {
      await deleteUnverifiedAccount(account.id);
      return NextResponse.json({ error: "Verification email could not be sent. Try again later." }, { status: 503 });
    }
    return NextResponse.json({
      created: true,
      message: "Check your email for a verification link to finish setting up your account.",
    }, { status: 201 });
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "23505") {
      return NextResponse.json({ error: "An account with this email already exists. Sign in or reset your password." }, { status: 409 });
    }
    console.error("Account creation failed.");
    return NextResponse.json({ error: "Account creation is temporarily unavailable." }, { status: 503 });
  }
}