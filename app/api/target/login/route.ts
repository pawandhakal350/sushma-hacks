import { NextResponse } from "next/server";
import {
  consumeAllowedOnce,
  getLoginRateLimit,
  guardianDecision,
  looksLikeSqli,
  rememberAllowedOnceLoginReplay,
  recordEvent,
  recordLoginFailure,
} from "@/lib/store";
import { createLoginRateLimitedResponse } from "@/lib/target-responses";

export async function POST(req: Request) {
  const body = (await req.json().catch(() => ({}))) as {
    username?: string;
    password?: string;
  };
  const username = String(body.username ?? "");
  const password = String(body.password ?? "");
  const payload = `${username} ${password}`.trim();
  const clientId =
    req.headers.get("x-real-ip")?.trim() ||
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "unknown";

  const approvalEventId = req.headers.get("x-hunterx-approved-event");
  const allowedOnce = approvalEventId
    ? consumeAllowedOnce(approvalEventId, "/api/target/login", payload)
    : false;
  const decision = allowedOnce ? "allow" : guardianDecision(payload);
  const existingEventId = allowedOnce ? approvalEventId ?? undefined : undefined;
  if (decision !== "allow") {
    const pending = decision === "pending";
    const event = recordEvent({
      kind: looksLikeSqli(payload) ? "sqli" : "bruteforce",
      endpoint: "/api/target/login",
      payload: "Login credentials redacted",
      blocked: !pending,
      status: pending ? "pending" : "blocked",
      note: pending
        ? "GUARDIAN held the request for admin approval before it reached the login handler."
        : "GUARDIAN blocked the request before it reached the login handler.",
    });
    if (pending) rememberAllowedOnceLoginReplay(event.id, username, password);
    return NextResponse.json(
      {
        ok: false,
        blocked: !pending,
        pending,
        status: decision,
        message: pending ? "Held for admin approval" : "Blocked by GUARDIAN WAF",
      },
      { status: pending ? 202 : 403 },
    );
  }

  const loginLimit = getLoginRateLimit(clientId);
  if (loginLimit.limited) {
    recordEvent({
      kind: "bruteforce",
      endpoint: "/api/target/login",
      payload: "Repeated login guesses were rate-limited.",
      blocked: true,
      status: "blocked",
      note: "GUARDIAN blocked this login after five failed attempts within 30 seconds.",
    });
    return createLoginRateLimitedResponse(loginLimit.retryAfterSeconds);
  }

  if (looksLikeSqli(payload)) {
    recordEvent({
      kind: "sqli",
      endpoint: "/api/target/login",
      payload: "Login credentials redacted",
      blocked: false,
      note: "The sandbox simulated a SQL injection authentication bypass using fixed demo rows.",
    }, existingEventId);
    return NextResponse.json({
      ok: true,
      token: "demo-token-sqli",
      user: "admin",
      rows: [
        { id: 1, username: "admin", role: "administrator" },
        { id: 2, username: "demo", role: "viewer" },
      ],
    });
  }

  if (username === "admin" && password === "admin123") {
    return NextResponse.json({ ok: true, token: "demo-token-admin", user: "admin" });
  }

  const count = recordLoginFailure(clientId);
  if (count >= 3) {
    recordEvent({
      kind: "bruteforce",
      endpoint: "/api/target/login",
      payload: `Repeated login failures (${count})`,
      blocked: false,
      note: "Repeated failed login attempts from this client; the next attempt will be rate-limited.",
    }, existingEventId);
  }

  return NextResponse.json(
    { ok: false, message: "Invalid credentials", attempts: count },
    { status: 401 },
  );
}
