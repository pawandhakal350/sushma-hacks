import { NextResponse } from "next/server";
import { consumeAllowedOnce, guardianDecision, looksLikeSqli, recordEvent } from "@/lib/store";

const attempts = new Map<string, number>();

export async function POST(req: Request) {
  const body = (await req.json().catch(() => ({}))) as {
    username?: string;
    password?: string;
  };
  const username = String(body.username ?? "");
  const password = String(body.password ?? "");
  const payload = `${username} ${password}`.trim();

  const approvalEventId = req.headers.get("x-hunterx-approved-event");
  const allowedOnce = approvalEventId
    ? consumeAllowedOnce(approvalEventId, "/api/target/login", payload)
    : false;
  const decision = allowedOnce ? "allow" : guardianDecision(payload);
  const existingEventId = allowedOnce ? approvalEventId ?? undefined : undefined;
  if (decision !== "allow") {
    const pending = decision === "pending";
    recordEvent({
      kind: looksLikeSqli(payload) ? "sqli" : "bruteforce",
      endpoint: "/api/target/login",
      payload,
      blocked: !pending,
      status: pending ? "pending" : "blocked",
      replay: { username, password },
      note: pending
        ? "GUARDIAN held the request for admin approval before it reached the login handler."
        : "GUARDIAN blocked the request before it reached the login handler.",
    });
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

  if (looksLikeSqli(payload)) {
    recordEvent({
      kind: "sqli",
      endpoint: "/api/target/login",
      payload,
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

  const key = username || "anonymous";
  const count = (attempts.get(key) ?? 0) + 1;
  attempts.set(key, count);

  if (username === "admin" && password === "admin123") {
    attempts.delete(key);
    return NextResponse.json({ ok: true, token: "demo-token-admin", user: "admin" });
  }

  if (count >= 3) {
    recordEvent({
      kind: "bruteforce",
      endpoint: "/api/target/login",
      payload: `username=${username} (attempt ${count})`,
      blocked: false,
      note: "No rate limiting: repeated password guesses are accepted without lockout.",
    }, existingEventId);
  }

  return NextResponse.json(
    { ok: false, message: "Invalid credentials", attempts: count },
    { status: 401 },
  );
}
