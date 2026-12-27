<<<<<<< HEAD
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
=======
const NextResponse = Response;
import { getAuthenticatedUser } from "../../../../lib/auth.ts";
import { isRecord, readJsonBody } from "../../../../lib/http.ts";
import { consumeAllowedOnce, guardianDecision, looksLikeSqli, recordEvent } from "../../../../lib/store.ts";
import { loadWorkspaceState, saveWorkspaceState } from "../../../../lib/workspace-state.ts";

const attempts = new Map<string, { count: number; resetAt: number }>();
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const MAX_TRACKED_CLIENTS = 10_000;

function clientKey(request: Request): string {
  return request.headers.get("x-real-ip")?.trim() ||
    request.headers.get("x-forwarded-for")?.split(",").at(-1)?.trim() ||
    "unknown";
}

function nextAttempt(request: Request): number {
  const now = Date.now();
  for (const [key, entry] of attempts) {
    if (entry.resetAt <= now) attempts.delete(key);
  }
  const key = clientKey(request);
  if (attempts.size >= MAX_TRACKED_CLIENTS && !attempts.has(key)) {
    const oldest = attempts.keys().next().value;
    if (oldest) attempts.delete(oldest);
  }
  const entry = attempts.get(key);
  if (!entry || entry.resetAt <= now) {
    attempts.set(key, { count: 1, resetAt: now + ATTEMPT_WINDOW_MS });
    return 1;
  }
  entry.count += 1;
  return entry.count;
}
>>>>>>> ac20c1a (added ui changes)

export async function POST(req: Request) {
  const user = getAuthenticatedUser(req);
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });

  const parsed = await readJsonBody(req, 4096);
  if (!parsed.ok) return NextResponse.json({ error: parsed.error }, { status: parsed.status });
  if (
    !isRecord(parsed.value) ||
    typeof parsed.value.username !== "string" ||
    typeof parsed.value.password !== "string" ||
    parsed.value.username.length > 256 ||
    parsed.value.password.length > 1024
  ) {
    return NextResponse.json({ error: "Enter a valid username and password." }, { status: 400 });
  }
  try {
    await loadWorkspaceState(user.workspaceId);
  } catch {
    return NextResponse.json({ error: "Workspace data is temporarily unavailable." }, { status: 503 });
  }

  const username = parsed.value.username;
  const password = parsed.value.password;
  const payload = `${username} ${password}`.trim();
<<<<<<< HEAD
  const clientId =
    req.headers.get("x-real-ip")?.trim() ||
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "unknown";
=======
  const loggedPayload = `${username.slice(0, 256)} [password redacted]`;
>>>>>>> ac20c1a (added ui changes)

  const approvalEventId = req.headers.get("x-hunterx-approved-event");
  const allowedOnce = approvalEventId
    ? consumeAllowedOnce(approvalEventId, "/api/target/login", loggedPayload, user.workspaceId)
    : false;
  const decision = allowedOnce ? "allow" : guardianDecision(payload, user.workspaceId);
  const existingEventId = allowedOnce ? approvalEventId ?? undefined : undefined;
  if (decision !== "allow") {
    const pending = decision === "pending";
    const event = recordEvent({
      kind: looksLikeSqli(payload) ? "sqli" : "bruteforce",
      endpoint: "/api/target/login",
<<<<<<< HEAD
      payload: "Login credentials redacted",
      blocked: !pending,
      status: pending ? "pending" : "blocked",
      note: pending
        ? "GUARDIAN held the request for admin approval before it reached the login handler."
        : "GUARDIAN blocked the request before it reached the login handler.",
    });
    if (pending) rememberAllowedOnceLoginReplay(event.id, username, password);
=======
      payload: loggedPayload,
      blocked: !pending,
      status: pending ? "pending" : "blocked",
      replay: { username },
      note: pending
        ? "GUARDIAN held the request for admin approval before it reached the login handler."
        : "GUARDIAN blocked the request before it reached the login handler.",
    }, undefined, user.workspaceId);
    await saveWorkspaceState(user.workspaceId);
>>>>>>> ac20c1a (added ui changes)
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
<<<<<<< HEAD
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
=======
      payload: loggedPayload,
      blocked: false,
      note: "Injection-like input was treated as ordinary credentials; this handler executes no SQL and granted no access.",
    }, existingEventId, user.workspaceId);
  }

  const count = nextAttempt(req);
>>>>>>> ac20c1a (added ui changes)

  const count = recordLoginFailure(clientId);
  if (count >= 3) {
    recordEvent({
      kind: "bruteforce",
      endpoint: "/api/target/login",
<<<<<<< HEAD
      payload: `Repeated login failures (${count})`,
      blocked: false,
      note: "Repeated failed login attempts from this client; the next attempt will be rate-limited.",
    }, existingEventId);
=======
      payload: `username=${username.slice(0, 128)} (attempt ${count}; password redacted)`,
      blocked: false,
      note: "Repeated invalid credentials were observed. No credential is accepted by this built-in target.",
    }, existingEventId, user.workspaceId);
>>>>>>> ac20c1a (added ui changes)
  }

  if (count > 20) {
    try {
      await saveWorkspaceState(user.workspaceId);
    } catch {
      return NextResponse.json({ error: "Workspace changes could not be saved." }, { status: 503 });
    }
    return NextResponse.json(
      { ok: false, message: "Too many login attempts. Try again later." },
      { status: 429, headers: { "retry-after": "900" } },
    );
  }

  try {
    await saveWorkspaceState(user.workspaceId);
  } catch {
    return NextResponse.json({ error: "Workspace changes could not be saved." }, { status: 503 });
  }
  return NextResponse.json(
    { ok: false, message: "Invalid credentials" },
    { status: 401 },
  );
}
