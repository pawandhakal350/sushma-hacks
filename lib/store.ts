import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
export { DEFAULT_SQLI_RULE, DEFAULT_XSS_RULE } from "./waf-rules.mjs";

export type AttackKind = "sqli" | "xss" | "bruteforce";
export type Severity = "critical" | "high" | "medium" | "low";

export type AttackEvent = {
  id: string;
  kind: AttackKind;
  endpoint: string;
  payload: string;
  blocked: boolean;
  status: "pending" | "blocked" | "passed";
  at: number;
  note: string;
  replay?: { username: string; password: string } | { query: string };
  ai?: string;
};

export type Finding = {
  id: string;
  endpoint: string;
  kind: AttackKind | "headers";
  severity: Severity;
  title: string;
  plain: string;
  fix: string;
  rule: string;
  pushed: boolean;
};

export type GuardianMode = "auto" | "approval" | "monitoring";

export type Pending = {
  id: string;
  eventId: string;
  rule: string;
  at: number;
};

export type PendingApproval = {
  eventId: string;
  at: number;
};

export type ScanRecord = { id: string; at: number; findings: number };

export type ScanInsight = {
  summary: string;
  fixes: Record<string, string>;
  source: "gemini" | "static";
};

export type State = {
  score: number;
  events: AttackEvent[];
  findings: Finding[];
  mode: GuardianMode;
  pending: Pending[];
  pendingApprovals: PendingApproval[];
  allowedOnce: string[];
  scans: ScanRecord[];
  rules: string[];
  insight?: ScanInsight;
};

const LOGIN_FAILURE_LIMIT = 5;
const LOGIN_FAILURE_WINDOW_MS = 30_000;
const MAX_LOGIN_RATE_LIMIT_CLIENTS = 10_000;
const g = globalThis as unknown as {
  __hunterx?: State;
  __hunterxLoginFailures?: Map<string, number[]>;
  __hunterxLoginFailureCleanupAt?: number;
};
const stateFile = join(process.cwd(), "data", "hunterx-state.json");

function loginFailures(): Map<string, number[]> {
  return (g.__hunterxLoginFailures ??= new Map());
}

function pruneExpiredLoginFailures(now: number): void {
  if (now - (g.__hunterxLoginFailureCleanupAt ?? 0) < LOGIN_FAILURE_WINDOW_MS) return;

  const failures = loginFailures();
  for (const [clientId, timestamps] of failures) {
    const recent = timestamps.filter((timestamp) => timestamp > now - LOGIN_FAILURE_WINDOW_MS);
    if (recent.length === 0) failures.delete(clientId);
    else if (recent.length !== timestamps.length) failures.set(clientId, recent);
  }
  g.__hunterxLoginFailureCleanupAt = now;
}

function recentLoginFailures(clientId: string, now: number): number[] {
  const failures = loginFailures();
  const recent = (failures.get(clientId) ?? []).filter(
    (timestamp) => timestamp > now - LOGIN_FAILURE_WINDOW_MS,
  );
  if (recent.length === 0) failures.delete(clientId);
  else failures.set(clientId, recent);
  return recent;
}

export function getLoginRateLimit(clientId: string, now = Date.now()) {
  pruneExpiredLoginFailures(now);
  const recent = recentLoginFailures(clientId, now);
  if (recent.length === 0 && loginFailures().size >= MAX_LOGIN_RATE_LIMIT_CLIENTS) {
    return {
      limited: true,
      retryAfterSeconds: Math.ceil(LOGIN_FAILURE_WINDOW_MS / 1000),
      failedAttempts: LOGIN_FAILURE_LIMIT,
    };
  }
  const limited = recent.length >= LOGIN_FAILURE_LIMIT;
  return {
    limited,
    retryAfterSeconds: limited
      ? Math.max(1, Math.ceil((recent[0] + LOGIN_FAILURE_WINDOW_MS - now) / 1000))
      : 0,
    failedAttempts: recent.length,
  };
}

export function recordLoginFailure(clientId: string, now = Date.now()): number {
  pruneExpiredLoginFailures(now);
  const recent = recentLoginFailures(clientId, now);
  if (recent.length === 0 && loginFailures().size >= MAX_LOGIN_RATE_LIMIT_CLIENTS) {
    return LOGIN_FAILURE_LIMIT;
  }
  recent.push(now);
  loginFailures().set(clientId, recent);
  return recent.length;
}

function clearLoginRateLimits(): void {
  g.__hunterxLoginFailures?.clear();
  g.__hunterxLoginFailureCleanupAt = undefined;
}

function createInitialState(): State {
  return {
    score: 42,
    events: [],
    findings: [],
    mode: "auto",
    pending: [],
    pendingApprovals: [],
    allowedOnce: [],
    scans: [],
    rules: [],
  };
}

function normalizeEncodedPayload(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value
      .replace(/%27/gi, "'")
      .replace(/%2f/gi, "/")
      .replace(/%2a/gi, "*")
      .replace(/%3d/gi, "=")
      .replace(/%20/gi, " ");
  }
}

function loadState(): State | null {
  try {
    const parsed = JSON.parse(readFileSync(stateFile, "utf8")) as Partial<State>;
    if (
      typeof parsed.score !== "number" ||
      !Array.isArray(parsed.events) ||
      !Array.isArray(parsed.findings) ||
      !Array.isArray(parsed.rules) ||
      (parsed.mode !== "auto" && parsed.mode !== "approval" && parsed.mode !== "monitoring")
    ) {
      throw new Error("Persisted HUNTERX state has an invalid shape.");
    }
    return { ...createInitialState(), ...parsed };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    console.error("Could not load persisted HUNTERX state; using fresh in-memory state.", error);
    return null;
  }
}

export function persistState(): void {
  const temporaryFile = `${stateFile}.${process.pid}.tmp`;
  try {
    mkdirSync(join(process.cwd(), "data"), { recursive: true });
    writeFileSync(temporaryFile, JSON.stringify(getState(), null, 2), "utf8");
    renameSync(temporaryFile, stateFile);
  } catch (error) {
    try {
      rmSync(temporaryFile, { force: true });
    } catch (cleanupError) {
      console.error("Could not clean up temporary HUNTERX state file.", cleanupError);
    }
    console.error("Could not persist HUNTERX state; continuing with in-memory state.", error);
  }
}

export function getState(): State {
  if (!g.__hunterx) {
    g.__hunterx = loadState() ?? createInitialState();
  }
  const s = g.__hunterx;
  s.pendingApprovals ??= [];
  s.allowedOnce ??= [];
  for (const event of s.events) {
    event.status ??= event.blocked ? "blocked" : "passed";
  }
  return s;
}

export function adjustScore(delta: number) {
  const s = getState();
  s.score = Math.max(0, Math.min(100, s.score + delta));
  persistState();
}

export function resetState(): State {
  g.__hunterx = createInitialState();
  clearLoginRateLimits();
  persistState();
  return g.__hunterx;
}

export function recordEvent(
  event: Omit<AttackEvent, "id" | "at" | "status"> & { status?: AttackEvent["status"] },
  existingEventId?: string,
): AttackEvent {
  const s = getState();
  const status = event.status ?? (event.blocked ? "blocked" : "passed");
  const existing = existingEventId
    ? s.events.find((item) => item.id === existingEventId)
    : undefined;
  if (existing) {
    Object.assign(existing, event, { blocked: status === "blocked", status });
    persistState();
    return existing;
  }
  const full: AttackEvent = {
    ...event,
    blocked: status === "blocked",
    status,
    id: crypto.randomUUID(),
    at: Date.now(),
  };
  s.events.unshift(full);
  s.events = s.events.slice(0, 60);
  const retainedEventIds = new Set(s.events.map((item) => item.id));
  s.pendingApprovals = s.pendingApprovals.filter((approval) =>
    retainedEventIds.has(approval.eventId),
  );
  s.allowedOnce = s.allowedOnce.filter((eventId) => retainedEventIds.has(eventId));
  if (status === "pending") {
    s.pendingApprovals.unshift({ eventId: full.id, at: full.at });
    s.pendingApprovals = s.pendingApprovals.slice(0, 60);
  } else {
    adjustScore(status === "blocked" ? 2 : -3);
  }
  persistState();
  return full;
}

export function resolvePendingApproval(
  eventId: string,
  status: "blocked" | "passed",
): AttackEvent | null {
  const s = getState();
  const event = s.events.find((item) => item.id === eventId);
  if (
    !event ||
    event.status !== "pending" ||
    !s.pendingApprovals.some((approval) => approval.eventId === eventId)
  ) {
    return null;
  }

  s.pendingApprovals = s.pendingApprovals.filter((approval) => approval.eventId !== eventId);
  event.status = status;
  event.blocked = status === "blocked";
  event.note =
    status === "blocked"
      ? "An administrator approved blocking this held request."
      : "An administrator allowed this held request once.";
  adjustScore(status === "blocked" ? 2 : -3);
  persistState();
  return event;
}

export function authorizePendingApproval(eventId: string): boolean {
  const s = getState();
  const event = s.events.find((item) => item.id === eventId);
  if (
    !event ||
    event.status !== "pending" ||
    !s.pendingApprovals.some((approval) => approval.eventId === eventId)
  ) {
    return false;
  }
  if (!s.allowedOnce.includes(eventId)) s.allowedOnce.push(eventId);
  persistState();
  return true;
}

export function consumeAllowedOnce(eventId: string, endpoint: string, payload: string): boolean {
  const s = getState();
  const event = s.events.find((item) => item.id === eventId);
  if (
    !s.allowedOnce.includes(eventId) ||
    !event ||
    event.endpoint !== endpoint ||
    event.payload !== payload
  ) {
    return false;
  }
  s.allowedOnce = s.allowedOnce.filter((id) => id !== eventId);
  persistState();
  return resolvePendingApproval(eventId, "passed") !== null;
}

export function guardianDecision(payload: string): "allow" | "block" | "pending" {
  const s = getState();
  const normalized = normalizeEncodedPayload(payload);
  const matchesRule = s.rules.some((rule) => {
    try {
      const pattern = new RegExp(rule, "i");
      return pattern.test(payload) || pattern.test(normalized);
    } catch {
      return false;
    }
  });
  if (!matchesRule) return "allow";
  if (s.mode === "monitoring") return "allow";
  return s.mode === "auto" ? "block" : "pending";
}

export function looksLikeSqli(value: string): boolean {
  const normalized = normalizeEncodedPayload(value);
  return (
    /\/\*|\*\//i.test(normalized) ||
    /--/i.test(normalized) ||
    /'\s*or\s*'?\s*\d+'?\s*=\s*'?\s*\d+/i.test(normalized) ||
    /'\s*or\s*'[^']*'\s*=\s*'[^']*'/i.test(normalized) ||
    /union\s+select/i.test(normalized) ||
    /;\s*drop\s+table/i.test(normalized)
  );
}

export function looksLikeXss(value: string): boolean {
  return /<\s*(script|svg|img|iframe)\b/i.test(value) ||
    /on(load|error|mouseover)\s*=/i.test(value) ||
    /javascript\s*:/i.test(value) ||
    /alert\s*\(/i.test(value);
}
