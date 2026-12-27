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
<<<<<<< HEAD
=======
  replay?: { username: string } | { query: string };
>>>>>>> ac20c1a (added ui changes)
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

export type AdminSessionMetadata = {
  sessionId: string;
  operatorName: string;
  signedInAt: number;
  expiresAt: number;
  rememberMe: boolean;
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
  adminSession: AdminSessionMetadata | null;
  loginHistory: AdminSessionMetadata[];
  insight?: ScanInsight;
};

<<<<<<< HEAD
const LOGIN_FAILURE_LIMIT = 5;
const LOGIN_FAILURE_WINDOW_MS = 30_000;
const ADMIN_LOGIN_FAILURE_LIMIT = 10;
const ADMIN_LOGIN_FAILURE_WINDOW_MS = 60_000;
const ADMIN_GLOBAL_LOGIN_FAILURE_LIMIT = 50;
const MAX_ADMIN_LOGIN_HISTORY = 20;
const MAX_LOGIN_RATE_LIMIT_CLIENTS = 10_000;
const LOGIN_CREDENTIALS_REDACTED = "Login credentials redacted";
type LoginReplay = { username: string; password: string; payload: string };
const g = globalThis as unknown as {
  __hunterx?: State;
  __hunterxLoginFailures?: Map<string, number[]>;
  __hunterxLoginFailureCleanupAt?: number;
  __hunterxAdminLoginFailures?: Map<string, number[]>;
  __hunterxAdminLoginFailureCleanupAt?: number;
  __hunterxAdminGlobalLoginFailures?: number[];
  __hunterxAllowedOnceLoginReplay?: Map<string, LoginReplay>;
};
const stateFile = join(process.cwd(), "data", "hunterx-state.json");
let loadedStateWasSanitized = false;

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

function adminLoginFailures(): Map<string, number[]> {
  return (g.__hunterxAdminLoginFailures ??= new Map());
}

function adminGlobalLoginFailures(): number[] {
  return (g.__hunterxAdminGlobalLoginFailures ??= []);
}

function allowedOnceLoginReplay(): Map<string, LoginReplay> {
  return (g.__hunterxAllowedOnceLoginReplay ??= new Map());
}

function pruneAdminLoginFailures(now: number): void {
  if (now - (g.__hunterxAdminLoginFailureCleanupAt ?? 0) < ADMIN_LOGIN_FAILURE_WINDOW_MS) {
    return;
  }
  const failures = adminLoginFailures();
  for (const [clientId, timestamps] of failures) {
    const recent = timestamps.filter((timestamp) => timestamp > now - ADMIN_LOGIN_FAILURE_WINDOW_MS);
    if (recent.length === 0) failures.delete(clientId);
    else if (recent.length !== timestamps.length) failures.set(clientId, recent);
  }
  g.__hunterxAdminLoginFailureCleanupAt = now;
}

export function getAdminLoginRateLimit(clientId: string, now = Date.now()) {
  pruneAdminLoginFailures(now);
  const failures = adminLoginFailures();
  if (!failures.has(clientId) && failures.size >= MAX_LOGIN_RATE_LIMIT_CLIENTS) {
    return {
      limited: true,
      retryAfterSeconds: Math.ceil(ADMIN_LOGIN_FAILURE_WINDOW_MS / 1000),
      failedAttempts: ADMIN_LOGIN_FAILURE_LIMIT,
    };
  }
  const recent = (failures.get(clientId) ?? []).filter(
    (timestamp) => timestamp > now - ADMIN_LOGIN_FAILURE_WINDOW_MS,
  );
  if (recent.length === 0) failures.delete(clientId);
  else failures.set(clientId, recent);

  const limited = recent.length >= ADMIN_LOGIN_FAILURE_LIMIT;
  return {
    limited,
    retryAfterSeconds: limited
      ? Math.max(1, Math.ceil((recent[0] + ADMIN_LOGIN_FAILURE_WINDOW_MS - now) / 1000))
      : 0,
    failedAttempts: recent.length,
  };
}

export function recordAdminLoginFailure(clientId: string, now = Date.now()): number {
  pruneAdminLoginFailures(now);
  const failures = adminLoginFailures();
  if (!failures.has(clientId) && failures.size >= MAX_LOGIN_RATE_LIMIT_CLIENTS) {
    return ADMIN_LOGIN_FAILURE_LIMIT;
  }
  const recent = (failures.get(clientId) ?? []).filter(
    (timestamp) => timestamp > now - ADMIN_LOGIN_FAILURE_WINDOW_MS,
  );
  recent.push(now);
  failures.set(clientId, recent);
  return recent.length;
}

export function getAdminGlobalLoginRateLimit(now = Date.now()) {
  const recent = adminGlobalLoginFailures().filter(
    (timestamp) => timestamp > now - ADMIN_LOGIN_FAILURE_WINDOW_MS,
  );
  if (recent.length === 0) g.__hunterxAdminGlobalLoginFailures = [];
  else g.__hunterxAdminGlobalLoginFailures = recent;

  const limited = recent.length >= ADMIN_GLOBAL_LOGIN_FAILURE_LIMIT;
  return {
    limited,
    retryAfterSeconds: limited
      ? Math.max(1, Math.ceil((recent[0] + ADMIN_LOGIN_FAILURE_WINDOW_MS - now) / 1000))
      : 0,
    failedAttempts: recent.length,
  };
}

export function recordAdminGlobalLoginFailure(now = Date.now()): number {
  const failures = adminGlobalLoginFailures().filter(
    (timestamp) => timestamp > now - ADMIN_LOGIN_FAILURE_WINDOW_MS,
  );
  failures.push(now);
  g.__hunterxAdminGlobalLoginFailures = failures;
  return failures.length;
}

export function clearAdminLoginFailures(clientId?: string): void {
  if (clientId) {
    g.__hunterxAdminLoginFailures?.delete(clientId);
  } else {
    g.__hunterxAdminLoginFailures?.clear();
    g.__hunterxAdminGlobalLoginFailures = [];
  }
}

function clearLoginRateLimits(): void {
  g.__hunterxLoginFailures?.clear();
  g.__hunterxLoginFailureCleanupAt = undefined;
  clearAdminLoginFailures();
  g.__hunterxAdminLoginFailureCleanupAt = undefined;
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
    adminSession: null,
    loginHistory: [],
  };
}

function isAdminSessionMetadata(value: unknown): value is AdminSessionMetadata {
  if (!value || typeof value !== "object") return false;
  const session = value as Partial<AdminSessionMetadata>;
  return (
    typeof session.sessionId === "string" &&
    typeof session.operatorName === "string" &&
    session.operatorName.length > 0 &&
    Number.isSafeInteger(session.signedInAt) &&
    Number.isSafeInteger(session.expiresAt) &&
    typeof session.rememberMe === "boolean"
  );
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
    const events = parsed.events.map((event) => {
      const restored = { ...event } as AttackEvent & {
        replay?: unknown;
        password?: unknown;
      };
      let redactAi = false;
      if (restored.endpoint === "/api/target/login") {
        if (restored.payload !== LOGIN_CREDENTIALS_REDACTED) {
          restored.payload = LOGIN_CREDENTIALS_REDACTED;
          redactAi = true;
          loadedStateWasSanitized = true;
        }
      }
      if (restored.replay !== undefined) {
        delete restored.replay;
        loadedStateWasSanitized = true;
        if (restored.endpoint === "/api/target/login") redactAi = true;
      }
      if ("password" in restored) {
        delete restored.password;
        loadedStateWasSanitized = true;
        redactAi = true;
      }
      if (redactAi && restored.ai !== undefined) {
        delete restored.ai;
        loadedStateWasSanitized = true;
      }
      return restored;
    });
    const loginHistory = Array.isArray(parsed.loginHistory)
      ? parsed.loginHistory.filter(isAdminSessionMetadata).slice(0, MAX_ADMIN_LOGIN_HISTORY)
      : [];
    return {
      ...createInitialState(),
      ...parsed,
      events,
      adminSession: isAdminSessionMetadata(parsed.adminSession) ? parsed.adminSession : null,
      loginHistory,
    };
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
    console.error("Could not persist HUNTERX state.", error);
    throw error;
  }
}

export function getState(): State {
  if (!g.__hunterx) {
    g.__hunterx = loadState() ?? createInitialState();
    if (loadedStateWasSanitized) {
      loadedStateWasSanitized = false;
      persistState();
    }
=======
const g = globalThis as unknown as { __hunterx?: State; __hunterxWorkspaces?: Map<string, State> };

function workspaceStates(): Map<string, State> {
  if (!g.__hunterxWorkspaces) {
    g.__hunterxWorkspaces = new Map();
    if (g.__hunterx) g.__hunterxWorkspaces.set("default", g.__hunterx);
  }
  return g.__hunterxWorkspaces;
}

export function getState(workspaceId = "default"): State {
  const states = workspaceStates();
  if (!states.has(workspaceId)) {
    states.set(workspaceId, {
      score: 42,
      events: [],
      findings: [],
      mode: "auto",
      pending: [],
      pendingApprovals: [],
      allowedOnce: [],
      scans: [],
      rules: [],
    });
>>>>>>> ac20c1a (added ui changes)
  }
  const s = states.get(workspaceId)!;
  s.pendingApprovals ??= [];
  s.allowedOnce ??= [];
  s.adminSession ??= null;
  s.loginHistory ??= [];
  for (const event of s.events) {
    event.status ??= event.blocked ? "blocked" : "passed";
    if (event.endpoint === "/api/target/login") {
      const legacyReplay = event.replay as ({ username?: string; password?: string } | { query: string }) | undefined;
      const username = legacyReplay && "username" in legacyReplay && typeof legacyReplay.username === "string"
        ? legacyReplay.username
        : "";
      const safePayload = username ? `${username} [password redacted]` : "Login attempt [password redacted]";
      if (event.payload !== safePayload) event.ai = undefined;
      event.payload = safePayload;
      event.replay = username ? { username } : undefined;
    }
  }
  return s;
}

<<<<<<< HEAD
export function getAdminVisibleState(authenticated: boolean): State {
  const state = getState();
  return authenticated ? state : { ...state, events: [], pendingApprovals: [] };
}

export function adjustScore(delta: number) {
  const s = getState();
=======
export function setWorkspaceState(workspaceId: string, state: State): void {
  workspaceStates().set(workspaceId, state);
}

export function adjustScore(delta: number, workspaceId = "default") {
  const s = getState(workspaceId);
>>>>>>> ac20c1a (added ui changes)
  s.score = Math.max(0, Math.min(100, s.score + delta));
  persistState();
}

export function resetState(): State {
  const current = getState();
  g.__hunterx = {
    ...createInitialState(),
    adminSession: current.adminSession,
    loginHistory: current.loginHistory,
  };
  clearLoginRateLimits();
  g.__hunterxAllowedOnceLoginReplay?.clear();
  persistState();
  return g.__hunterx;
}

export function getAdminSession(now = Date.now()): AdminSessionMetadata | null {
  const session = getState().adminSession;
  return session && session.expiresAt > now ? session : null;
}

export function getAdminLoginHistory(): AdminSessionMetadata[] {
  return getState().loginHistory;
}

export function recordAdminLogin(session: AdminSessionMetadata): void {
  if (!isAdminSessionMetadata(session) || session.expiresAt <= session.signedInAt) {
    throw new TypeError("Admin session metadata is invalid.");
  }
  const state = getState();
  state.adminSession = { ...session };
  state.loginHistory.unshift({ ...session });
  state.loginHistory = state.loginHistory.slice(0, MAX_ADMIN_LOGIN_HISTORY);
  persistState();
}

export function clearAdminSession(sessionId?: string): boolean {
  const state = getState();
  if (!state.adminSession || (sessionId && state.adminSession.sessionId !== sessionId)) {
    return false;
  }
  state.adminSession = null;
  persistState();
  return true;
}

export function recordEvent(
  event: Omit<AttackEvent, "id" | "at" | "status"> & { status?: AttackEvent["status"] },
  existingEventId?: string,
  workspaceId = "default",
): AttackEvent {
  const s = getState(workspaceId);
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
  for (const eventId of allowedOnceLoginReplay().keys()) {
    if (!retainedEventIds.has(eventId)) allowedOnceLoginReplay().delete(eventId);
  }
  s.pendingApprovals = s.pendingApprovals.filter((approval) =>
    retainedEventIds.has(approval.eventId),
  );
  s.allowedOnce = s.allowedOnce.filter((eventId) => retainedEventIds.has(eventId));
  if (status === "pending") {
    s.pendingApprovals.unshift({ eventId: full.id, at: full.at });
    s.pendingApprovals = s.pendingApprovals.slice(0, 60);
  } else {
    adjustScore(status === "blocked" ? 2 : -3, workspaceId);
  }
  persistState();
  return full;
}

export function resolvePendingApproval(
  eventId: string,
  status: "blocked" | "passed",
  workspaceId = "default",
): AttackEvent | null {
  const s = getState(workspaceId);
  const event = s.events.find((item) => item.id === eventId);
  if (
    !event ||
    event.status !== "pending" ||
    !s.pendingApprovals.some((approval) => approval.eventId === eventId)
  ) {
    return null;
  }

  s.pendingApprovals = s.pendingApprovals.filter((approval) => approval.eventId !== eventId);
  allowedOnceLoginReplay().delete(eventId);
  event.status = status;
  event.blocked = status === "blocked";
  event.note =
    status === "blocked"
      ? "An administrator approved blocking this held request."
      : "An administrator allowed this held request once.";
<<<<<<< HEAD
  adjustScore(status === "blocked" ? 2 : -3);
  persistState();
=======
  adjustScore(status === "blocked" ? 2 : -3, workspaceId);
>>>>>>> ac20c1a (added ui changes)
  return event;
}

export function authorizePendingApproval(eventId: string, workspaceId = "default"): boolean {
  const s = getState(workspaceId);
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

<<<<<<< HEAD
export function rememberAllowedOnceLoginReplay(
  eventId: string,
  username: string,
  password: string,
): void {
  allowedOnceLoginReplay().set(eventId, {
    username,
    password,
    payload: `${username} ${password}`.trim(),
  });
}

export function getAllowedOnceLoginReplay(
  eventId: string,
): { username: string; password: string } | null {
  const event = getState().events.find((item) => item.id === eventId);
  const replay = allowedOnceLoginReplay().get(eventId);
  if (!event || event.endpoint !== "/api/target/login" || event.status !== "pending" || !replay) {
    return null;
  }
  return { username: replay.username, password: replay.password };
}

export function consumeAllowedOnce(eventId: string, endpoint: string, payload: string): boolean {
  const s = getState();
=======
export function consumeAllowedOnce(eventId: string, endpoint: string, payload: string, workspaceId = "default"): boolean {
  const s = getState(workspaceId);
>>>>>>> ac20c1a (added ui changes)
  const event = s.events.find((item) => item.id === eventId);
  if (
    !s.allowedOnce.includes(eventId) ||
    !event ||
    event.endpoint !== endpoint
  ) {
    return false;
  }
  if (endpoint === "/api/target/login") {
    const replay = allowedOnceLoginReplay().get(eventId);
    if (!replay || replay.payload !== payload) return false;
    allowedOnceLoginReplay().delete(eventId);
  } else if (event.payload !== payload) {
    return false;
  }
  s.allowedOnce = s.allowedOnce.filter((id) => id !== eventId);
<<<<<<< HEAD
  persistState();
  return resolvePendingApproval(eventId, "passed") !== null;
}

export function guardianDecision(payload: string): "allow" | "block" | "pending" {
  const s = getState();
  const normalized = normalizeEncodedPayload(payload);
=======
  return resolvePendingApproval(eventId, "passed", workspaceId) !== null;
}

export function guardianDecision(payload: string, workspaceId = "default"): "allow" | "block" | "pending" {
  const s = getState(workspaceId);
>>>>>>> ac20c1a (added ui changes)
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
    /(?:'|")--/i.test(normalized) ||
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
