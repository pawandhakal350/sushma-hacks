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
  replay?: { username: string } | { query: string };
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

export type GuardianMode = "auto" | "approval";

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
  }
  const s = states.get(workspaceId)!;
  s.pendingApprovals ??= [];
  s.allowedOnce ??= [];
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

export function setWorkspaceState(workspaceId: string, state: State): void {
  workspaceStates().set(workspaceId, state);
}

export function adjustScore(delta: number, workspaceId = "default") {
  const s = getState(workspaceId);
  s.score = Math.max(0, Math.min(100, s.score + delta));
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
    adjustScore(status === "blocked" ? 2 : -3, workspaceId);
  }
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
  event.status = status;
  event.blocked = status === "blocked";
  event.note =
    status === "blocked"
      ? "An administrator approved blocking this held request."
      : "An administrator allowed this held request once.";
  adjustScore(status === "blocked" ? 2 : -3, workspaceId);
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
  return true;
}

export function consumeAllowedOnce(eventId: string, endpoint: string, payload: string, workspaceId = "default"): boolean {
  const s = getState(workspaceId);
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
  return resolvePendingApproval(eventId, "passed", workspaceId) !== null;
}

export function guardianDecision(payload: string, workspaceId = "default"): "allow" | "block" | "pending" {
  const s = getState(workspaceId);
  const matchesRule = s.rules.some((rule) => {
    try {
      return new RegExp(rule, "i").test(payload);
    } catch {
      return false;
    }
  });
  if (!matchesRule) return "allow";
  return s.mode === "auto" ? "block" : "pending";
}

export function looksLikeSqli(value: string): boolean {
  return (
    /'\s*or\s*'?\d+'?\s*=\s*'?\d+/i.test(value) ||
    /'\s*or\s*'[^']*'\s*=\s*'[^']*'/i.test(value) ||
    /union\s+select/i.test(value) ||
    /'\s*--/.test(value) ||
    /;\s*drop\s+table/i.test(value)
  );
}

export function looksLikeXss(value: string): boolean {
  return /<script/i.test(value) || /onerror\s*=/i.test(value) || /<img[^>]+onerror/i.test(value) || /javascript:/i.test(value);
}
