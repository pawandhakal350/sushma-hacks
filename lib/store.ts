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

const g = globalThis as unknown as { __hunterx?: State };

export function getState(): State {
  if (!g.__hunterx) {
    g.__hunterx = {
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
  return resolvePendingApproval(eventId, "passed") !== null;
}

export function guardianDecision(payload: string): "allow" | "block" | "pending" {
  const s = getState();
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
