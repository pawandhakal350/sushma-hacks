const NextResponse = Response;
import {
  getAuthenticatedUser,
  isSameOriginRequest,
} from "../../../lib/auth.ts";
import { isRecord, readJsonBody } from "../../../lib/http.ts";
import {
  adjustScore,
  authorizePendingApproval,
  getAdminSession,
  getAdminVisibleState,
  getState,
  getAllowedOnceLoginReplay,
  persistState,
  resetState,
  resolvePendingApproval,
<<<<<<< HEAD
} from "@/lib/store";
import { explainEvent, explainScan } from "@/lib/ai";
import {
  getAdminSessionToken,
  getAdminSessionTokenClaims,
  requireAdminSession,
} from "@/lib/admin-auth";
import { collectLiveScanProbes, findingsFromProbes, getLiveScanBaseUrl } from "@/lib/scan";
import { passesBenignTrafficDryRun } from "@/lib/waf-rules.mjs";
import { getV2Config, setRollbackSnapshot, updateV2Config } from "@/lib/v2-config";
import { POST as handleLogin } from "../target/login/route";
import { GET as handleSearch } from "../target/search/route";

export async function GET(request: Request) {
  const claims = getAdminSessionTokenClaims(getAdminSessionToken(request));
  const session = getAdminSession();
  const authenticated = Boolean(
    claims &&
      session &&
      session.sessionId === claims.sessionId &&
      session.signedInAt === claims.signedInAt &&
      session.expiresAt === claims.expiresAt,
  );
  return NextResponse.json(getAdminVisibleState(authenticated));
}

export async function POST(req: Request) {
  const unauthorized = requireAdminSession(req);
  if (unauthorized) return unauthorized;

  const body = (await req.json().catch(() => ({}))) as {
    action?: string;
    mode?: "auto" | "approval" | "monitoring";
    findingId?: string;
    pendingId?: string;
    eventId?: string;
  };
  const s = getState();

  switch (body.action) {
    case "mode":
      if (body.mode === "auto" || body.mode === "approval" || body.mode === "monitoring") {
        s.mode = body.mode;
        updateV2Config({
          guardian: {
            mode:
              body.mode === "auto"
                ? "auto_block"
                : body.mode === "approval"
                  ? "admin_approval"
                  : "monitoring",
          },
        });
      }
=======
  type Finding,
} from "../../../lib/store.ts";
import { explainEvent, explainScan } from "../../../lib/ai.ts";
import { POST as handleLogin } from "../target/login/route.ts";
import { GET as handleSearch } from "../target/search/route.ts";
import { loadWorkspaceState, saveWorkspaceState } from "../../../lib/workspace-state.ts";

const ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function invalidRequest(message: string, status = 400) {
  return NextResponse.json({ error: message }, { status });
}

export async function GET(request: Request) {
  const user = getAuthenticatedUser(request);
  if (!user) return invalidRequest("Authentication required.", 401);
  try {
    const state = await loadWorkspaceState(user.workspaceId);
    return NextResponse.json(state, { headers: { "cache-control": "no-store" } });
  } catch {
    return invalidRequest("Workspace data is temporarily unavailable.", 503);
  }
}

export async function POST(request: Request) {
  if (!isSameOriginRequest(request)) return invalidRequest("Request origin is not allowed.", 403);
  const user = getAuthenticatedUser(request);
  if (!user) return invalidRequest("Authentication required.", 401);

  const parsed = await readJsonBody(request, 8192);
  if (!parsed.ok) return invalidRequest(parsed.error, parsed.status);
  if (!isRecord(parsed.value) || typeof parsed.value.action !== "string") {
    return invalidRequest("A valid action is required.");
  }

  const body = parsed.value;
  const validId = (value: unknown): value is string =>
    typeof value === "string" && ID_PATTERN.test(value);
  let s: ReturnType<typeof getState>;
  try {
    s = await loadWorkspaceState(user.workspaceId);
  } catch {
    return invalidRequest("Workspace data is temporarily unavailable.", 503);
  }

  switch (body.action) {
    case "mode": {
      if (body.mode !== "auto" && body.mode !== "approval") {
        return invalidRequest("Mode must be 'auto' or 'approval'.");
      }
      s.mode = body.mode;
>>>>>>> ac20c1a (added ui changes)
      break;
    }
    case "push-rule": {
      if (!validId(body.findingId)) return invalidRequest("A valid findingId is required.");
      const f = s.findings.find((x) => x.id === body.findingId);
<<<<<<< HEAD
      if (f && !f.pushed) {
        if (
          getV2Config().guardian.benignTrafficDryRun &&
          !passesBenignTrafficDryRun(f.rule)
        ) {
          return NextResponse.json(
            { error: "The rule matched benign traffic during dry-run and was not deployed." },
            { status: 409 },
          );
        }
        setRollbackSnapshot(s.rules);
=======
      if (!f) return invalidRequest("Finding not found.", 404);
      if (!f.pushed) {
>>>>>>> ac20c1a (added ui changes)
        f.pushed = true;
        s.rules.push(f.rule);
        adjustScore(4, user.workspaceId);
      }
      break;
    }
    case "approve": {
      if (!validId(body.pendingId)) return invalidRequest("A valid pendingId is required.");
      const p = s.pending.find((x) => x.id === body.pendingId);
      if (!p) return invalidRequest("Pending rule not found.", 404);
      s.pending = s.pending.filter((x) => x.id !== p.id);
      s.rules.push(p.rule);
      adjustScore(4, user.workspaceId);
      break;
    }
    case "reject": {
      if (!validId(body.pendingId)) return invalidRequest("A valid pendingId is required.");
      if (!s.pending.some((item) => item.id === body.pendingId)) {
        return invalidRequest("Pending rule not found.", 404);
      }
      s.pending = s.pending.filter((x) => x.id !== body.pendingId);
      break;
    }
    case "approve-block": {
      if (!validId(body.eventId)) return invalidRequest("A valid eventId is required.");
      if (!resolvePendingApproval(body.eventId, "blocked", user.workspaceId)) {
        return invalidRequest("Pending event not found.", 404);
      }
      break;
    }
<<<<<<< HEAD
    case "reject":
      s.pending = s.pending.filter((x) => x.id !== body.pendingId);
      break;
    case "approve-block":
      if (body.eventId) resolvePendingApproval(body.eventId, "blocked");
      break;
    case "allow-once":
      if (body.eventId) {
        const event = s.events.find((item) => item.id === body.eventId);
        if (
          event &&
          (event.endpoint === "/api/target/login" || event.endpoint === "/api/target/search") &&
          (event.endpoint !== "/api/target/login" ||
            getAllowedOnceLoginReplay(event.id) !== null) &&
          authorizePendingApproval(event.id)
        ) {
          const headers = new Headers({
            "content-type": "application/json",
            "x-hunterx-approved-event": event.id,
          });
          if (event.endpoint === "/api/target/login") {
            const credentials = getAllowedOnceLoginReplay(event.id);
            if (credentials) {
              await handleLogin(
                new Request("http://hunterx.local/api/target/login", {
                  method: "POST",
                  headers,
                  body: JSON.stringify(credentials),
                }),
              );
            }
          } else {
            const query = event.payload;
            await handleSearch(
              new Request(
                `http://hunterx.local/api/target/search?q=${encodeURIComponent(query)}`,
                { headers },
              ),
            );
          }
        }
=======
    case "allow-once": {
      if (!validId(body.eventId)) return invalidRequest("A valid eventId is required.");
      const event = s.events.find((item) => item.id === body.eventId);
      if (
        !event ||
        (event.endpoint !== "/api/target/login" && event.endpoint !== "/api/target/search") ||
        !authorizePendingApproval(event.id, user.workspaceId)
      ) {
        return invalidRequest("Pending event not found.", 404);
      }
      const headers = new Headers({
        "content-type": "application/json",
        "cookie": request.headers.get("cookie") ?? "",
        "x-hunterx-approved-event": event.id,
      });
      if (event.endpoint === "/api/target/login") {
        const username = event.replay && "username" in event.replay ? event.replay.username : "";
        await handleLogin(new Request("http://hunterx.local/api/target/login", {
          method: "POST",
          headers,
          body: JSON.stringify({ username, password: "" }),
        }));
      } else {
        const query = event.replay && "query" in event.replay ? event.replay.query : event.payload;
        await handleSearch(new Request(
          `http://hunterx.local/api/target/search?q=${encodeURIComponent(query)}`,
          { headers },
        ));
>>>>>>> ac20c1a (added ui changes)
      }
      break;
    }
    case "scan": {
<<<<<<< HEAD
      let baseUrl: string;
      try {
        baseUrl = getLiveScanBaseUrl();
      } catch {
        return NextResponse.json(
          { error: "The configured scan base URL must be an HTTP(S) origin." },
          { status: 500 },
        );
      }
      const passport = getV2Config().passport;
      const requiredPaths = ["/api/target/login", "/api/target/search"];
      if (
        !passport.active ||
        !passport.ownerHandle.trim() ||
        !passport.consentTokenId.trim() ||
        passport.authorizedDomain !== new URL(baseUrl).host ||
        passport.scanMode === "passive" ||
        !requiredPaths.every((path) => passport.allowedRoutePaths.includes(path))
      ) {
        return NextResponse.json(
          { error: "The configured scan origin is outside the active Permission Passport scope." },
          { status: 403 },
        );
      }

      let probes;
      try {
        probes = await collectLiveScanProbes(baseUrl);
      } catch {
        return NextResponse.json(
          { error: "The configured scan base URL could not be reached." },
          { status: 502 },
        );
      }
      const findings = findingsFromProbes(probes);
=======
      const findings: Finding[] = [
        {
          id: crypto.randomUUID(),
          endpoint: "/api/target/login",
          kind: "sqli",
          severity: "medium",
          title: "SQL injection input rejected",
          plain: "The built-in login handler rejected this injection-shaped input and does not use SQL. This local control test is not evidence of a vulnerable database-backed target.",
          fix: "No SQL query or user session is issued by this demo handler. Assess database-backed routes separately.",
          rule: "('\\s*or\\s*'?\\d+'?\\s*=\\s*'?\\d+|union\\s+select|'\\s*--)",
          pushed: false,
        },
        {
          id: crypto.randomUUID(),
          endpoint: "/api/target/search",
          kind: "xss",
          severity: "low",
          title: "XSS-shaped search handled as data",
          plain: "The local search API returns JSON and does not interpolate the query into HTML. This response-shape check does not assess other application views.",
          fix: "Keep untrusted query values in structured data and verify any HTML-rendering paths separately.",
          rule: "(<script|onerror\\s*=|javascript:)",
          pushed: false,
        },
        {
          id: crypto.randomUUID(),
          endpoint: "/api/target/login",
          kind: "headers",
          severity: "medium",
          title: "Security headers need deployed verification",
          plain: "The app declares security headers in Next config, but proxies and CDNs can change deployed responses. This seeded entry is not a measured header result.",
          fix: "Verify effective headers on each deployed origin with the read-only header checker.",
          rule: "(<iframe|<object)",
          pushed: false,
        },
      ];
>>>>>>> ac20c1a (added ui changes)
      s.findings = findings;
      s.scans.unshift({ id: crypto.randomUUID(), at: Date.now(), findings: findings.length });
      s.scans = s.scans.slice(0, 20);
      persistState();
      s.insight = await explainScan(findings);
      break;
    }
    case "explain-event": {
      if (!validId(body.eventId)) return invalidRequest("A valid eventId is required.");
      const e = s.events.find((x) => x.id === body.eventId);
      if (!e) return invalidRequest("Event not found.", 404);
      if (!e.ai) e.ai = await explainEvent(e);
      break;
    }
    case "reset":
<<<<<<< HEAD
      {
        const reset = resetState();
        const guardianMode = getV2Config().guardian.mode;
        reset.mode =
          guardianMode === "auto_block"
            ? "auto"
            : guardianMode === "admin_approval"
              ? "approval"
              : "monitoring";
        persistState();
        return NextResponse.json(reset);
      }
  }

  persistState();
  return NextResponse.json(s);
=======
      s.score = 42;
      s.events = [];
      s.findings = [];
      s.pending = [];
      s.pendingApprovals = [];
      s.allowedOnce = [];
      s.scans = [];
      s.rules = [];
      s.mode = "auto";
      s.insight = undefined;
      break;
    default:
      return invalidRequest("Unsupported action.");
  }

  try {
    await saveWorkspaceState(user.workspaceId);
  } catch {
    return invalidRequest("Workspace changes could not be saved.", 503);
  }
  return NextResponse.json(s, { headers: { "cache-control": "no-store" } });
>>>>>>> ac20c1a (added ui changes)
}

async function unsupportedMutation(req: Request) {
  const unauthorized = requireAdminSession(req);
  if (unauthorized) return unauthorized;
  return NextResponse.json(
    { error: "This state mutation method is not supported." },
    { status: 405, headers: { allow: "GET, POST" } },
  );
}

export async function PATCH(req: Request) {
  return unsupportedMutation(req);
}

export async function DELETE(req: Request) {
  return unsupportedMutation(req);
}
