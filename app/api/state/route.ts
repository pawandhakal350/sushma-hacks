import { NextResponse } from "next/server";
import {
  adjustScore,
  authorizePendingApproval,
  getState,
  resolvePendingApproval,
  type Finding,
} from "@/lib/store";
import { explainEvent, explainScan } from "@/lib/ai";
import { POST as handleLogin } from "../target/login/route";
import { GET as handleSearch } from "../target/search/route";

export async function GET() {
  return NextResponse.json(getState());
}

export async function POST(req: Request) {
  const body = (await req.json().catch(() => ({}))) as {
    action?: string;
    mode?: "auto" | "approval";
    findingId?: string;
    pendingId?: string;
    eventId?: string;
  };
  const s = getState();

  switch (body.action) {
    case "mode":
      if (body.mode === "auto" || body.mode === "approval") s.mode = body.mode;
      break;
    case "push-rule": {
      const f = s.findings.find((x) => x.id === body.findingId);
      if (f && !f.pushed) {
        f.pushed = true;
        s.rules.push(f.rule);
        adjustScore(4);
      }
      break;
    }
    case "approve": {
      const p = s.pending.find((x) => x.id === body.pendingId);
      if (p) {
        s.pending = s.pending.filter((x) => x.id !== p.id);
        s.rules.push(p.rule);
        adjustScore(4);
      }
      break;
    }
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
          authorizePendingApproval(event.id)
        ) {
          const headers = new Headers({
            "content-type": "application/json",
            "x-hunterx-approved-event": event.id,
          });
          if (event.endpoint === "/api/target/login") {
            const credentials =
              event.replay && "username" in event.replay
                ? event.replay
                : { username: event.payload, password: "" };
            await handleLogin(
              new Request("http://hunterx.local/api/target/login", {
                method: "POST",
                headers,
                body: JSON.stringify(credentials),
              }),
            );
          } else {
            const query =
              event.replay && "query" in event.replay
                ? event.replay.query
                : event.payload;
            await handleSearch(
              new Request(
                `http://hunterx.local/api/target/search?q=${encodeURIComponent(query)}`,
                { headers },
              ),
            );
          }
        }
      }
      break;
    case "scan": {
      const findings: Finding[] = [
        {
          id: crypto.randomUUID(),
          endpoint: "/api/target/login",
          kind: "sqli",
          severity: "critical",
          title: "SQL injection in login",
          plain: "The login form pastes what you type straight into a database query. Typing ' OR '1'='1 logs you in as admin without a password.",
          fix: "Use parameterised queries (prepared statements) so user input is never treated as SQL code.",
          rule: "('\\s*or\\s*'?\\d+'?\\s*=\\s*'?\\d+|union\\s+select|'\\s*--)",
          pushed: false,
        },
        {
          id: crypto.randomUUID(),
          endpoint: "/api/target/search",
          kind: "xss",
          severity: "high",
          title: "Reflected XSS in search",
          plain: "The search page prints your search term back into the HTML without escaping it, so a <script> tag runs in the visitor's browser.",
          fix: "Escape all output and set a Content-Security-Policy header.",
          rule: "(<script|onerror\\s*=|javascript:)",
          pushed: false,
        },
        {
          id: crypto.randomUUID(),
          endpoint: "/api/target/login",
          kind: "headers",
          severity: "medium",
          title: "Missing security headers",
          plain: "Responses lack X-Frame-Options, X-Content-Type-Options and Content-Security-Policy, so the site can be framed or sniffed.",
          fix: "Add the three headers in next.config.ts or middleware.",
          rule: "(<iframe|<object)",
          pushed: false,
        },
      ];
      s.findings = findings;
      s.scans.unshift({ id: crypto.randomUUID(), at: Date.now(), findings: findings.length });
      s.scans = s.scans.slice(0, 20);
      s.insight = await explainScan(findings);
      break;
    }
    case "explain-event": {
      const e = s.events.find((x) => x.id === body.eventId);
      if (e && !e.ai) e.ai = await explainEvent(e);
      break;
    }
    case "reset":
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
  }

  return NextResponse.json(s);
}
