<<<<<<< HEAD
import { NextResponse } from "next/server";
import {
  consumeAllowedOnce,
  getState,
  guardianDecision,
  looksLikeSqli,
  looksLikeXss,
  recordEvent,
} from "@/lib/store";
import { createSandboxedHtmlResponse } from "@/lib/target-responses";
=======
const NextResponse = Response;
import { getAuthenticatedUser } from "../../../../lib/auth.ts";
import { consumeAllowedOnce, guardianDecision, looksLikeSqli, looksLikeXss, recordEvent } from "../../../../lib/store.ts";
import { loadWorkspaceState, saveWorkspaceState } from "../../../../lib/workspace-state.ts";
>>>>>>> ac20c1a (added ui changes)

const PRODUCTS = [
  { id: 1, name: "HUNTERX Starter", price: 0 },
  { id: 2, name: "GUARDIAN WAF", price: 0 },
  { id: 3, name: "AI Intelligence Pack", price: 0 },
];

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => {
    switch (character) {
      case "&": return "&amp;";
      case "<": return "&lt;";
      case ">": return "&gt;";
      case '"': return "&quot;";
      default: return "&#39;";
    }
  });
}

export async function GET(req: Request) {
  const user = getAuthenticatedUser(req);
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });

  const q = new URL(req.url).searchParams.get("q") ?? "";
  if (q.length > 256) {
    return NextResponse.json({ error: "Search query must be 256 characters or fewer." }, { status: 400 });
  }
  try {
    await loadWorkspaceState(user.workspaceId);
  } catch {
    return NextResponse.json({ error: "Workspace data is temporarily unavailable." }, { status: 503 });
  }

  const approvalEventId = req.headers.get("x-hunterx-approved-event");
  const allowedOnce = approvalEventId
    ? consumeAllowedOnce(approvalEventId, "/api/target/search", q, user.workspaceId)
    : false;
  const decision = allowedOnce ? "allow" : guardianDecision(q, user.workspaceId);
  const existingEventId = allowedOnce ? approvalEventId ?? undefined : undefined;
  if (decision !== "allow") {
    const pending = decision === "pending";
    recordEvent({
      kind: looksLikeXss(q) ? "xss" : "sqli",
      endpoint: "/api/target/search",
      payload: q,
      blocked: !pending,
      status: pending ? "pending" : "blocked",
      note: pending
        ? "GUARDIAN held the request for admin approval before it reached the search handler."
        : "GUARDIAN blocked the request before it reached the search handler.",
    }, undefined, user.workspaceId);
    await saveWorkspaceState(user.workspaceId);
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

  if (looksLikeSqli(q)) {
    recordEvent({
      kind: "sqli",
      endpoint: "/api/target/search",
      payload: q,
      blocked: false,
<<<<<<< HEAD
      note: "The search value is treated as data by the parameterized-style product lookup.",
    }, existingEventId);
=======
      note: "Injection-like text was treated as a search term; no database query or data disclosure occurred.",
    }, existingEventId, user.workspaceId);
>>>>>>> ac20c1a (added ui changes)
  }

  if (looksLikeXss(q)) {
    const remediated = getState().findings.some(
      (finding) => finding.endpoint === "/api/target/search" && finding.kind === "xss" && finding.pushed,
    );
    recordEvent({
      kind: "xss",
      endpoint: "/api/target/search",
      payload: q,
      blocked: false,
<<<<<<< HEAD
      note: remediated
        ? "The remediated search handler HTML-escaped the reflected value."
        : "The sandbox reflected the search value; its CSP sandbox blocks script execution.",
    }, existingEventId);
    return createSandboxedHtmlResponse(
      `<html><body><h1>Search results</h1><p>You searched for: ${remediated ? escapeHtml(q) : q}</p></body></html>`,
    );
=======
      note: "Markup-like text was treated as a search term and was not reflected as HTML.",
    }, existingEventId, user.workspaceId);
>>>>>>> ac20c1a (added ui changes)
  }

  // Search values are data, never SQL syntax; keep database-backed lookups parameterized.
  const results = PRODUCTS.filter((p) =>
    p.name.toLowerCase().includes(q.toLowerCase()),
  );
  try {
    await saveWorkspaceState(user.workspaceId);
  } catch {
    return NextResponse.json({ error: "Workspace changes could not be saved." }, { status: 503 });
  }
  return NextResponse.json({ ok: true, results });
}
