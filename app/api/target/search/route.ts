import { NextResponse } from "next/server";
import {
  consumeAllowedOnce,
  getState,
  guardianDecision,
  looksLikeSqli,
  looksLikeXss,
  recordEvent,
} from "@/lib/store";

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
  const q = new URL(req.url).searchParams.get("q") ?? "";

  const approvalEventId = req.headers.get("x-hunterx-approved-event");
  const allowedOnce = approvalEventId
    ? consumeAllowedOnce(approvalEventId, "/api/target/search", q)
    : false;
  const decision = allowedOnce ? "allow" : guardianDecision(q);
  const existingEventId = allowedOnce ? approvalEventId ?? undefined : undefined;
  if (decision !== "allow") {
    const pending = decision === "pending";
    recordEvent({
      kind: looksLikeXss(q) ? "xss" : "sqli",
      endpoint: "/api/target/search",
      payload: q,
      blocked: !pending,
      status: pending ? "pending" : "blocked",
      replay: { query: q },
      note: pending
        ? "GUARDIAN held the request for admin approval before it reached the search handler."
        : "GUARDIAN blocked the request before it reached the search handler.",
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

  if (looksLikeSqli(q)) {
    recordEvent({
      kind: "sqli",
      endpoint: "/api/target/search",
      payload: q,
      blocked: false,
      note: "The search value is treated as data by the parameterized-style product lookup.",
    }, existingEventId);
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
      note: remediated
        ? "The remediated search handler HTML-escaped the reflected value."
        : "The sandbox reflected the search value; its CSP sandbox blocks script execution.",
    }, existingEventId);
    return new NextResponse(
      `<html><body><h1>Search results</h1><p>You searched for: ${remediated ? escapeHtml(q) : q}</p></body></html>`,
      {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy": "sandbox",
        },
      },
    );
  }

  // Search values are data, never SQL syntax; keep database-backed lookups parameterized.
  const results = PRODUCTS.filter((p) =>
    p.name.toLowerCase().includes(q.toLowerCase()),
  );
  return NextResponse.json({ ok: true, results });
}
