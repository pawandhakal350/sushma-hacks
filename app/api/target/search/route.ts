import { NextResponse } from "next/server";
import {
  consumeAllowedOnce,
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
      note: "SQL injection returned every row in the products table.",
    }, existingEventId);
    return NextResponse.json({ ok: true, results: PRODUCTS, warning: "SQL injection succeeded — all rows leaked." });
  }

  if (looksLikeXss(q)) {
    recordEvent({
      kind: "xss",
      endpoint: "/api/target/search",
      payload: q,
      blocked: false,
      note: "Reflected XSS: the search term is echoed into the page without escaping.",
    }, existingEventId);
    return new NextResponse(
      `<html><body><h1>Search results</h1><p>You searched for: ${q}</p></body></html>`,
      { headers: { "content-type": "text/html" } },
    );
  }

  const results = PRODUCTS.filter((p) =>
    p.name.toLowerCase().includes(q.toLowerCase()),
  );
  return NextResponse.json({ ok: true, results });
}
