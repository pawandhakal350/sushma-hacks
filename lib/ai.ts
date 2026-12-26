import { askGemini } from "./gemini";
import type { AttackEvent, Finding } from "./store";
import { getV2Config } from "./v2-config";

export type ScanInsight = {
  summary: string;
  fixes: Record<string, string>;
  source: "gemini" | "static";
};

function staticSummary(findings: Finding[]): string {
  const critical = findings.filter((f) => f.severity === "critical").length;
  const high = findings.filter((f) => f.severity === "high").length;
  return `HUNTER found ${findings.length} issues (${critical} critical, ${high} high). Fix the critical SQL injection first, then escape output and add security headers.`;
}

function parseJson(raw: string): Record<string, unknown> | null {
  const cleaned = raw.replace(/^```(?:json)?/i, "").replace(/```$/, "").trim();
  try {
    return JSON.parse(cleaned) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export async function explainScan(findings: Finding[]): Promise<ScanInsight> {
  const fallback: ScanInsight = {
    summary: staticSummary(findings),
    fixes: {},
    source: "static",
  };
  if (findings.length === 0) return fallback;
  if (!getV2Config().ai.geminiEnabled) return fallback;

  const prompt = [
    "You are a friendly security assistant explaining scan results to a non-technical website owner.",
    "Return ONLY JSON with this shape:",
    '{"summary": "2 sentence plain-English overview", "fixes": {"<finding title>": "one concrete fix sentence"}}',
    "",
    "Findings:",
    ...findings.map(
      (f) => `- title: ${f.title} | severity: ${f.severity} | endpoint: ${f.endpoint} | issue: ${f.plain}`,
    ),
  ].join("\n");

  const raw = await askGemini(prompt);
  if (!raw) return fallback;

  const parsed = parseJson(raw);
  if (!parsed || typeof parsed.summary !== "string") return fallback;

  const fixes: Record<string, string> = {};
  const rawFixes = parsed.fixes;
  if (rawFixes && typeof rawFixes === "object") {
    for (const [title, fix] of Object.entries(rawFixes as Record<string, unknown>)) {
      if (typeof fix === "string" && fix.trim()) fixes[title] = fix.trim();
    }
  }

  return { summary: parsed.summary.trim(), fixes, source: "gemini" };
}

export async function explainEvent(event: AttackEvent): Promise<string> {
  const fallback = event.note;
  if (!getV2Config().ai.geminiEnabled) return fallback;

  const prompt = [
    "You are a friendly security assistant. Explain this web attack in 2 short sentences for a non-technical site owner: what the attacker tried and what to do about it.",
    "",
    `Attack type: ${event.kind}`,
    `Endpoint: ${event.endpoint}`,
    `Payload: ${event.payload}`,
    `Blocked by WAF: ${event.blocked ? "yes" : "no"}`,
    `Technical note: ${event.note}`,
  ].join("\n");

  const raw = await askGemini(prompt);
  return raw ?? fallback;
}
