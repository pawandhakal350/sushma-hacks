<<<<<<< HEAD
import { NextResponse } from "next/server";
import { checkExternalHeaders, HeaderCheckError } from "@/lib/external-headers";
import { askGemini } from "@/lib/gemini";
import { getV2Config } from "@/lib/v2-config";
=======
const NextResponse = Response;
import { isAuthenticatedRequest, isSameOriginRequest } from "../../../../lib/auth.ts";
import { isRecord, readJsonBody } from "../../../../lib/http.ts";
import { checkExternalHeaders, HeaderCheckError } from "../../../../lib/external-headers.ts";
>>>>>>> ac20c1a (added ui changes)

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

async function check(url: unknown) {
  try {
    const result = await checkExternalHeaders(url);
    const fallbackSummary =
      result.missingHeaders.length === 0
        ? `${result.url} returned all six checked security headers (grade ${result.grade}).`
        : `${result.url} is missing ${result.missingHeaders.join(", ")} (grade ${result.grade}). Add and test these headers in your web server configuration.`;
    const summary = getV2Config().ai.geminiEnabled
      ? await askGemini(
          [
            "Summarize this read-only HTTP security-header audit in two concise sentences for a non-technical website owner.",
            "Only use the supplied facts. Do not infer exploitable vulnerabilities or invent remediation that does not match the missing headers.",
            `Domain: ${JSON.stringify(result.url)}`,
            `HTTP status: ${result.statusCode}`,
            `Header grade: ${result.grade} (${result.score.present}/${result.score.total} present)`,
            `Missing headers: ${JSON.stringify(result.missingHeaders)}`,
            `X-Powered-By exposed: ${result.poweredBy ? "yes" : "no"}`,
          ].join("\n"),
        )
      : null;
    return NextResponse.json({
      ...result,
      insight: { summary: summary ?? fallbackSummary, source: summary ? "gemini" : "static" },
    });
  } catch (error) {
    if (error instanceof HeaderCheckError) {
      const status =
        error.code === "invalid-url" || error.code === "unsafe-target"
          ? 400
          : error.code === "timeout"
            ? 504
            : 502;
      return NextResponse.json({ error: error.message }, { status });
    }

    console.error("Unexpected external header check failure:", error);
    return NextResponse.json(
      { error: "The domain could not be checked right now." },
      { status: 500 },
    );
  }
}

export async function GET(request: Request) {
  if (!isAuthenticatedRequest(request)) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
  const params = new URL(request.url).searchParams;
  if (params.get("authorized") !== "true") {
    return NextResponse.json({ error: "Confirm authorization for this website." }, { status: 403 });
  }
  return check(params.get("url"));
}

export async function POST(request: Request) {
  if (!isSameOriginRequest(request)) {
    return NextResponse.json({ error: "Request origin is not allowed." }, { status: 403 });
  }
  if (!isAuthenticatedRequest(request)) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  const parsed = await readJsonBody(request, 4096);
  if (!parsed.ok) {
    return NextResponse.json({ error: parsed.error }, { status: parsed.status });
  }
  if (!isRecord(parsed.value) || parsed.value.authorized !== true) {
    return NextResponse.json({ error: "Confirm authorization for this website." }, { status: 403 });
  }
  return check(parsed.value.url);
}
