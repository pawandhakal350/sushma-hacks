import { NextResponse } from "next/server";
import { checkExternalHeaders, HeaderCheckError } from "@/lib/external-headers";
import { askGemini } from "@/lib/gemini";
import { getV2Config } from "@/lib/v2-config";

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
  return check(new URL(request.url).searchParams.get("url"));
}

export async function POST(request: Request) {
  const contentLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > 4096) {
    return NextResponse.json({ error: "Request body is too large." }, { status: 413 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Send a JSON body containing a URL." }, { status: 400 });
  }

  const url =
    body && typeof body === "object" && "url" in body
      ? (body as { url: unknown }).url
      : undefined;
  return check(url);
}
