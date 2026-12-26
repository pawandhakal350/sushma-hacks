import { NextResponse } from "next/server";
import { checkExternalHeaders, HeaderCheckError } from "@/lib/external-headers";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

async function check(url: unknown) {
  try {
    return NextResponse.json(await checkExternalHeaders(url));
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
