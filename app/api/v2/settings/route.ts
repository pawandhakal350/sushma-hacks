import { NextResponse } from "next/server";
import { requireAdminSession } from "@/lib/admin-auth";
import { getState, persistState, resetState } from "@/lib/store";
import { getV2Config, setRollbackSnapshot, updateV2Config } from "@/lib/v2-config";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_REQUEST_BYTES = 16_384;

function synchronizeGuardianMode() {
  const state = getState();
  const mode = getV2Config().guardian.mode;
  state.mode =
    mode === "auto_block" ? "auto" : mode === "admin_approval" ? "approval" : "monitoring";
  persistState();
  return state;
}

function payloadTooLarge(request: Request): boolean {
  const contentLength = Number(request.headers.get("content-length"));
  return Number.isFinite(contentLength) && contentLength > MAX_REQUEST_BYTES;
}

async function readJson(request: Request): Promise<unknown | Response> {
  if (payloadTooLarge(request)) {
    return NextResponse.json({ error: "Settings request is too large." }, { status: 413 });
  }
  try {
    return await request.json();
  } catch {
    return NextResponse.json({ error: "Send a valid JSON settings request." }, { status: 400 });
  }
}

export async function GET() {
  return NextResponse.json(getV2Config(), {
    headers: { "cache-control": "no-store" },
  });
}

export async function PATCH(request: Request) {
  const unauthorized = requireAdminSession(request);
  if (unauthorized) return unauthorized;

  const body = await readJson(request);
  if (body instanceof Response) return body;

  try {
    const config = updateV2Config(body);
    synchronizeGuardianMode();
    return NextResponse.json(config, {
      headers: { "cache-control": "no-store" },
    });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Settings could not be validated." },
      { status: 400 },
    );
  }
}

export async function POST(request: Request) {
  const unauthorized = requireAdminSession(request);
  if (unauthorized) return unauthorized;

  const body = await readJson(request);
  if (body instanceof Response) return body;
  if (!body || typeof body !== "object" || !("action" in body)) {
    return NextResponse.json({ error: "A settings action is required." }, { status: 400 });
  }

  const action = body.action;
  const state = getState();
  if (action === "snapshot") {
    const config = setRollbackSnapshot(state.rules);
    return NextResponse.json({ config, state });
  }
  if (action === "rollback") {
    const snapshot = getV2Config().guardian.rollbackSnapshot;
    if (!snapshot) {
      return NextResponse.json({ error: "Capture a GUARDIAN rule snapshot before rolling back." }, { status: 409 });
    }
    state.rules = [...snapshot.rules];
    for (const finding of state.findings) {
      finding.pushed = state.rules.includes(finding.rule);
    }
    persistState();
    return NextResponse.json({ config: getV2Config(), state });
  }
  if (action === "purge-history") {
    state.events = [];
    state.scans = [];
    state.pending = [];
    state.pendingApprovals = [];
    state.allowedOnce = [];
    delete state.insight;
    persistState();
    return NextResponse.json({ config: getV2Config(), state });
  }
  if (action === "reset-state") {
    const reset = resetState();
    synchronizeGuardianMode();
    return NextResponse.json({ config: getV2Config(), state: reset });
  }

  return NextResponse.json({ error: "Unsupported settings action." }, { status: 400 });
}
