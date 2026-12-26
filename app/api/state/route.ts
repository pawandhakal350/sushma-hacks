import { NextResponse } from "next/server";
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
      break;
    case "push-rule": {
      const f = s.findings.find((x) => x.id === body.findingId);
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
      }
      break;
    case "scan": {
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
      s.findings = findings;
      s.scans.unshift({ id: crypto.randomUUID(), at: Date.now(), findings: findings.length });
      s.scans = s.scans.slice(0, 20);
      persistState();
      s.insight = await explainScan(findings);
      break;
    }
    case "explain-event": {
      const e = s.events.find((x) => x.id === body.eventId);
      if (e && !e.ai) e.ai = await explainEvent(e);
      break;
    }
    case "reset":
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
