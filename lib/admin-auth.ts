import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const ADMIN_SESSION_COOKIE = "hunterx_admin_session";
export const ADMIN_SESSION_TTL_SECONDS = 8 * 60 * 60;

const DEVELOPMENT_PASSWORD = "hunterx-admin";

function configuredPassword(): string | null {
  const configured = process.env.HUNTERX_ADMIN_PASSWORD;
  if (process.env.NODE_ENV === "production") {
    return configured && configured !== DEVELOPMENT_PASSWORD ? configured : null;
  }
  return configured || DEVELOPMENT_PASSWORD;
}

export function verifyAdminPassword(candidate: unknown): boolean {
  const expectedPassword = configuredPassword();
  if (!expectedPassword || typeof candidate !== "string") return false;

  const expected = Buffer.from(expectedPassword);
  const provided = Buffer.from(candidate);
  return expected.length === provided.length && timingSafeEqual(expected, provided);
}

export function createAdminSessionToken(now = Date.now()): string | null {
  const password = configuredPassword();
  if (!password) return null;

  const payload = Buffer.from(
    JSON.stringify({
      expiresAt: now + ADMIN_SESSION_TTL_SECONDS * 1000,
      nonce: randomBytes(16).toString("base64url"),
    }),
  ).toString("base64url");
  const signature = createHmac("sha256", password).update(payload).digest("base64url");
  return `${payload}.${signature}`;
}

export function verifyAdminSessionToken(token: string | null, now = Date.now()): boolean {
  const password = configuredPassword();
  if (!password || !token || token.length > 1024) return false;

  const [payload, signature, ...extra] = token.split(".");
  if (
    !payload ||
    !signature ||
    extra.length > 0 ||
    !/^[A-Za-z0-9_-]+$/.test(payload) ||
    !/^[A-Za-z0-9_-]+$/.test(signature)
  ) {
    return false;
  }

  const expectedSignature = createHmac("sha256", password)
    .update(payload)
    .digest();
  const providedSignature = Buffer.from(signature, "base64url");
  if (
    expectedSignature.length !== providedSignature.length ||
    !timingSafeEqual(expectedSignature, providedSignature)
  ) {
    return false;
  }

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
      expiresAt?: unknown;
      nonce?: unknown;
    };
    return (
      Number.isSafeInteger(data.expiresAt) &&
      typeof data.expiresAt === "number" &&
      data.expiresAt > now &&
      data.expiresAt <= now + ADMIN_SESSION_TTL_SECONDS * 1000 &&
      typeof data.nonce === "string" &&
      /^[A-Za-z0-9_-]{20,}$/.test(data.nonce)
    );
  } catch {
    return false;
  }
}

export function getAdminSessionToken(request: Request): string | null {
  const cookie = request.headers.get("cookie");
  if (!cookie) return null;
  const prefix = `${ADMIN_SESSION_COOKIE}=`;
  const value = cookie
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(prefix))
    ?.slice(prefix.length);
  return value || null;
}

export function isSameOriginRequest(request: Request): boolean {
  const fetchSite = request.headers.get("sec-fetch-site");
  if (fetchSite && fetchSite !== "same-origin") return false;

  const origin = request.headers.get("origin");
  const referer = request.headers.get("referer");
  const source = origin || referer;
  if (!source) return false;

  try {
    const requestUrl = new URL(request.url);
    const forwardedHost = request.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
    const forwardedProtocol = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
    const authority = forwardedHost || request.headers.get("host") || requestUrl.host;
    const protocol = forwardedProtocol
      ? forwardedProtocol.endsWith(":")
        ? forwardedProtocol
        : `${forwardedProtocol}:`
      : requestUrl.protocol;
    return new URL(source).origin === new URL(`${protocol}//${authority}`).origin;
  } catch {
    return false;
  }
}

export function requireAdminSession(request: Request): Response | null {
  if (!isSameOriginRequest(request)) {
    return new Response(JSON.stringify({ error: "Cross-origin mutation rejected." }), {
      status: 403,
      headers: { "content-type": "application/json" },
    });
  }
  if (!verifyAdminSessionToken(getAdminSessionToken(request))) {
    return new Response(JSON.stringify({ error: "Admin sign-in is required." }), {
      status: 401,
      headers: { "content-type": "application/json" },
    });
  }
  return null;
}
