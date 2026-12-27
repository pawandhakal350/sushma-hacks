import { createHmac, scrypt, timingSafeEqual } from "node:crypto";
import { isDatabaseConfigured } from "./database.ts";

export const SESSION_COOKIE = "hunterx_admin_session";
const SESSION_TTL_SECONDS = 8 * 60 * 60;
const SCRYPT_COST = 16_384;
const SCRYPT_BLOCK_SIZE = 8;
const SCRYPT_PARALLELIZATION = 1;

type AuthConfig = {
  username: string;
  passwordSalt: Buffer;
  passwordHash: Buffer;
  sessionSecret: string;
};

export type AuthenticatedUser = {
  id: string;
  workspaceId: string;
  email: string;
  displayName: string;
  role: "owner";
};

const ENV_ADMIN_WORKSPACE_ID = "00000000-0000-4000-8000-000000000001";
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function getAuthConfig(): AuthConfig | null {
  const username = process.env.HUNTERX_ADMIN_USERNAME;
  const passwordHash = process.env.HUNTERX_ADMIN_PASSWORD_HASH;
  const sessionSecret = getSessionSecret();
  const match = passwordHash?.match(/^scrypt\$([a-f\d]{32})\$([a-f\d]{128})$/i);

  if (
    !username ||
    username.length > 128 ||
    /[\r\n]/.test(username) ||
    !match ||
    !sessionSecret
  ) {
    return null;
  }

  return {
    username,
    passwordSalt: Buffer.from(match[1], "hex"),
    passwordHash: Buffer.from(match[2], "hex"),
    sessionSecret,
  };
}

function getSessionSecret(): string | null {
  const secret = process.env.HUNTERX_SESSION_SECRET;
  return secret && Buffer.byteLength(secret) >= 32 ? secret : null;
}

export function isAuthConfigured(): boolean {
  return Boolean(getSessionSecret() && (getAuthConfig() !== null || isDatabaseConfigured()));
}

function safeEqual(left: Buffer, right: Buffer): boolean {
  return left.length === right.length && timingSafeEqual(left, right);
}

export function verifyAdminCredentials(username: string, password: string): Promise<boolean> {
  const config = getAuthConfig();
  if (!config || username.length > 128 || password.length > 1024) return Promise.resolve(false);

  const suppliedUsername = Buffer.from(username);
  const configuredUsername = Buffer.from(config.username);
  const usernameMatches = safeEqual(suppliedUsername, configuredUsername);
  return new Promise((resolve, reject) => {
    scrypt(
      password,
      config.passwordSalt,
      config.passwordHash.length,
      {
        N: SCRYPT_COST,
        r: SCRYPT_BLOCK_SIZE,
        p: SCRYPT_PARALLELIZATION,
        maxmem: 64 * 1024 * 1024,
      },
      (error, suppliedHash) => {
        if (error) {
          reject(error);
          return;
        }
        resolve(usernameMatches && safeEqual(suppliedHash, config.passwordHash));
      },
    );
  });
}

function signature(payload: string, secret: string): Buffer {
  return createHmac("sha256", secret).update(payload).digest();
}

export function createAdminSession(username: string, now = Date.now()): string | null {
  const config = getAuthConfig();
  if (!config || !safeEqual(Buffer.from(username), Buffer.from(config.username))) return null;

  const expiresAt = Math.floor(now / 1000) + SESSION_TTL_SECONDS;
  const payload = Buffer.from(`${username}\n${expiresAt}`).toString("base64url");
  const signed = signature(payload, config.sessionSecret).toString("base64url");
  return `${payload}.${signed}`;
}

export function createAccountSession(
  account: Pick<AuthenticatedUser, "id" | "workspaceId" | "email" | "displayName" | "role">,
  now = Date.now(),
): string | null {
  const sessionSecret = getSessionSecret();
  if (!sessionSecret || !UUID_PATTERN.test(account.id) || !UUID_PATTERN.test(account.workspaceId)) return null;
  const expiresAt = Math.floor(now / 1000) + SESSION_TTL_SECONDS;
  const payload = Buffer.from(JSON.stringify({ ...account, expiresAt })).toString("base64url");
  const signed = signature(payload, sessionSecret).toString("base64url");
  return `${payload}.${signed}`;
}

function readCookie(request: Request): string | null {
  const cookies = request.headers.get("cookie")?.split(";") ?? [];
  const prefix = `${SESSION_COOKIE}=`;
  const cookie = cookies.find((part) => part.trim().startsWith(prefix));
  return cookie ? cookie.trim().slice(prefix.length) : null;
}

export function getAuthenticatedUser(request: Request, now = Date.now()): AuthenticatedUser | null {
  return getAuthenticatedUserFromToken(readCookie(request), now);
}

export function getAuthenticatedUserFromToken(token: string | null, now = Date.now()): AuthenticatedUser | null {
  const sessionSecret = getSessionSecret();
  if (!sessionSecret || !token || token.length > 2048) return null;

  const separator = token.lastIndexOf(".");
  if (separator < 1) return null;
  const payload = token.slice(0, separator);
  const suppliedSignature = Buffer.from(token.slice(separator + 1), "base64url");
  const expectedSignature = signature(payload, sessionSecret);
  if (!safeEqual(suppliedSignature, expectedSignature)) return null;

  let decoded: string;
  try {
    decoded = Buffer.from(payload, "base64url").toString("utf8");
  } catch {
    return null;
  }

  try {
    const claims = JSON.parse(decoded) as Partial<AuthenticatedUser> & { expiresAt?: number };
    if (
      typeof claims.id === "string" && UUID_PATTERN.test(claims.id) &&
      typeof claims.workspaceId === "string" && UUID_PATTERN.test(claims.workspaceId) &&
      typeof claims.email === "string" && claims.email.length <= 254 &&
      typeof claims.displayName === "string" && claims.displayName.length <= 128 &&
      claims.role === "owner" && Number.isSafeInteger(claims.expiresAt) &&
      claims.expiresAt! > Math.floor(now / 1000)
    ) {
      return {
        id: claims.id,
        workspaceId: claims.workspaceId,
        email: claims.email,
        displayName: claims.displayName,
        role: "owner",
      };
    }
    return null;
  } catch {
    // The first session format is retained for the configured environment admin.
  }

  const separatorIndex = decoded.lastIndexOf("\n");
  if (separatorIndex < 1) return null;

  const config = getAuthConfig();
  const username = decoded.slice(0, separatorIndex);
  const expiresAt = Number(decoded.slice(separatorIndex + 1));
  const valid = (
    config !== null && safeEqual(Buffer.from(username), Buffer.from(config.username)) &&
    Number.isSafeInteger(expiresAt) &&
    expiresAt > Math.floor(now / 1000)
  );
  return valid
    ? { id: "environment-admin", workspaceId: ENV_ADMIN_WORKSPACE_ID, email: username, displayName: username, role: "owner" }
    : null;
}

export function isAuthenticatedRequest(request: Request, now = Date.now()): boolean {
  return getAuthenticatedUser(request, now) !== null;
}

export function sessionCookie(token: string, maxAge = SESSION_TTL_SECONDS): string {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`;
}

export function clearSessionCookie(): string {
  return sessionCookie("", 0);
}

export function isSameOriginRequest(request: Request): boolean {
  const origin = request.headers.get("origin");
  if (origin) {
    try {
      return new URL(origin).origin === new URL(request.url).origin;
    } catch {
      return false;
    }
  }
  return request.headers.get("sec-fetch-site") === "same-origin";
}