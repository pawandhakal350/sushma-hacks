import assert from "node:assert/strict";
import { randomBytes, scryptSync } from "node:crypto";
import test from "node:test";
import {
  SESSION_COOKIE,
  createAdminSession,
  isAuthenticatedRequest,
  isSameOriginRequest,
  sessionCookie,
  verifyAdminCredentials,
} from "./auth.ts";

const originalEnvironment = {
  username: process.env.HUNTERX_ADMIN_USERNAME,
  passwordHash: process.env.HUNTERX_ADMIN_PASSWORD_HASH,
  sessionSecret: process.env.HUNTERX_SESSION_SECRET,
};
const password = "hunterx-test-password-93!";
const salt = randomBytes(16);
const hash = scryptSync(password, salt, 64, { N: 16_384, r: 8, p: 1 });

process.env.HUNTERX_ADMIN_USERNAME = "test-admin";
process.env.HUNTERX_ADMIN_PASSWORD_HASH = `scrypt$${salt.toString("hex")}$${hash.toString("hex")}`;
process.env.HUNTERX_SESSION_SECRET = randomBytes(32).toString("hex");

test("admin credentials are verified against the configured scrypt hash", async () => {
  assert.equal(await verifyAdminCredentials("test-admin", password), true);
  assert.equal(await verifyAdminCredentials("test-admin", "wrong-password"), false);
  assert.equal(await verifyAdminCredentials("other-admin", password), false);
});

test("signed admin sessions authenticate, expire, and reject tampering", () => {
  const now = Date.now();
  const token = createAdminSession("test-admin", now);
  assert.ok(token);
  const authenticated = (sessionToken) => isAuthenticatedRequest(
    new Request("http://localhost/api/state", {
      headers: { cookie: `${SESSION_COOKIE}=${sessionToken}` },
    }),
    now,
  );

  assert.equal(authenticated(token), true);
  assert.equal(authenticated(`${token}x`), false);
  assert.equal(isAuthenticatedRequest(
    new Request("http://localhost/api/state", {
      headers: { cookie: `${SESSION_COOKIE}=${token}` },
    }),
    now + 8 * 60 * 60 * 1000 + 1,
  ), false);
  assert.match(sessionCookie(token), /HttpOnly; SameSite=Strict/);
});

test("mutating requests require a same-origin browser signal", () => {
  assert.equal(isSameOriginRequest(new Request("http://localhost/api/state", {
    method: "POST",
    headers: { origin: "http://localhost" },
  })), true);
  assert.equal(isSameOriginRequest(new Request("http://localhost/api/state", {
    method: "POST",
    headers: { origin: "https://attacker.example" },
  })), false);
  assert.equal(isSameOriginRequest(new Request("http://localhost/api/state", {
    method: "POST",
  })), false);
});

test.after(() => {
  if (originalEnvironment.username === undefined) delete process.env.HUNTERX_ADMIN_USERNAME;
  else process.env.HUNTERX_ADMIN_USERNAME = originalEnvironment.username;
  if (originalEnvironment.passwordHash === undefined) delete process.env.HUNTERX_ADMIN_PASSWORD_HASH;
  else process.env.HUNTERX_ADMIN_PASSWORD_HASH = originalEnvironment.passwordHash;
  if (originalEnvironment.sessionSecret === undefined) delete process.env.HUNTERX_SESSION_SECRET;
  else process.env.HUNTERX_SESSION_SECRET = originalEnvironment.sessionSecret;
});