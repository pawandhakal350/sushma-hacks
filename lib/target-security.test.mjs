import assert from "node:assert/strict";
import test from "node:test";
import {
  ADMIN_SESSION_COOKIE,
  ADMIN_SESSION_TTL_SECONDS,
  createAdminSessionToken,
  isSameOriginRequest,
  requireAdminSession,
  verifyAdminPassword,
  verifyAdminSessionToken,
} from "./admin-auth.ts";
import { getState } from "./store.ts";
import {
  createLoginRateLimitedResponse,
  createSandboxedHtmlResponse,
} from "./target-responses.ts";

test("search HTML responses use the sandbox CSP", async () => {
  const response = createSandboxedHtmlResponse("<script>alert(1)</script>");

  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /text\/html/i);
  assert.equal(response.headers.get("content-security-policy"), "sandbox");
  assert.match(await response.text(), /<script>alert\(1\)<\/script>/);
});

test("rate-limited login responses return 429 and Retry-After", async () => {
  const response = createLoginRateLimitedResponse(12);

  assert.equal(response.status, 429);
  assert.equal(response.headers.get("retry-after"), "12");
  assert.equal((await response.json()).blocked, true);
});

test("admin password is only accepted for sign-in and production rejects the development default", () => {
  const previousPassword = process.env.HUNTERX_ADMIN_PASSWORD;
  const previousEnvironment = process.env.NODE_ENV;
  process.env.HUNTERX_ADMIN_PASSWORD = "test-admin-secret";
  process.env.NODE_ENV = "development";
  try {
    assert.equal(verifyAdminPassword("test-admin-secret"), true);
    assert.equal(verifyAdminPassword("incorrect"), false);

    delete process.env.HUNTERX_ADMIN_PASSWORD;
    assert.equal(verifyAdminPassword("hunterx-admin"), true);

    process.env.NODE_ENV = "production";
    assert.equal(verifyAdminPassword("hunterx-admin"), false);
    process.env.HUNTERX_ADMIN_PASSWORD = "test-admin-secret";
    assert.equal(verifyAdminPassword("test-admin-secret"), true);
  } finally {
    if (previousPassword === undefined) delete process.env.HUNTERX_ADMIN_PASSWORD;
    else process.env.HUNTERX_ADMIN_PASSWORD = previousPassword;
    if (previousEnvironment === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousEnvironment;
  }
});

test("admin sessions are signed, expire, and reject tampered tokens", () => {
  const previousPassword = process.env.HUNTERX_ADMIN_PASSWORD;
  const previousEnvironment = process.env.NODE_ENV;
  process.env.NODE_ENV = "development";
  process.env.HUNTERX_ADMIN_PASSWORD = "test-admin-secret";
  try {
    const now = Date.now();
    const token = createAdminSessionToken(now);
    assert.equal(verifyAdminSessionToken(token, now), true);
    assert.equal(verifyAdminSessionToken(`${token}x`, now), false);
    assert.equal(
      verifyAdminSessionToken(token, now + ADMIN_SESSION_TTL_SECONDS * 1000 + 1),
      false,
    );
    const expiredToken = createAdminSessionToken(
      now - (ADMIN_SESSION_TTL_SECONDS + 1) * 1000,
    );
    assert.equal(verifyAdminSessionToken(expiredToken, now), false);
  } finally {
    if (previousPassword === undefined) delete process.env.HUNTERX_ADMIN_PASSWORD;
    else process.env.HUNTERX_ADMIN_PASSWORD = previousPassword;
    if (previousEnvironment === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousEnvironment;
  }
});

test("state and v2 settings mutations require a valid same-origin session cookie", () => {
  const previousPassword = process.env.HUNTERX_ADMIN_PASSWORD;
  process.env.HUNTERX_ADMIN_PASSWORD = "test-admin-secret";
  try {
    const signedInAt = Date.now();
    const sessionId = crypto.randomUUID();
    const token = createAdminSessionToken(
      signedInAt,
      sessionId,
      ADMIN_SESSION_TTL_SECONDS,
    );
    getState().adminSession = {
      sessionId,
      operatorName: "security-admin",
      signedInAt,
      expiresAt: signedInAt + ADMIN_SESSION_TTL_SECONDS * 1000,
      rememberMe: false,
    };
    const request = (headers = {}) =>
      new Request("http://localhost/api/state", {
        method: "POST",
        headers: {
          origin: "http://localhost",
          "sec-fetch-site": "same-origin",
          ...headers,
        },
      });

    assert.equal(requireAdminSession(request({ cookie: `${ADMIN_SESSION_COOKIE}=${token}` })), null);
    assert.equal(
      requireAdminSession(
        new Request("http://localhost/api/v2/settings", {
          method: "PATCH",
          headers: {
            origin: "http://localhost",
            "sec-fetch-site": "same-origin",
            cookie: `${ADMIN_SESSION_COOKIE}=${token}`,
          },
        }),
      ),
      null,
    );
    assert.equal(
      requireAdminSession(
        new Request("http://localhost/api/v2/settings", {
          method: "POST",
          headers: { origin: "http://localhost", "sec-fetch-site": "same-origin" },
        }),
      )?.status,
      401,
    );
    assert.equal(requireAdminSession(request()).status, 401);
    assert.equal(
      requireAdminSession(request({ "x-admin-password": "test-admin-secret" })).status,
      401,
    );
    assert.equal(
      requireAdminSession(
        request({
          cookie: `${ADMIN_SESSION_COOKIE}=${token}`,
          origin: "https://attacker.example",
          "sec-fetch-site": "cross-site",
        }),
      )?.status,
      403,
    );
    assert.equal(
      isSameOriginRequest(
        new Request("http://localhost/api/state", {
          headers: { referer: "http://localhost/dashboard" },
        }),
      ),
      true,
    );
    assert.equal(
      isSameOriginRequest(
        new Request("http://localhost/api/state", {
          headers: { referer: "https://attacker.example/" },
        }),
      ),
      false,
    );
    assert.equal(
      isSameOriginRequest(
        new Request("http://localhost/api/state", {
          headers: {
            host: "127.0.0.1:3035",
            "x-forwarded-host": "127.0.0.1:3035",
            "x-forwarded-proto": "http",
            origin: "http://127.0.0.1:3035",
            "sec-fetch-site": "same-origin",
          },
        }),
      ),
      true,
    );
    assert.equal(
      isSameOriginRequest(
        new Request("http://localhost/api/state", {
          headers: {
            host: "127.0.0.1:3035",
            origin: "http://localhost:3035",
            "sec-fetch-site": "same-origin",
          },
        }),
      ),
      false,
    );
    getState().adminSession = null;
  } finally {
    if (previousPassword === undefined) delete process.env.HUNTERX_ADMIN_PASSWORD;
    else process.env.HUNTERX_ADMIN_PASSWORD = previousPassword;
  }
});

