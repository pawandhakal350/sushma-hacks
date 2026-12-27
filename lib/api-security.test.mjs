import assert from "node:assert/strict";
import { randomBytes, scryptSync } from "node:crypto";
import test from "node:test";
import { POST as adminLogin } from "../app/api/auth/login/route.ts";
import { GET as adminSession } from "../app/api/auth/session/route.ts";
import { POST as checkHeaders } from "../app/api/hunter/headers/route.ts";
import { GET as readState, POST as updateState } from "../app/api/state/route.ts";
import { POST as targetLogin } from "../app/api/target/login/route.ts";
import { GET as targetSearch } from "../app/api/target/search/route.ts";
import { SESSION_COOKIE } from "./auth.ts";

const password = "hunterx-route-test-password-71!";
const salt = randomBytes(16);
const passwordHash = scryptSync(password, salt, 64, { N: 16_384, r: 8, p: 1 });
process.env.HUNTERX_ADMIN_USERNAME = "route-test-admin";
process.env.HUNTERX_ADMIN_PASSWORD_HASH = `scrypt$${salt.toString("hex")}$${passwordHash.toString("hex")}`;
process.env.HUNTERX_SESSION_SECRET = randomBytes(32).toString("hex");
delete process.env.DATABASE_URL;
delete process.env.GEMINI_API_KEY;

function makeRequest(path, { method = "GET", body, cookie, origin = true, extraHeaders = {} } = {}) {
  const headers = new Headers(extraHeaders);
  if (cookie) headers.set("cookie", cookie);
  if (origin) headers.set("origin", "http://localhost");
  if (body !== undefined) {
    headers.set("content-type", "application/json");
  }
  return new Request(new URL(path, "http://localhost"), {
    method,
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

function adminCookie(response) {
  const value = response.headers.get("set-cookie");
  assert.ok(value, "successful sign-in sets a session cookie");
  return value.split(";", 1)[0];
}

test("SQL injection-like login input never authenticates", async () => {
  const session = await adminLogin(makeRequest("/api/auth/login", {
    method: "POST",
    body: { username: "route-test-admin", password },
    extraHeaders: { "x-real-ip": "192.0.2.30" },
  }));
  const response = await targetLogin(makeRequest("/api/target/login", {
    method: "POST",
    cookie: adminCookie(session),
    body: { username: "admin' OR '1'='1", password: "anything" },
    extraHeaders: { "x-real-ip": "192.0.2.31" },
  }));
  const data = await response.json();

  assert.equal(response.status, 401);
  assert.equal(data.ok, false);
  assert.equal("token" in data, false);
});

test("XSS search input is returned only through safe JSON data", async () => {
  const session = await adminLogin(makeRequest("/api/auth/login", {
    method: "POST",
    body: { username: "route-test-admin", password },
    extraHeaders: { "x-real-ip": "192.0.2.34" },
  }));
  const payload = "<script>alert(1)</script>";
  const response = await targetSearch(new Request(
    `http://localhost/api/target/search?q=${encodeURIComponent(payload)}`,
    { headers: { cookie: adminCookie(session) } },
  ));
  const text = await response.text();

  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /application\/json/i);
  assert.doesNotMatch(text, /<script/i);
});

test("unauthenticated requests cannot read or modify protected state", async () => {
  const signedIn = await adminLogin(makeRequest("/api/auth/login", {
    method: "POST",
    body: { username: "route-test-admin", password },
  }));
  const cookie = adminCookie(signedIn);
  const before = await readState(makeRequest("/api/state", { cookie }));
  const original = await before.json();

  assert.equal((await readState(makeRequest("/api/state"))).status, 401);
  const mutation = await updateState(makeRequest("/api/state", {
    method: "POST",
    body: { action: "reset" },
  }));
  assert.equal(mutation.status, 401);

  const after = await readState(makeRequest("/api/state", { cookie }));
  assert.deepEqual(await after.json(), original);
});

test("non-admin and unauthenticated callers cannot use admin operations", async () => {
  const response = await updateState(makeRequest("/api/state", {
    method: "POST",
    cookie: `${SESSION_COOKIE}=not-a-signed-admin-session`,
    body: { action: "reset" },
  }));
  assert.equal(response.status, 401);

  const headerResponse = await checkHeaders(makeRequest("/api/hunter/headers", {
    method: "POST",
    body: { url: "https://example.com", authorized: true },
  }));
  assert.equal(headerResponse.status, 401);
});

test("invalid state actions and malformed fields return client errors", async () => {
  const signedIn = await adminLogin(makeRequest("/api/auth/login", {
    method: "POST",
    body: { username: "route-test-admin", password },
    extraHeaders: { "x-real-ip": "192.0.2.32" },
  }));
  const cookie = adminCookie(signedIn);

  const invalidAction = await updateState(makeRequest("/api/state", {
    method: "POST",
    cookie,
    body: { action: "delete-everything" },
  }));
  assert.equal(invalidAction.status, 400);

  const invalidMode = await updateState(makeRequest("/api/state", {
    method: "POST",
    cookie,
    body: { action: "mode", mode: "unrestricted" },
  }));
  assert.equal(invalidMode.status, 400);

  const missingConsent = await checkHeaders(makeRequest("/api/hunter/headers", {
    method: "POST",
    cookie,
    body: { url: "https://example.com" },
  }));
  assert.equal(missingConsent.status, 403);
});

test("configured sign-in and protected scan/virtual patch workflow remain available", async () => {
  const signedIn = await adminLogin(makeRequest("/api/auth/login", {
    method: "POST",
    body: { username: "route-test-admin", password },
    extraHeaders: { "x-real-ip": "192.0.2.33" },
  }));
  assert.equal(signedIn.status, 200);
  const cookie = adminCookie(signedIn);
  assert.deepEqual(await (await adminSession(makeRequest("/api/auth/session", { cookie }))).json(), {
    authenticated: true,
    configured: true,
    user: { email: "route-test-admin", displayName: "route-test-admin" },
  });

  const scan = await updateState(makeRequest("/api/state", {
    method: "POST",
    cookie,
    body: { action: "scan" },
  }));
  assert.equal(scan.status, 200);
  const scannedState = await scan.json();
  assert.ok(scannedState.findings.length > 0);

  const pushRule = await updateState(makeRequest("/api/state", {
    method: "POST",
    cookie,
    body: { action: "push-rule", findingId: scannedState.findings[0].id },
  }));
  assert.equal(pushRule.status, 200);
  assert.equal((await pushRule.json()).rules.length, 1);
});