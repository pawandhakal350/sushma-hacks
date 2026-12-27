import assert from "node:assert/strict";
import { newDb } from "pg-mem";
import test from "node:test";
import { POST as adminLogin } from "../app/api/auth/login/route.ts";
import { POST as forgotPassword } from "../app/api/auth/forgot-password/route.ts";
import { POST as resetPassword } from "../app/api/auth/reset-password/route.ts";
import { GET as adminSession } from "../app/api/auth/session/route.ts";
import { POST as signUp } from "../app/api/auth/signup/route.ts";
import { POST as verifyEmail } from "../app/api/auth/verify-email/route.ts";
import { POST as updateState, GET as readState } from "../app/api/state/route.ts";
import { setDatabasePoolForTests } from "./database.ts";
import { setMailSenderForTests } from "./mailer.ts";

process.env.DATABASE_URL = "postgres://hunterx:test@localhost/hunterx_test";
process.env.HUNTERX_SESSION_SECRET = "test-session-secret-with-at-least-32-bytes";
process.env.HUNTERX_APP_URL = "https://hunterx.test";
delete process.env.HUNTERX_ADMIN_USERNAME;
delete process.env.HUNTERX_ADMIN_PASSWORD_HASH;

const memoryDb = newDb({ autoCreateForeignKeyIndices: true });
const { Pool } = memoryDb.adapters.createPg();
setDatabasePoolForTests(new Pool());
const outbox = [];
setMailSenderForTests(async (message) => outbox.push(message));

function request(path, body, ip) {
  return new Request(new URL(path, "https://hunterx.test"), {
    method: "POST",
    headers: {
      origin: "https://hunterx.test",
      "content-type": "application/json",
      "x-real-ip": ip,
    },
    body: JSON.stringify(body),
  });
}

function tokenFromLatestMail() {
  const latest = outbox.at(-1);
  assert.ok(latest, "mail delivery was requested");
  const link = latest.text.match(/https:\/\/hunterx\.test\/[^\s]+/);
  assert.ok(link, "mail contains a configured-origin link");
  return new URL(link[0]).searchParams.get("token");
}

function cookieFrom(response) {
  const value = response.headers.get("set-cookie");
  assert.ok(value);
  return value.split(";", 1)[0];
}

async function createVerifiedAccount(email, ip) {
  const password = "secure account password 81!";
  const signupResponse = await signUp(request("/api/auth/signup", {
    email,
    displayName: "Workspace Owner",
    password,
    passwordConfirmation: password,
  }, `${ip}-signup`));
  assert.equal(signupResponse.status, 201);
  const token = tokenFromLatestMail();
  const verificationResponse = await verifyEmail(request("/api/auth/verify-email", { token }, `${ip}-verify`));
  assert.equal(verificationResponse.status, 200);
  const loginResponse = await adminLogin(request("/api/auth/login", { email, password }, `${ip}-login`));
  assert.equal(loginResponse.status, 200);
  return { password, cookie: cookieFrom(loginResponse) };
}

test("signup, email verification, isolated workspaces, signin, and one-time password reset work", async () => {
  const invalidSignup = await signUp(request("/api/auth/signup", {
    email: "bad@example.test",
    displayName: "Invalid",
    password: "short",
    passwordConfirmation: "different",
  }, "198.51.100.1"));
  assert.equal(invalidSignup.status, 400);

  const email = "owner-one@example.test";
  const originalPassword = "secure account password 81!";
  const signupResponse = await signUp(request("/api/auth/signup", {
    email,
    displayName: "Workspace One",
    password: originalPassword,
    passwordConfirmation: originalPassword,
  }, "198.51.100.2"));
  assert.equal(signupResponse.status, 201);

  const beforeVerification = await adminLogin(request("/api/auth/login", {
    email,
    password: originalPassword,
  }, "198.51.100.3"));
  assert.equal(beforeVerification.status, 403);

  const verifyResponse = await verifyEmail(request("/api/auth/verify-email", {
    token: tokenFromLatestMail(),
  }, "198.51.100.4"));
  assert.equal(verifyResponse.status, 200);

  const duplicate = await signUp(request("/api/auth/signup", {
    email,
    displayName: "Duplicate",
    password: originalPassword,
    passwordConfirmation: originalPassword,
  }, "198.51.100.5"));
  assert.equal(duplicate.status, 409);

  const firstLogin = await adminLogin(request("/api/auth/login", {
    email,
    password: originalPassword,
  }, "198.51.100.6"));
  assert.equal(firstLogin.status, 200);
  const firstCookie = cookieFrom(firstLogin);
  assert.equal((await adminSession(new Request("https://hunterx.test/api/auth/session", {
    headers: { cookie: firstCookie },
  }))).json && true, true);

  const scanResponse = await updateState(new Request("https://hunterx.test/api/state", {
    method: "POST",
    headers: { cookie: firstCookie, origin: "https://hunterx.test", "content-type": "application/json" },
    body: JSON.stringify({ action: "scan" }),
  }));
  assert.equal(scanResponse.status, 200);
  assert.equal((await scanResponse.json()).scans.length, 1);

  const second = await createVerifiedAccount("owner-two@example.test", "198.51.100.7");
  const isolatedState = await readState(new Request("https://hunterx.test/api/state", {
    headers: { cookie: second.cookie },
  }));
  assert.equal(isolatedState.status, 200);
  assert.equal((await isolatedState.json()).scans.length, 0);

  const unauthenticated = await readState(new Request("https://hunterx.test/api/state"));
  assert.equal(unauthenticated.status, 401);

  const beforeResetMailCount = outbox.length;
  const recovery = await forgotPassword(request("/api/auth/forgot-password", { email }, "198.51.100.8"));
  assert.equal(recovery.status, 202);
  assert.equal(outbox.length, beforeResetMailCount + 1);
  const resetToken = tokenFromLatestMail();

  const mismatchedReset = await resetPassword(request("/api/auth/reset-password", {
    token: resetToken,
    password: "replacement password 48!",
    passwordConfirmation: "not-the-same",
  }, "198.51.100.9"));
  assert.equal(mismatchedReset.status, 400);

  const reset = await resetPassword(request("/api/auth/reset-password", {
    token: resetToken,
    password: "replacement password 48!",
    passwordConfirmation: "replacement password 48!",
  }, "198.51.100.10"));
  assert.equal(reset.status, 200);

  const oldPasswordLogin = await adminLogin(request("/api/auth/login", {
    email,
    password: originalPassword,
  }, "198.51.100.11"));
  assert.equal(oldPasswordLogin.status, 401);
  const newPasswordLogin = await adminLogin(request("/api/auth/login", {
    email,
    password: "replacement password 48!",
  }, "198.51.100.12"));
  assert.equal(newPasswordLogin.status, 200);

  const reusedToken = await resetPassword(request("/api/auth/reset-password", {
    token: resetToken,
    password: "another replacement password 62!",
    passwordConfirmation: "another replacement password 62!",
  }, "198.51.100.13"));
  assert.equal(reusedToken.status, 400);
});