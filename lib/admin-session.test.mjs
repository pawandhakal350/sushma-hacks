import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

test("admin session API persists operator metadata and login history across restarts", async () => {
  const projectRoot = process.cwd();
  const tempRoot = mkdtempSync(join(tmpdir(), "hunterx-admin-api-test-"));
  const routeUrl = pathToFileURL(
    join(projectRoot, "app/api/admin/session/route.ts"),
  ).href;
  const previousPassword = process.env.HUNTERX_ADMIN_PASSWORD;
  const previousEnvironment = process.env.NODE_ENV;

  try {
    process.chdir(tempRoot);
    process.env.NODE_ENV = "development";
    process.env.HUNTERX_ADMIN_PASSWORD = "test-admin-secret";
    const route = await import(`${routeUrl}?initial=${Date.now()}`);
    const store = await import(
      `${pathToFileURL(join(projectRoot, "lib/store.ts")).href}?admin-rate-test=${Date.now()}`
    );
    const signInResponse = await route.POST(
      new Request("http://localhost/api/admin/session", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://localhost",
          "sec-fetch-site": "same-origin",
          "x-real-ip": "admin-session-test",
        },
        body: JSON.stringify({
          operatorName: "security-admin",
          password: "test-admin-secret",
          rememberMe: true,
        }),
      }),
    );

    assert.equal(signInResponse.status, 200);
    const signedIn = await signInResponse.json();
    assert.equal(signedIn.authenticated, true);
    assert.equal(signedIn.session.operatorName, "security-admin");
    assert.equal(signedIn.session.rememberMe, true);
    assert.equal(typeof signedIn.session.signedInAt, "number");
    assert.equal(signedIn.session.expiresAt - signedIn.session.signedInAt, 7 * 24 * 60 * 60 * 1000);

    const cookie = signInResponse.headers.get("set-cookie").split(";")[0];
    const sessionRequest = new Request("http://localhost/api/admin/session", {
      headers: { cookie },
    });
    const beforeRestart = await route.GET(sessionRequest);
    assert.deepEqual((await beforeRestart.json()).loginHistory, [signedIn.session]);

    delete globalThis.__hunterx;
    const afterRestart = await route.GET(sessionRequest);
    const restored = await afterRestart.json();
    assert.equal(restored.authenticated, true);
    assert.deepEqual(restored.session, signedIn.session);
    assert.deepEqual(restored.loginHistory, [signedIn.session]);

    const standardSignInResponse = await route.POST(
      new Request("http://localhost/api/admin/session", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://localhost",
          "sec-fetch-site": "same-origin",
          "x-real-ip": "admin-session-test-default",
        },
        body: JSON.stringify({
          operatorName: "operator@example.test",
          password: "test-admin-secret",
          rememberMe: false,
        }),
      }),
    );
    const standardSignIn = await standardSignInResponse.json();
    assert.equal(standardSignInResponse.status, 200);
    assert.equal(
      standardSignIn.session.expiresAt - standardSignIn.session.signedInAt,
      8 * 60 * 60 * 1000,
    );
    assert.match(standardSignInResponse.headers.get("set-cookie"), /Max-Age=28800/);

    const latestSession = await route.GET(
      new Request("http://localhost/api/admin/session", {
        headers: { cookie: standardSignInResponse.headers.get("set-cookie").split(";")[0] },
      }),
    );
    assert.deepEqual(
      (await latestSession.json()).loginHistory,
      [standardSignIn.session, signedIn.session],
    );

    store.clearAdminLoginFailures();
    for (let attempt = 0; attempt < 50; attempt += 1) {
      const failedAttempt = await route.POST(
        new Request("http://localhost/api/admin/session", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "http://localhost",
            "sec-fetch-site": "same-origin",
            "x-real-ip": `spoofed-client-${attempt}`,
          },
          body: JSON.stringify({
            operatorName: "security-admin",
            password: "incorrect",
          }),
        }),
      );
      assert.equal(failedAttempt.status, 401);
    }

    const globallyLimitedAttempt = await route.POST(
      new Request("http://localhost/api/admin/session", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://localhost",
          "sec-fetch-site": "same-origin",
          "x-real-ip": "another-spoofed-client",
        },
        body: JSON.stringify({
          operatorName: "security-admin",
          password: "incorrect",
        }),
      }),
    );
    assert.equal(globallyLimitedAttempt.status, 429);
    assert.ok(Number(globallyLimitedAttempt.headers.get("retry-after")) > 0);
    assert.equal(store.getLoginRateLimit("demo-target-independent").limited, false);
  } finally {
    delete globalThis.__hunterx;
    delete globalThis.__hunterxAdminLoginFailures;
    delete globalThis.__hunterxAdminLoginFailureCleanupAt;
    delete globalThis.__hunterxAdminGlobalLoginFailures;
    process.chdir(projectRoot);
    rmSync(tempRoot, { recursive: true, force: true });
    if (previousPassword === undefined) delete process.env.HUNTERX_ADMIN_PASSWORD;
    else process.env.HUNTERX_ADMIN_PASSWORD = previousPassword;
    if (previousEnvironment === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousEnvironment;
  }
});
