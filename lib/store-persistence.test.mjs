import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

test("loads persisted state and Reset writes a fresh default state", async () => {
  const projectRoot = process.cwd();
  const tempRoot = mkdtempSync(join(tmpdir(), "hunterx-state-test-"));
  const storeUrl = pathToFileURL(join(projectRoot, "lib/store.ts")).href;

  try {
    process.chdir(tempRoot);
    const store = await import(`${storeUrl}?initial=${Date.now()}`);
    const state = store.getState();
    state.score = 76;
    state.mode = "approval";
    state.rules.push("sample-rule");
    store.persistState();

    delete globalThis.__hunterx;
    const reloaded = await import(`${storeUrl}?reload=${Date.now()}`);
    assert.equal(reloaded.getState().score, 76);
    assert.equal(reloaded.getState().mode, "approval");
    assert.deepEqual(reloaded.getState().rules, ["sample-rule"]);

    const failureTime = Date.now();
    for (let attempt = 0; attempt < 5; attempt += 1) {
      reloaded.recordLoginFailure("reset-client", failureTime + attempt);
    }
    assert.equal(reloaded.getLoginRateLimit("reset-client").limited, true);
    reloaded.resetState();
    assert.equal(reloaded.getLoginRateLimit("reset-client").limited, false);
    const savedReset = JSON.parse(readFileSync(join(tempRoot, "data", "hunterx-state.json"), "utf8"));
    assert.equal(savedReset.score, 42);
    assert.equal(savedReset.mode, "auto");
    assert.deepEqual(savedReset.rules, []);
    assert.deepEqual(savedReset.events, []);
  } finally {
    delete globalThis.__hunterx;
    process.chdir(projectRoot);
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("persists admin session metadata and recent login history across reloads", async () => {
  const projectRoot = process.cwd();
  const tempRoot = mkdtempSync(join(tmpdir(), "hunterx-admin-session-test-"));
  const storeUrl = pathToFileURL(join(projectRoot, "lib/store.ts")).href;

  try {
    process.chdir(tempRoot);
    const store = await import(`${storeUrl}?admin-initial=${Date.now()}`);
    const signedInAt = Date.now();
    const session = {
      sessionId: "session-test-1",
      operatorName: "security-admin",
      signedInAt,
      expiresAt: signedInAt + 7 * 24 * 60 * 60 * 1000,
      rememberMe: true,
    };

    store.recordAdminLogin(session);
    delete globalThis.__hunterx;

    const reloaded = await import(`${storeUrl}?admin-reload=${Date.now()}`);
    assert.deepEqual(reloaded.getAdminSession(), session);
    assert.deepEqual(reloaded.getAdminLoginHistory(), [session]);

    const saved = JSON.parse(readFileSync(join(tempRoot, "data", "hunterx-state.json"), "utf8"));
    assert.deepEqual(saved.adminSession, session);
    assert.deepEqual(saved.loginHistory, [session]);

    const rateLimitStart = Date.now();
    for (let attempt = 0; attempt < 10; attempt += 1) {
      reloaded.recordAdminLoginFailure("reset-admin", rateLimitStart + attempt);
    }
    assert.equal(reloaded.getAdminLoginRateLimit("reset-admin", rateLimitStart + 10).limited, true);

    delete globalThis.__hunterxAdminLoginFailures;
    assert.equal(reloaded.getAdminLoginRateLimit("reset-admin", rateLimitStart + 11).limited, false);

    for (let attempt = 0; attempt < 10; attempt += 1) {
      reloaded.recordAdminLoginFailure("reset-admin", rateLimitStart + 100 + attempt);
    }
    reloaded.resetState();
    assert.equal(reloaded.getAdminLoginRateLimit("reset-admin", rateLimitStart + 111).limited, false);
  } finally {
    delete globalThis.__hunterx;
    process.chdir(projectRoot);
    rmSync(tempRoot, { recursive: true, force: true });
  }
});
