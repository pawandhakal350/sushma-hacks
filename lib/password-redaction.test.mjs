import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

test("login passwords stay in memory for Allow Once and are removed from persisted state", async () => {
  const projectRoot = process.cwd();
  const tempRoot = mkdtempSync(join(tmpdir(), "hunterx-password-test-"));
  const storeUrl = pathToFileURL(join(projectRoot, "lib/store.ts")).href;
  const secret = `transient-${crypto.randomUUID()}`;

  try {
    process.chdir(tempRoot);
    const store = await import(`${storeUrl}?password-test=${Date.now()}`);
    const state = store.getState();
    state.mode = "approval";
    state.rules = ["visitor"];
    assert.equal(store.guardianDecision(`visitor ${secret}`), "pending");
    state.rules = ["transient-"];
    assert.equal(store.guardianDecision(`visitor ${secret}`), "pending");

    const pending = store.recordEvent({
      kind: "bruteforce",
      endpoint: "/api/target/login",
      payload: "Login credentials redacted",
      blocked: false,
      status: "pending",
      note: "GUARDIAN held the request for admin approval.",
    });
    store.rememberAllowedOnceLoginReplay(pending.id, "visitor", secret);
    assert.equal(JSON.stringify(pending).includes(secret), false);
    assert.equal(pending.replay, undefined);
    const publicState = store.getAdminVisibleState(false);
    assert.deepEqual(Object.keys(publicState).sort(), Object.keys(store.getState()).sort());
    assert.deepEqual(publicState.events, []);
    assert.deepEqual(publicState.pendingApprovals, []);
    assert.equal(store.getAdminVisibleState(true).events[0].id, pending.id);
    assert.equal(readFileSync(join(tempRoot, "data", "hunterx-state.json"), "utf8").includes(secret), false);

    assert.equal(store.authorizePendingApproval(pending.id), true);
    assert.deepEqual(store.getAllowedOnceLoginReplay(pending.id), {
      username: "visitor",
      password: secret,
    });
    assert.equal(
      store.consumeAllowedOnce(
        pending.id,
        "/api/target/login",
        `visitor ${secret} mismatched`,
      ),
      false,
    );
    assert.equal(
      store.consumeAllowedOnce(
        pending.id,
        "/api/target/login",
        `visitor ${secret}`,
      ),
      true,
    );
    assert.equal(store.getAllowedOnceLoginReplay(pending.id), null);
    assert.equal(readFileSync(join(tempRoot, "data", "hunterx-state.json"), "utf8").includes(secret), false);

    writeFileSync(
      join(tempRoot, "data", "hunterx-state.json"),
      JSON.stringify({
        ...store.getState(),
        events: [{
          ...pending,
          payload: `visitor ${secret}`,
          replay: { username: "visitor", password: secret },
        }],
      }),
    );
    delete globalThis.__hunterx;
    const restored = store.getState();
    assert.equal(JSON.stringify(restored.events[0]).includes(secret), false);
    assert.equal(restored.events[0].replay, undefined);
    store.persistState();
    assert.equal(readFileSync(join(tempRoot, "data", "hunterx-state.json"), "utf8").includes(secret), false);
  } finally {
    delete globalThis.__hunterx;
    delete globalThis.__hunterxAllowedOnceLoginReplay;
    process.chdir(projectRoot);
    rmSync(tempRoot, { recursive: true, force: true });
  }
});
