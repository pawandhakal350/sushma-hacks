import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

test("loads safe defaults and persists validated partial configuration updates", async () => {
  const projectRoot = process.cwd();
  const tempRoot = mkdtempSync(join(tmpdir(), "hunterx-v2-config-test-"));
  const configUrl = pathToFileURL(join(projectRoot, "lib/v2-config.ts")).href;

  try {
    process.chdir(tempRoot);
    delete globalThis.__hunterxV2Config;
    const configStore = await import(`${configUrl}?initial=${Date.now()}`);
    const defaults = configStore.getV2Config();
    assert.equal(defaults.passport.authorizedDomain, "localhost:3000");
    assert.equal(defaults.passport.active, false);
    assert.equal(defaults.passport.scanMode, "passive");
    assert.deepEqual(defaults.passport.allowedRoutePaths, [
      "/api/target/login",
      "/api/target/search",
    ]);
    assert.equal(defaults.guardian.benignTrafficDryRun, true);
    assert.equal(defaults.scanner.fallbackToBuiltInProbes, true);

    configStore.updateV2Config({
      workspace: { name: "HUNTERX Lab" },
      appearance: { gridDensity: "compact" },
      passport: {
        ownerHandle: "sushma",
        consentTokenId: "consent-123",
        scanMode: "authorized_active",
        rateLimitRpm: 90,
        active: true,
      },
      guardian: { mode: "admin_approval", benignTrafficDryRun: false },
      scanner: {
        zapDaemonUrl: "http://localhost:8080",
        minimumConfidenceThreshold: 85,
        autoRetestAfterPatching: false,
      },
      ai: { geminiEnabled: false },
    });

    delete globalThis.__hunterxV2Config;
    const reloaded = await import(`${configUrl}?reload=${Date.now()}`);
    const saved = reloaded.getV2Config();
    assert.equal(saved.workspace.name, "HUNTERX Lab");
    assert.equal(saved.appearance.gridDensity, "compact");
    assert.equal(saved.passport.authorizedDomain, "localhost:3000");
    assert.equal(saved.passport.ownerHandle, "sushma");
    assert.equal(saved.passport.active, true);
    assert.equal(saved.guardian.mode, "admin_approval");
    assert.equal(saved.scanner.minimumConfidenceThreshold, 85);
    assert.equal(saved.ai.geminiEnabled, false);
    assert.equal(
      JSON.parse(readFileSync(join(tempRoot, "data", "hunterx-v2-config.json"), "utf8"))
        .scanner.autoRetestAfterPatching,
      false,
    );

    reloaded.setRollbackSnapshot(["rule-one", "rule-two"], 1234);
    assert.deepEqual(reloaded.getV2Config().guardian.rollbackSnapshot, {
      rules: ["rule-one", "rule-two"],
      capturedAt: 1234,
    });
  } finally {
    delete globalThis.__hunterxV2Config;
    process.chdir(projectRoot);
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("rejects invalid configuration values without partially applying them", async () => {
  const projectRoot = process.cwd();
  const tempRoot = mkdtempSync(join(tmpdir(), "hunterx-v2-config-validation-"));
  const configUrl = pathToFileURL(join(projectRoot, "lib/v2-config.ts")).href;

  try {
    process.chdir(tempRoot);
    delete globalThis.__hunterxV2Config;
    const configStore = await import(`${configUrl}?validation=${Date.now()}`);
    const before = structuredClone(configStore.getV2Config());

    assert.throws(
      () => configStore.updateV2Config({ passport: { scanMode: "unrestricted" } }),
      /scanMode/,
    );
    assert.throws(
      () => configStore.updateV2Config({ passport: { rateLimitRpm: 0 } }),
      /rateLimitRpm/,
    );
    assert.throws(
      () => configStore.updateV2Config({ scanner: { minimumConfidenceThreshold: 101 } }),
      /minimumConfidenceThreshold/,
    );
    assert.deepEqual(configStore.getV2Config(), before);
  } finally {
    delete globalThis.__hunterxV2Config;
    process.chdir(projectRoot);
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("GUARDIAN enforcement modes block, hold, or monitor matching requests", async () => {
  const projectRoot = process.cwd();
  const tempRoot = mkdtempSync(join(tmpdir(), "hunterx-v2-guardian-test-"));
  const storeUrl = pathToFileURL(join(projectRoot, "lib/store.ts")).href;
  const configUrl = pathToFileURL(join(projectRoot, "lib/v2-config.ts")).href;

  try {
    process.chdir(tempRoot);
    delete globalThis.__hunterx;
    delete globalThis.__hunterxV2Config;
    const [store, configStore] = await Promise.all([
      import(`${storeUrl}?guardian=${Date.now()}`),
      import(`${configUrl}?guardian=${Date.now()}`),
    ]);
    const state = store.getState();
    state.rules.push("attack");
    configStore.updateV2Config({ guardian: { mode: "auto_block" } });
    state.mode = "auto";
    assert.equal(store.guardianDecision("attack"), "block");
    configStore.updateV2Config({ guardian: { mode: "admin_approval" } });
    state.mode = "approval";
    assert.equal(store.guardianDecision("attack"), "pending");
    configStore.updateV2Config({ guardian: { mode: "monitoring" } });
    state.mode = "monitoring";
    assert.equal(store.guardianDecision("attack"), "allow");
  } finally {
    delete globalThis.__hunterx;
    delete globalThis.__hunterxV2Config;
    process.chdir(projectRoot);
    rmSync(tempRoot, { recursive: true, force: true });
  }
});
