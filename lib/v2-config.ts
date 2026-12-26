import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export type V2ScanMode = "zap_hybrid" | "authorized_active" | "passive";
export type V2GuardianMode = "monitoring" | "auto_block" | "admin_approval";

export type V2Config = {
  workspace: { name: string };
  appearance: { gridDensity: "comfortable" | "compact" };
  passport: {
    authorizedDomain: string;
    ownerHandle: string;
    consentTokenId: string;
    allowedRoutePaths: string[];
    scanMode: V2ScanMode;
    rateLimitRpm: number;
    active: boolean;
  };
  guardian: {
    mode: V2GuardianMode;
    benignTrafficDryRun: boolean;
    rollbackSnapshot: { rules: string[]; capturedAt: number } | null;
  };
  scanner: {
    zapDaemonUrl: string;
    fallbackToBuiltInProbes: true;
    minimumConfidenceThreshold: number;
    autoRetestAfterPatching: boolean;
  };
  ai: { geminiEnabled: boolean };
};

type ConfigPatch = {
  workspace?: Partial<V2Config["workspace"]>;
  appearance?: Partial<V2Config["appearance"]>;
  passport?: Partial<V2Config["passport"]>;
  guardian?: Partial<Pick<V2Config["guardian"], "mode" | "benignTrafficDryRun">>;
  scanner?: Partial<
    Pick<
      V2Config["scanner"],
      "zapDaemonUrl" | "minimumConfidenceThreshold" | "autoRetestAfterPatching"
    >
  >;
  ai?: Partial<V2Config["ai"]>;
};

const INITIAL_CONFIG: V2Config = {
  workspace: { name: "HUNTERX" },
  appearance: { gridDensity: "comfortable" },
  passport: {
    authorizedDomain: "localhost:3000",
    ownerHandle: "",
    consentTokenId: "",
    allowedRoutePaths: ["/api/target/login", "/api/target/search"],
    scanMode: "passive",
    rateLimitRpm: 60,
    active: false,
  },
  guardian: {
    mode: "auto_block",
    benignTrafficDryRun: true,
    rollbackSnapshot: null,
  },
  scanner: {
    zapDaemonUrl: "",
    fallbackToBuiltInProbes: true,
    minimumConfidenceThreshold: 70,
    autoRetestAfterPatching: true,
  },
  ai: { geminiEnabled: true },
};

const CONFIGURABLE_KEYS: Record<string, string[]> = {
  workspace: ["name"],
  appearance: ["gridDensity"],
  passport: [
    "authorizedDomain",
    "ownerHandle",
    "consentTokenId",
    "allowedRoutePaths",
    "scanMode",
    "rateLimitRpm",
    "active",
  ],
  guardian: ["mode", "benignTrafficDryRun"],
  scanner: ["zapDaemonUrl", "minimumConfidenceThreshold", "autoRetestAfterPatching"],
  ai: ["geminiEnabled"],
};

const ALLOWED_ROUTES = ["/api/target/login", "/api/target/search"];
const globalStore = globalThis as typeof globalThis & { __hunterxV2Config?: V2Config };

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function assertText(value: unknown, field: string, maximum: number, allowEmpty = false): asserts value is string {
  if (
    typeof value !== "string" ||
    value.length > maximum ||
    (!allowEmpty && value.trim().length === 0) ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new Error(`${field} must be a valid string of at most ${maximum} characters.`);
  }
}

function assertDomain(value: unknown): asserts value is string {
  assertText(value, "passport.authorizedDomain", 253);
  if (/[/\\?#@]/.test(value)) {
    throw new Error("passport.authorizedDomain must be a host and optional port, not a URL.");
  }
  try {
    const url = new URL(`http://${value}`);
    if (!url.hostname || url.pathname !== "/" || url.username || url.password) {
      throw new Error();
    }
  } catch {
    throw new Error("passport.authorizedDomain must be a valid host and optional port.");
  }
}

function assertDaemonUrl(value: unknown): asserts value is string {
  assertText(value, "scanner.zapDaemonUrl", 2048, true);
  if (value === "") return;
  try {
    const url = new URL(value);
    if (
      !["http:", "https:"].includes(url.protocol) ||
      !url.hostname ||
      url.username ||
      url.password
    ) {
      throw new Error();
    }
  } catch {
    throw new Error("scanner.zapDaemonUrl must be an HTTP(S) URL without embedded credentials.");
  }
}

function validateConfig(config: unknown): asserts config is V2Config {
  if (!isRecord(config)) throw new Error("Configuration must be an object.");
  for (const section of Object.keys(CONFIGURABLE_KEYS)) {
    if (!isRecord(config[section])) throw new Error(`${section} must be an object.`);
  }
  const workspace = config.workspace as Record<string, unknown>;
  const appearance = config.appearance as Record<string, unknown>;
  const passport = config.passport as Record<string, unknown>;
  const guardian = config.guardian as Record<string, unknown>;
  const scanner = config.scanner as Record<string, unknown>;
  const ai = config.ai as Record<string, unknown>;

  assertText(workspace.name, "workspace.name", 80);
  if (appearance.gridDensity !== "comfortable" && appearance.gridDensity !== "compact") {
    throw new Error("appearance.gridDensity must be comfortable or compact.");
  }
  assertDomain(passport.authorizedDomain);
  assertText(passport.ownerHandle, "passport.ownerHandle", 80, true);
  assertText(passport.consentTokenId, "passport.consentTokenId", 160, true);
  if (
    !Array.isArray(passport.allowedRoutePaths) ||
    passport.allowedRoutePaths.length > ALLOWED_ROUTES.length ||
    passport.allowedRoutePaths.some(
      (path) => typeof path !== "string" || !ALLOWED_ROUTES.includes(path),
    ) ||
    new Set(passport.allowedRoutePaths).size !== passport.allowedRoutePaths.length
  ) {
    throw new Error("passport.allowedRoutePaths may contain only unique built-in target routes.");
  }
  if (!["zap_hybrid", "authorized_active", "passive"].includes(String(passport.scanMode))) {
    throw new Error("passport.scanMode must be zap_hybrid, authorized_active, or passive.");
  }
  if (
    !Number.isInteger(passport.rateLimitRpm) ||
    Number(passport.rateLimitRpm) < 1 ||
    Number(passport.rateLimitRpm) > 600
  ) {
    throw new Error("passport.rateLimitRpm must be an integer from 1 to 600.");
  }
  if (typeof passport.active !== "boolean") {
    throw new Error("passport.active must be a boolean.");
  }
  if (!["monitoring", "auto_block", "admin_approval"].includes(String(guardian.mode))) {
    throw new Error("guardian.mode must be monitoring, auto_block, or admin_approval.");
  }
  if (typeof guardian.benignTrafficDryRun !== "boolean") {
    throw new Error("guardian.benignTrafficDryRun must be a boolean.");
  }
  const snapshot = guardian.rollbackSnapshot;
  if (
    snapshot !== null &&
    (!isRecord(snapshot) ||
      !Array.isArray(snapshot.rules) ||
      snapshot.rules.length > 200 ||
      snapshot.rules.some((rule) => typeof rule !== "string" || rule.length > 500) ||
      !Number.isSafeInteger(snapshot.capturedAt))
  ) {
    throw new Error("guardian.rollbackSnapshot is invalid.");
  }
  assertDaemonUrl(scanner.zapDaemonUrl);
  if (scanner.fallbackToBuiltInProbes !== true) {
    throw new Error("scanner.fallbackToBuiltInProbes must remain enabled.");
  }
  if (
    !Number.isInteger(scanner.minimumConfidenceThreshold) ||
    Number(scanner.minimumConfidenceThreshold) < 0 ||
    Number(scanner.minimumConfidenceThreshold) > 100
  ) {
    throw new Error("scanner.minimumConfidenceThreshold must be an integer from 0 to 100.");
  }
  if (typeof scanner.autoRetestAfterPatching !== "boolean") {
    throw new Error("scanner.autoRetestAfterPatching must be a boolean.");
  }
  if (typeof ai.geminiEnabled !== "boolean") {
    throw new Error("ai.geminiEnabled must be a boolean.");
  }
}

function configFile(): string {
  return join(process.cwd(), "data", "hunterx-v2-config.json");
}

function loadConfig(): V2Config {
  try {
    const parsed: unknown = JSON.parse(readFileSync(configFile(), "utf8"));
    validateConfig(parsed);
    return parsed;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
      console.error("Could not load persisted HUNTERX v2 configuration; using safe defaults.", error);
    }
    return structuredClone(INITIAL_CONFIG);
  }
}

function persistConfig(config: V2Config): void {
  const file = configFile();
  const temporaryFile = `${file}.${process.pid}.tmp`;
  try {
    mkdirSync(join(process.cwd(), "data"), { recursive: true });
    writeFileSync(temporaryFile, JSON.stringify(config, null, 2), {
      encoding: "utf8",
      mode: 0o600,
    });
    renameSync(temporaryFile, file);
  } catch (error) {
    try {
      rmSync(temporaryFile, { force: true });
    } catch (cleanupError) {
      console.error("Could not clean up temporary HUNTERX v2 configuration.", cleanupError);
    }
    console.error("Could not persist HUNTERX v2 configuration; continuing in memory.", error);
  }
}

export function getV2Config(): V2Config {
  globalStore.__hunterxV2Config ??= loadConfig();
  return globalStore.__hunterxV2Config;
}

export function updateV2Config(patch: unknown): V2Config {
  if (!isRecord(patch)) throw new Error("Configuration update must be an object.");
  for (const [section, value] of Object.entries(patch)) {
    const allowedKeys = CONFIGURABLE_KEYS[section];
    if (!allowedKeys || !isRecord(value)) {
      throw new Error(`Configuration section ${section} is not configurable.`);
    }
    for (const key of Object.keys(value)) {
      if (!allowedKeys.includes(key)) throw new Error(`${section}.${key} is not configurable.`);
    }
  }

  const current = getV2Config();
  const next = {
    workspace: { ...current.workspace, ...(isRecord(patch.workspace) ? patch.workspace : {}) },
    appearance: { ...current.appearance, ...(isRecord(patch.appearance) ? patch.appearance : {}) },
    passport: { ...current.passport, ...(isRecord(patch.passport) ? patch.passport : {}) },
    guardian: { ...current.guardian, ...(isRecord(patch.guardian) ? patch.guardian : {}) },
    scanner: { ...current.scanner, ...(isRecord(patch.scanner) ? patch.scanner : {}) },
    ai: { ...current.ai, ...(isRecord(patch.ai) ? patch.ai : {}) },
  };
  validateConfig(next);
  globalStore.__hunterxV2Config = next;
  persistConfig(next);
  return next;
}

export function setRollbackSnapshot(rules: string[], capturedAt = Date.now()): V2Config {
  if (
    rules.length > 200 ||
    rules.some((rule) => typeof rule !== "string" || rule.length > 500) ||
    !Number.isSafeInteger(capturedAt)
  ) {
    throw new Error("GUARDIAN rollback snapshot is invalid.");
  }
  const current = getV2Config();
  const next: V2Config = {
    ...current,
    guardian: {
      ...current.guardian,
      rollbackSnapshot: { rules: [...rules], capturedAt },
    },
  };
  globalStore.__hunterxV2Config = next;
  persistConfig(next);
  return next;
}
