import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_SQLI_RULE,
  DEFAULT_XSS_RULE,
  getState,
  guardianDecision,
  getLoginRateLimit,
  looksLikeSqli,
  looksLikeXss,
  recordLoginFailure,
} from "./store.ts";
import { createLoginRateLimitedResponse } from "./target-responses.ts";
import { passesBenignTrafficDryRun } from "./waf-rules.mjs";

test("detects SQL injection comments, boolean bypasses, unions, and encoded syntax", () => {
  for (const payload of [
    "admin' OR '1'='1--",
    "'/**/OR/**/1=1",
    "1 UNION SELECT username FROM users",
    "admin/*comment*/",
    "admin%27%20OR%201%3D1",
    "%2f%2a hidden comment %2a%2f",
  ]) {
    assert.equal(looksLikeSqli(payload), true, payload);
  }
});

test("matches SQL injection syntax without regard to case", () => {
  assert.equal(looksLikeSqli("UNION SELECT password FROM users"), true);
});

test("only treats a quoted double dash as SQLi while retaining boolean-bypass detection", () => {
  const sqliRule = new RegExp(DEFAULT_SQLI_RULE, "i");
  assert.equal(looksLikeSqli("mary--jane"), false);
  assert.equal(sqliRule.test("mary--jane"), false);
  assert.equal(looksLikeSqli("admin' OR '1'='1--"), true);
  assert.equal(sqliRule.test("admin' OR '1'='1--"), true);

  const state = getState();
  const previousMode = state.mode;
  const previousRules = state.rules;
  state.mode = "auto";
  state.rules = [DEFAULT_SQLI_RULE];
  assert.equal(guardianDecision("admin' OR '1'='1--"), "block");
  state.mode = previousMode;
  state.rules = previousRules;
});

test("default GUARDIAN rules catch requested encoded and tag-based bypasses", () => {
  const sqliRule = new RegExp(DEFAULT_SQLI_RULE, "i");
  const xssRule = new RegExp(DEFAULT_XSS_RULE, "i");
  assert.equal(sqliRule.test("%27%20OR%201%3D1"), true);
  assert.equal(sqliRule.test("%2f%2a%20OR%201%3D1%2a%2f"), true);
  assert.equal(sqliRule.test("x' OR 'a'='a"), true);
  assert.equal(xssRule.test("<IFRAME src=x>"), true);
  assert.equal(xssRule.test("onmouseover=alert(1)"), true);

  const state = getState();
  const previousMode = state.mode;
  const previousRules = state.rules;
  state.mode = "auto";
  state.rules = [DEFAULT_SQLI_RULE];
  assert.equal(guardianDecision("x' OR 'a'='a"), "block");
  state.mode = previousMode;
  state.rules = previousRules;
});

test("benign-traffic dry-run accepts built-in rules and rejects broad or invalid rules", () => {
  assert.equal(passesBenignTrafficDryRun(DEFAULT_SQLI_RULE), true);
  assert.equal(passesBenignTrafficDryRun(DEFAULT_XSS_RULE), true);
  assert.equal(passesBenignTrafficDryRun(".*"), false);
  assert.equal(passesBenignTrafficDryRun("["), false);
});

test("detects common XSS tags, event handlers, and script schemes", () => {
  for (const payload of [
    "<script>alert(1)</script>",
    "<svg onload=alert(1)>",
    "<img src=x onerror=alert(1)>",
    "<iframe src=x>",
    "<div onmouseover=alert(1)>",
    "javascript:alert(1)",
  ]) {
    assert.equal(looksLikeXss(payload), true, payload);
  }
});

test("limits a client after five failed logins and returns a 429 response", async () => {
  const clientId = `rate-limit-test-${crypto.randomUUID()}`;
  const now = Date.now();

  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.equal(getLoginRateLimit(clientId, now + attempt).limited, false);
    recordLoginFailure(clientId, now + attempt);
  }

  const limit = getLoginRateLimit(clientId, now + 5);
  assert.equal(limit.limited, true);
  assert.equal(limit.retryAfterSeconds, 30);

  const response = createLoginRateLimitedResponse(limit.retryAfterSeconds);
  assert.equal(response.status, 429);
  assert.equal(response.headers.get("retry-after"), "30");
  assert.equal((await response.json()).blocked, true);
  assert.equal(getLoginRateLimit(clientId, now + 30_000).limited, false);
});
