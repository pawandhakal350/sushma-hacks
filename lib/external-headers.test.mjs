import assert from "node:assert/strict";
import test from "node:test";
import {
  calculateHeaderGrade,
  gradeSecurityHeaders,
  isPublicAddress,
  parseExternalUrl,
  requestWithHeadFallback,
  shouldRetryWithGet,
} from "./external-headers.ts";
import { createExternalHeaderFinding } from "./external-header-findings.ts";

test("grades all six required security headers", () => {
  assert.deepEqual(
    gradeSecurityHeaders({
      "content-security-policy": "default-src 'self'",
      "strict-transport-security": "max-age=31536000",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
      "permissions-policy": "camera=(), microphone=()",
    }),
    [
      { name: "Content-Security-Policy", value: "default-src 'self'", present: true },
      { name: "Strict-Transport-Security", value: "max-age=31536000", present: true },
      { name: "X-Frame-Options", value: "DENY", present: true },
      { name: "X-Content-Type-Options", value: "nosniff", present: true },
      { name: "Referrer-Policy", value: "strict-origin-when-cross-origin", present: true },
      { name: "Permissions-Policy", value: "camera=(), microphone=()", present: true },
    ],
  );
});

test("marks absent security headers as missing", () => {
  assert.deepEqual(
    gradeSecurityHeaders({}),
    [
      { name: "Content-Security-Policy", value: null, present: false },
      { name: "Strict-Transport-Security", value: null, present: false },
      { name: "X-Frame-Options", value: null, present: false },
      { name: "X-Content-Type-Options", value: null, present: false },
      { name: "Referrer-Policy", value: null, present: false },
      { name: "Permissions-Policy", value: null, present: false },
    ],
  );
});

test("assigns grades at the required security-header thresholds", () => {
  assert.deepEqual(
    [6, 5, 4, 3, 2, 1, 0].map(calculateHeaderGrade),
    ["A+", "A", "B", "C", "C", "F", "F"],
  );
});

test("retries HEAD failures with GET only for 403 and 405", () => {
  assert.equal(shouldRetryWithGet(403), true);
  assert.equal(shouldRetryWithGet(405), true);
  assert.equal(shouldRetryWithGet(200), false);
  assert.equal(shouldRetryWithGet(500), false);
});

test("sends GET after a forbidden or unsupported HEAD response", async () => {
  const methods = [];
  const response = await requestWithHeadFallback(async (method) => {
    methods.push(method);
    return { statusCode: method === "HEAD" ? 405 : 200 };
  });

  assert.deepEqual(methods, ["HEAD", "GET"]);
  assert.equal(response.statusCode, 200);
});

test("keeps other HEAD responses without issuing GET", async () => {
  const methods = [];
  const response = await requestWithHeadFallback(async (method) => {
    methods.push(method);
    return { statusCode: 500 };
  });

  assert.deepEqual(methods, ["HEAD"]);
  assert.equal(response.statusCode, 500);
});

test("accepts public HTTP(S) domains and rejects unsafe URL forms", () => {
  assert.equal(parseExternalUrl("https://example.com").hostname, "example.com");
  assert.equal(parseExternalUrl("github.com").href, "https://github.com/");
  for (const value of [
    "ftp://example.com",
    "http://localhost",
    "http://127.0.0.1",
    "https://user:pass@example.com",
    "https://example.com:8443",
  ]) {
    assert.throws(() => parseExternalUrl(value), value);
  }
  assert.throws(() => parseExternalUrl("x".repeat(2049)), "URL length");
});

test("allows only globally routable resolved addresses", () => {
  assert.equal(isPublicAddress("8.8.8.8"), true);
  assert.equal(isPublicAddress("2001:4860:4860::8888"), true);
  for (const address of ["10.0.0.1", "127.0.0.1", "169.254.1.1", "::1", "fc00::1"]) {
    assert.equal(isPublicAddress(address), false, address);
  }
});

test("creates a high-severity external finding for three missing baseline headers", () => {
  const finding = createExternalHeaderFinding({
    url: "https://Example.com/",
    missingHeaders: [
      "Content-Security-Policy",
      "Strict-Transport-Security",
      "X-Frame-Options",
      "Referrer-Policy",
    ],
  });

  assert.equal(finding.id, "external-header:example.com");
  assert.equal(finding.endpoint, "https://Example.com/");
  assert.equal(finding.title, "Missing security headers on example.com");
  assert.equal(finding.severity, "high");
  assert.match(finding.plain, /Content-Security-Policy, Strict-Transport-Security, X-Frame-Options/);
  assert.match(finding.fix, /Content-Security-Policy: default-src 'self'/);
  assert.match(finding.fix, /X-Frame-Options: DENY/);
  assert.equal(finding.pushed, false);
});

test("creates a medium-severity external finding for one or two missing baseline headers", () => {
  const finding = createExternalHeaderFinding({
    url: "https://example.com",
    missingHeaders: ["X-Content-Type-Options", "Permissions-Policy"],
  });

  assert.equal(finding.severity, "medium");
  assert.equal(finding.title, "Missing security headers on example.com");
  assert.match(finding.plain, /X-Content-Type-Options/);
  assert.doesNotMatch(finding.plain, /Permissions-Policy/);
  assert.match(finding.fix, /X-Content-Type-Options: nosniff/);
});

test("creates a low-severity passed finding when all baseline headers are present", () => {
  const finding = createExternalHeaderFinding({
    url: "https://github.com",
    missingHeaders: ["Referrer-Policy", "Permissions-Policy"],
  });

  assert.equal(finding.id, "external-header:github.com");
  assert.equal(finding.severity, "low");
  assert.equal(finding.title, "Security headers verified on github.com");
  assert.match(finding.plain, /all four baseline security headers/i);
  assert.match(finding.fix, /No remediation required/i);
});
