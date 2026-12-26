import assert from "node:assert/strict";
import test from "node:test";
import {
  gradeSecurityHeaders,
  isPublicAddress,
  parseExternalUrl,
} from "./external-headers.ts";

test("grades all four required security headers", () => {
  assert.deepEqual(
    gradeSecurityHeaders({
      "content-security-policy": "default-src 'self'",
      "strict-transport-security": "max-age=31536000",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
    }),
    [
      { name: "Content-Security-Policy", value: "default-src 'self'", present: true },
      { name: "Strict-Transport-Security", value: "max-age=31536000", present: true },
      { name: "X-Frame-Options", value: "DENY", present: true },
      { name: "X-Content-Type-Options", value: "nosniff", present: true },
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
    ],
  );
});

test("accepts public HTTP(S) domains and rejects unsafe URL forms", () => {
  assert.equal(parseExternalUrl("https://example.com").hostname, "example.com");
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
