import assert from "node:assert/strict";
import test from "node:test";
import { findingsFromProbes } from "./scan.ts";

const response = (status, contentType = "application/json", body = "") => ({
  status,
  contentType,
  body,
});

const probes = (login, scriptSearch, svgSearch) => ({
  login,
  scriptSearch,
  svgSearch,
});

test("reports SQL injection only when the login bypass returns HTTP 200", () => {
  const findings = findingsFromProbes(
    probes(response(200), response(403), response(403)),
  );
  assert.equal(findings.find((finding) => finding.kind === "sqli")?.severity, "critical");

  for (const status of [401, 403, 202]) {
    const protectedFindings = findingsFromProbes(
      probes(response(status), response(403), response(403)),
    );
    const sqli = protectedFindings.find((finding) => finding.kind === "sqli");
    assert.ok(sqli);
    assert.notEqual(sqli.severity, "critical");
    assert.match(sqli.title, /mitigated|protected/i);
  }
});

test("reports reflected XSS only when a 200 HTML response contains raw probe tags", () => {
  const active = findingsFromProbes(
    probes(
      response(401),
      response(200, "text/html; charset=utf-8", "<p><script>alert(1)</script></p>"),
      response(403),
    ),
  );
  assert.equal(active.find((finding) => finding.kind === "xss")?.severity, "high");

  const escaped = findingsFromProbes(
    probes(
      response(401),
      response(200, "text/html", "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>"),
      response(200, "text/html", "<p>&lt;svg onload=alert(1)&gt;</p>"),
    ),
  );
  const xss = escaped.find((finding) => finding.kind === "xss");
  assert.ok(xss);
  assert.notEqual(xss.severity, "high");
  assert.match(xss.title, /mitigated|protected/i);

  const approval = findingsFromProbes(
    probes(
      response(401),
      response(202),
      response(202),
    ),
  );
  assert.match(approval.find((finding) => finding.kind === "xss")?.title, /mitigated|protected/i);

  const nonHtml = findingsFromProbes(
    probes(response(401), response(200, "application/json", "<script>"), response(403)),
  );
  assert.notEqual(nonHtml.find((finding) => finding.kind === "xss")?.severity, "high");
});

test("a new live scan identifies vulnerabilities as mitigated after defenses respond", () => {
  const vulnerable = findingsFromProbes(
    probes(
      response(200),
      response(200, "text/html", "<script>alert(1)</script>"),
      response(200, "text/html", "<svg onload=alert(1)>"),
    ),
  );
  assert.equal(vulnerable.find((finding) => finding.kind === "sqli")?.severity, "critical");
  assert.equal(vulnerable.find((finding) => finding.kind === "xss")?.severity, "high");

  const mitigated = findingsFromProbes(
    probes(
      response(403),
      response(403),
      response(200, "text/html", "&lt;svg onload=alert(1)&gt;"),
    ),
  );
  assert.match(mitigated.find((finding) => finding.kind === "sqli")?.title, /mitigated/i);
  assert.match(mitigated.find((finding) => finding.kind === "xss")?.title, /mitigated/i);
});
