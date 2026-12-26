import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import { collectLiveScanProbes, findingsFromProbes } from "./scan.ts";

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

test("collects scan probes over HTTP from the configured server-side base URL", async () => {
  const previousBaseUrl = process.env.HUNTERX_SCAN_BASE_URL;
  const requests = [];
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    requests.push({
      method: request.method,
      url: request.url,
      body: Buffer.concat(chunks).toString("utf8"),
    });
    const isSearch = request.url.startsWith("/api/target/search");
    response.writeHead(200, {
      "content-type": isSearch ? "text/html" : "application/json",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "content-security-policy": isSearch ? "sandbox" : "frame-ancestors 'none'",
    });
    response.end(isSearch ? "<script>alert(1)</script>" : '{"ok":false}');
  });

  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    process.env.HUNTERX_SCAN_BASE_URL = `http://127.0.0.1:${address.port}`;

    const collected = await collectLiveScanProbes();
    assert.deepEqual(
      requests.map(({ method, url }) => [method, url]).sort(),
      [
        ["GET", "/api/target/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"],
        ["GET", "/api/target/search?q=%3Csvg%20onload%3Dalert(1)%3E"],
        ["POST", "/api/target/login"],
      ].sort(),
    );
    assert.equal(collected.login.status, 200);
    assert.equal(collected.login.headers["x-frame-options"], "DENY");
    assert.equal(collected.scriptSearch.headers["content-security-policy"], "sandbox");
    assert.equal(collected.scriptSearch.body, "<script>alert(1)</script>");
  } finally {
    if (previousBaseUrl === undefined) delete process.env.HUNTERX_SCAN_BASE_URL;
    else process.env.HUNTERX_SCAN_BASE_URL = previousBaseUrl;
    await new Promise((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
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
