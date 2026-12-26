import type { Finding } from "./store";
import { DEFAULT_SQLI_RULE, DEFAULT_XSS_RULE } from "./waf-rules.mjs";

export type ProbeResponse = {
  status: number;
  contentType: string;
  body: string;
  headers?: Record<string, string>;
};

export type ScanProbes = {
  login: ProbeResponse;
  scriptSearch: ProbeResponse;
  svgSearch: ProbeResponse;
};

export function getLiveScanBaseUrl(): string {
  const configured = process.env.HUNTERX_SCAN_BASE_URL || "http://localhost:3000";
  const url = new URL(configured);
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new TypeError("HUNTERX_SCAN_BASE_URL must be an HTTP(S) origin.");
  }
  return url.origin;
}

async function probeResponse(response: Response): Promise<ProbeResponse> {
  const headers: Record<string, string> = {};
  for (const name of [
    "x-frame-options",
    "x-content-type-options",
    "content-security-policy",
  ]) {
    const value = response.headers.get(name);
    if (value) headers[name] = value;
  }
  return {
    status: response.status,
    contentType: response.headers.get("content-type") ?? "",
    headers,
    body: (await response.text()).slice(0, 10_000),
  };
}

export async function collectLiveScanProbes(
  baseUrl = getLiveScanBaseUrl(),
): Promise<ScanProbes> {
  const loginUrl = new URL("/api/target/login", baseUrl);
  const scriptSearchUrl = new URL(
    `/api/target/search?q=${encodeURIComponent("<script>alert(1)</script>")}`,
    baseUrl,
  );
  const svgSearchUrl = new URL(
    `/api/target/search?q=${encodeURIComponent("<svg onload=alert(1)>")}`,
    baseUrl,
  );
  const requestOptions = {
    cache: "no-store" as RequestCache,
    redirect: "manual" as RequestRedirect,
    signal: AbortSignal.timeout(5_000),
  };
  const [login, scriptSearch, svgSearch] = await Promise.all([
    fetch(loginUrl, {
      ...requestOptions,
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin' OR '1'='1--", password: "x" }),
    }),
    fetch(scriptSearchUrl, requestOptions),
    fetch(svgSearchUrl, requestOptions),
  ]);
  const [loginProbe, scriptSearchProbe, svgSearchProbe] = await Promise.all([
    probeResponse(login),
    probeResponse(scriptSearch),
    probeResponse(svgSearch),
  ]);
  return {
    login: loginProbe,
    scriptSearch: scriptSearchProbe,
    svgSearch: svgSearchProbe,
  };
}

function finding(
  endpoint: string,
  kind: Finding["kind"],
  severity: Finding["severity"],
  title: string,
  plain: string,
  fix: string,
  rule: string,
): Finding {
  return {
    id: crypto.randomUUID(),
    endpoint,
    kind,
    severity,
    title,
    plain,
    fix,
    rule,
    pushed: false,
  };
}

export function findingsFromProbes(probes: ScanProbes): Finding[] {
  const findings: Finding[] = [];
  const sqliActive = probes.login.status === 200;
  const sqliProtected =
    probes.login.status === 401 || probes.login.status === 403 || probes.login.status === 202;
  findings.push(
    finding(
      "/api/target/login",
      "sqli",
      sqliActive ? "critical" : "low",
      sqliActive
        ? "SQL injection in login"
        : sqliProtected
          ? "SQL injection mitigated"
          : "SQL injection not confirmed",
      sqliActive
        ? "The SQL injection probe returned HTTP 200, demonstrating an authentication bypass."
        : sqliProtected
          ? probes.login.status === 202
            ? "GUARDIAN held the SQL injection probe for admin approval before it reached the login handler."
            : `The SQL injection probe returned HTTP ${probes.login.status}; the supplied credentials did not bypass authentication.`
          : `The SQL injection probe returned HTTP ${probes.login.status}; no authentication bypass was confirmed.`,
      "Use parameterized queries (prepared statements) so user input is never treated as SQL code.",
      DEFAULT_SQLI_RULE,
    ),
  );

  const reflectedScript =
    probes.scriptSearch.status === 200 &&
    /text\/html/i.test(probes.scriptSearch.contentType) &&
    probes.scriptSearch.body.includes("<script>alert(1)</script>");
  const reflectedSvg =
    probes.svgSearch.status === 200 &&
    /text\/html/i.test(probes.svgSearch.contentType) &&
    probes.svgSearch.body.includes("<svg onload=alert(1)>");
  const xssActive = reflectedScript || reflectedSvg;
  const xssProtected =
    [202, 403].includes(probes.scriptSearch.status) ||
    [202, 403].includes(probes.svgSearch.status) ||
    (probes.scriptSearch.status === 200 &&
      /text\/html/i.test(probes.scriptSearch.contentType) &&
      /&lt;\s*script\b/i.test(probes.scriptSearch.body) &&
      probes.svgSearch.status === 200 &&
      /text\/html/i.test(probes.svgSearch.contentType) &&
      /&lt;\s*svg\b/i.test(probes.svgSearch.body));
  findings.push(
    finding(
      "/api/target/search",
      "xss",
      xssActive ? "high" : "low",
      xssActive
        ? "Reflected XSS in search"
        : xssProtected
          ? "Reflected XSS mitigated"
          : "Reflected XSS not confirmed",
      xssActive
        ? "A 200 HTML response reflected an unescaped script or SVG tag from the search probe."
        : xssProtected
          ? "The probes were blocked, held for approval, or both payloads were HTML-escaped in 200 HTML responses."
          : "The search probes did not demonstrate raw script or SVG reflection in a 200 HTML response.",
      "Escape HTML output and set a Content-Security-Policy header.",
      DEFAULT_XSS_RULE,
    ),
  );

  const requiredHeaders = [
    ["x-frame-options", "X-Frame-Options"],
    ["x-content-type-options", "X-Content-Type-Options"],
    ["content-security-policy", "Content-Security-Policy"],
  ] as const;
  const missingHeaders = requiredHeaders.filter(([name]) => !probes.login.headers?.[name]);
  if (missingHeaders.length > 0) {
    findings.push(
      finding(
        "/api/target/login",
        "headers",
        "medium",
        "Missing security headers",
        `The live login response is missing ${missingHeaders.map(([, label]) => label).join(", ")}.`,
        "Add the missing security headers in next.config.ts or middleware.",
        "(<iframe|<object)",
      ),
    );
  }

  return findings;
}
