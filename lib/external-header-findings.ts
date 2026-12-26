import type { Finding } from "./store";

export const EXTERNAL_FINDING_HEADER_NAMES = [
  "Content-Security-Policy",
  "Strict-Transport-Security",
  "X-Frame-Options",
  "X-Content-Type-Options",
] as const;

export const HEADER_REMEDIATIONS: Record<string, { value: string; nginx: string }> = {
  "Content-Security-Policy": {
    value: "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    nginx:
      "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\" always;",
  },
  "Strict-Transport-Security": {
    value: "max-age=31536000; includeSubDomains",
    nginx: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
  },
  "X-Frame-Options": {
    value: "DENY",
    nginx: 'add_header X-Frame-Options "DENY" always;',
  },
  "X-Content-Type-Options": {
    value: "nosniff",
    nginx: 'add_header X-Content-Type-Options "nosniff" always;',
  },
  "Referrer-Policy": {
    value: "strict-origin-when-cross-origin",
    nginx: 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
  },
  "Permissions-Policy": {
    value: "camera=(), microphone=(), geolocation=()",
    nginx: 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
  },
};

export function createExternalHeaderFinding(input: {
  url: string;
  missingHeaders: string[];
}): Finding {
  const hostname = new URL(input.url).hostname.toLowerCase();
  const missingHeaders = EXTERNAL_FINDING_HEADER_NAMES.filter((name) =>
    input.missingHeaders.includes(name),
  );
  const missing = missingHeaders.length > 0;
  const headersFix = missingHeaders
    .map((name) => `${name}: ${HEADER_REMEDIATIONS[name].value}`)
    .join("; ");

  return {
    id: `external-header:${hostname}`,
    endpoint: input.url,
    kind: "headers",
    severity: missing ? (missingHeaders.length >= 3 ? "high" : "medium") : "low",
    title: missing
      ? `Missing security headers on ${hostname}`
      : `Security headers verified on ${hostname}`,
    plain: missing
      ? `Missing security headers: ${missingHeaders.join(", ")}.`
      : `${hostname} returned all four baseline security headers.`,
    fix: missing
      ? `Add these HTTP response headers: ${headersFix}`
      : "No remediation required; all four baseline headers were present.",
    rule: "",
    pushed: false,
  };
}
