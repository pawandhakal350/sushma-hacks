import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import * as http from "node:http";
import * as https from "node:https";

const SECURITY_HEADERS = [
  ["Content-Security-Policy", "content-security-policy"],
  ["Strict-Transport-Security", "strict-transport-security"],
  ["X-Frame-Options", "x-frame-options"],
  ["X-Content-Type-Options", "x-content-type-options"],
] as const;

const MAX_URL_LENGTH = 2048;
const MAX_REDIRECTS = 3;
const DNS_TIMEOUT_MS = 4000;
const REQUEST_TIMEOUT_MS = 6000;

export type HeaderGrade = {
  name: string;
  value: string | null;
  present: boolean;
};

export class HeaderCheckError extends Error {
  readonly code: "invalid-url" | "unsafe-target" | "timeout" | "unreachable";

  constructor(
    code: "invalid-url" | "unsafe-target" | "timeout" | "unreachable",
    message: string,
  ) {
    super(message);
    this.name = "HeaderCheckError";
    this.code = code;
  }
}

export function gradeSecurityHeaders(
  headers: Record<string, string | string[] | undefined>,
): HeaderGrade[] {
  return SECURITY_HEADERS.map(([name, key]) => {
    const header = headers[key];
    const value = Array.isArray(header) ? header.join(", ") : header?.trim() || null;
    return { name, value, present: value !== null };
  });
}

export function parseExternalUrl(value: unknown): URL {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_URL_LENGTH) {
    throw new HeaderCheckError("invalid-url", "Enter a valid public HTTP(S) domain URL.");
  }

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new HeaderCheckError("invalid-url", "Enter a valid public HTTP(S) domain URL.");
  }

  const hostname = url.hostname.toLowerCase();
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.username ||
    url.password ||
    url.port ||
    !hostname.includes(".") ||
    isIP(hostname) ||
    [".localhost", ".local", ".internal", ".home.arpa"].some((suffix) =>
      hostname.endsWith(suffix),
    )
  ) {
    throw new HeaderCheckError("unsafe-target", "Use a public domain over HTTP or HTTPS.");
  }

  return url;
}

export function isPublicAddress(address: string): boolean {
  const version = isIP(address);
  if (version === 4) {
    const [first, second, third] = address.split(".").map(Number);
    return !(
      first === 0 ||
      first === 10 ||
      first === 127 ||
      (first === 100 && second >= 64 && second <= 127) ||
      (first === 169 && second === 254) ||
      (first === 172 && second >= 16 && second <= 31) ||
      (first === 192 &&
        ((second === 0 && (third === 0 || third === 2)) ||
          (second === 88 && third === 99) ||
          second === 168)) ||
      (first === 198 &&
        (second === 18 || second === 19 || (second === 51 && third === 100))) ||
      (first === 203 && second === 0 && third === 113) ||
      first >= 224
    );
  }

  if (version === 6) {
    const [first, second] = address.toLowerCase().split(":");
    const firstSegment = Number.parseInt(first || "0", 16);
    const secondSegment = Number.parseInt(second || "0", 16);
    return (
      firstSegment >= 0x2000 &&
      firstSegment <= 0x3fff &&
      !(firstSegment === 0x2001 && (secondSegment === 0 || secondSegment === 0x0db8))
    );
  }

  return false;
}

async function resolvePublicAddress(hostname: string): Promise<{
  address: string;
  family: number;
}> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    const addresses = await Promise.race([
      lookup(hostname, { all: true, verbatim: true }),
      new Promise<never>((_, reject) => {
        timeout = setTimeout(
          () => reject(new HeaderCheckError("timeout", "Domain lookup timed out.")),
          DNS_TIMEOUT_MS,
        );
      }),
    ]);
    if (addresses.length === 0 || addresses.some(({ address }) => !isPublicAddress(address))) {
      throw new HeaderCheckError("unsafe-target", "The domain resolves to a non-public address.");
    }
    return addresses.find((a) => a.family === 4) ?? addresses[0];
  } catch (error) {
    if (error instanceof HeaderCheckError) throw error;
    throw new HeaderCheckError("unreachable", "The domain could not be resolved.");
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

function requestHeaders(
  url: URL,
  resolvedAddress: { address: string; family: number },
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const request = (url.protocol === "https:" ? https.request : http.request)(url, {
      method: "HEAD",
      headers: { "user-agent": "HUNTERX security header check" },
      lookup: (_hostname, _options, callback) => {
        if (_options && typeof _options === "object" && _options.all) { (callback as any)(null, [resolvedAddress]); } else { callback(null, resolvedAddress.address, resolvedAddress.family); }
      },
      timeout: REQUEST_TIMEOUT_MS,
    }, (response) => {
      const result = {
        statusCode: response.statusCode ?? 0,
        headers: response.headers,
      };
      response.destroy();
      resolve(result);
    });

    request.once("timeout", () => {
      request.destroy(new HeaderCheckError("timeout", "The domain request timed out."));
    });
    request.once("error", (error) => {
      reject(
        error instanceof HeaderCheckError
          ? error
          : new HeaderCheckError("unreachable", "The domain could not be reached."),
      );
    });
    request.end();
  });
}

export async function checkExternalHeaders(value: unknown) {
  let url = parseExternalUrl(value);

  for (let redirects = 0; ; redirects += 1) {
    const resolvedAddress = await resolvePublicAddress(url.hostname);
    const response = await requestHeaders(url, resolvedAddress);
    const location = response.headers.location;

    if (
      [301, 302, 303, 307, 308].includes(response.statusCode) &&
      typeof location === "string"
    ) {
      if (redirects >= MAX_REDIRECTS) {
        throw new HeaderCheckError("unreachable", "The domain redirected too many times.");
      }
      let redirectUrl: URL;
      try {
        redirectUrl = new URL(location, url);
      } catch {
        throw new HeaderCheckError("unreachable", "The domain returned an invalid redirect.");
      }
      url = parseExternalUrl(redirectUrl.toString());
      continue;
    }

    const headers = gradeSecurityHeaders(response.headers);
    const present = headers.filter((header) => header.present).length;
    return {
      url: url.origin,
      statusCode: response.statusCode,
      score: { present, total: headers.length },
      headers,
      missingHeaders: headers.filter((header) => !header.present).map((header) => header.name),
    };
  }
}
