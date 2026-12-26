export function createSandboxedHtmlResponse(body: string): Response {
  return new Response(body, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": "sandbox",
    },
  });
}

export function createLoginRateLimitedResponse(retryAfterSeconds: number): Response {
  const retryAfter = Math.max(1, Math.ceil(retryAfterSeconds));
  return new Response(
    JSON.stringify({
      ok: false,
      blocked: true,
      status: "rate_limited",
      message: "Too many failed login attempts. Try again later.",
    }),
    {
      status: 429,
      headers: {
        "content-type": "application/json",
        "retry-after": String(retryAfter),
      },
    },
  );
}
