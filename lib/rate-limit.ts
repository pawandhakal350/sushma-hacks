type AttemptRecord = { count: number; resetAt: number };

export function rateLimitRequest(
  request: Request,
  attempts: Map<string, AttemptRecord>,
  options: { limit: number; windowMs: number; maxKeys?: number },
): number | null {
  const now = Date.now();
  for (const [key, entry] of attempts) {
    if (entry.resetAt <= now) attempts.delete(key);
  }

  const key = request.headers.get("x-real-ip")?.trim() ||
    request.headers.get("x-forwarded-for")?.split(",").at(-1)?.trim() ||
    "unknown";
  if (attempts.size >= (options.maxKeys ?? 10_000) && !attempts.has(key)) {
    const oldest = attempts.keys().next().value;
    if (oldest) attempts.delete(oldest);
  }

  const entry = attempts.get(key);
  if (entry && entry.count >= options.limit && entry.resetAt > now) {
    return Math.ceil((entry.resetAt - now) / 1000);
  }
  if (!entry || entry.resetAt <= now) {
    attempts.set(key, { count: 1, resetAt: now + options.windowMs });
  } else {
    entry.count += 1;
  }
  return null;
}