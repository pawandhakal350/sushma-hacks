export const DEFAULT_SQLI_RULE =
  "(?:\\/\\*|\\*\\/|(?:'|%27|\")--|%27|%2f%2a|%2a%2f|(?:'|%27)\\s*or\\s*(?:'|%27)[^']+(?:'|%27)\\s*=\\s*(?:'|%27)[^']+(?:'|%27)?|(?:'|%27)\\s*or\\s*(?:'|%27)?\\s*\\d+\\s*=\\s*(?:'|%27)?\\s*\\d+|union\\s+select|;\\s*drop\\s+table)";

export const DEFAULT_XSS_RULE =
  "(?:<\\s*(?:script|svg|img|iframe)\\b|on(?:load|error|mouseover)\\s*=|javascript\\s*:|alert\\s*\\()";

const BENIGN_TRAFFIC_SAMPLES = [
  "admin",
  "admin123",
  "O'Reilly's product catalog",
  "search = results",
  "SELECT your next step",
  "HUNTERX Starter",
  "safe text and punctuation",
  "/api/target/login",
];

export function passesBenignTrafficDryRun(rule) {
  if (typeof rule !== "string" || rule.length === 0 || rule.length > 500) return false;
  try {
    const pattern = new RegExp(rule, "i");
    return BENIGN_TRAFFIC_SAMPLES.every((sample) => !pattern.test(sample));
  } catch {
    return false;
  }
}
