export const DEFAULT_SQLI_RULE =
  "(?:\\/\\*|\\*\\/|--|%27|%2f%2a|%2a%2f|(?:'|%27)\\s*or\\s*(?:'|%27)?\\s*\\d+\\s*=\\s*(?:'|%27)?\\s*\\d+|union\\s+select|;\\s*drop\\s+table)";

export const DEFAULT_XSS_RULE =
  "(?:<\\s*(?:script|svg|img|iframe)\\b|on(?:load|error|mouseover)\\s*=|javascript\\s*:|alert\\s*\\()";
