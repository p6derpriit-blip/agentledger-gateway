/**
 * Shared redaction for AgentLedger client-side integrations (Claude Code hook,
 * MCP gateway).
 *
 * There is exactly ONE definition of these rules on the client side, on purpose.
 * They previously lived inline in the hook; when a live test caught a bare
 * `token=` query parameter slipping through, that fix had to land in one place
 * only. Duplicated security rules drift, and the copy nobody remembers is the
 * one that leaks.
 *
 * The server redacts independently again (lib/ingest/redact.ts) — defence in
 * depth. Neither side relies on the other.
 *
 * Zero dependencies so any integration can vendor the `integrations/` directory
 * and run it under plain node.
 */

/** Keys whose value is a secret regardless of shape. */
export const SENSITIVE_KEY_RE =
  /(^|[_\-.\s])(pass(word|wd|phrase)?|pwd|secret|secrets|token|apikey|api[_\-.]?key|access[_\-.]?key|access[_\-.]?token|refresh[_\-.]?token|authorization|bearer|credential|credentials|private[_\-.]?key|session[_\-.]?id|cookie|ssn|card[_\-.]?number|cvv|pin)([_\-.\s]|$)/i;

/** Value-shape patterns. Order matters: most specific first. */
export const VALUE_PATTERNS = [
  [/\bsk-[A-Za-z0-9_-]{16,}\b/g, "[REDACTED:openai-key]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED:aws-key]"],
  [/\bASIA[0-9A-Z]{16}\b/g, "[REDACTED:aws-key]"],
  [/\bAIza[0-9A-Za-z_-]{20,}\b/g, "[REDACTED:google-key]"],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "[REDACTED:github-token]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED:slack-token]"],
  [/\bre_[A-Za-z0-9]{20,}\b/g, "[REDACTED:resend-key]"],
  [/\bagl_live_[A-Za-z0-9]{16,}\b/g, "[REDACTED:agentledger-key]"],
  [
    /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    "[REDACTED:jwt]",
  ],
  [
    /-----BEGIN[^-]*PRIVATE KEY-----[\s\S]*?-----END[^-]*PRIVATE KEY-----/g,
    "[REDACTED:private-key]",
  ],
  [/\b[A-Za-z0-9._%+-]+:[^\s/@]{6,}@[A-Za-z0-9.-]+\b/g, "[REDACTED:url-credentials]"],
  // ENV_STYLE_SECRET=value (identifier that *contains* a secret word)
  [
    /\b([A-Za-z_][A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY)[A-Za-z0-9_]*)\s*[=:]\s*\S+/gi,
    "$1=[REDACTED]",
  ],
  // Bare assignments and URL query params: token=…, ?api_key=…, &password=…
  // Deliberately broad — over-redaction is the safe direction here.
  [
    /([?&#]|\b)(access[_-]?token|api[_-]?key|apikey|auth|authorization|client[_-]?secret|passwd|password|pwd|secret|session|sig|signature|token)(\s*[=:]\s*)([^\s&"'`;|]+)/gi,
    "$1$2$3[REDACTED]",
  ],
];

/** Replace every recognizable secret shape inside a string. */
export function redactString(value) {
  let out = String(value);
  for (const [re, replacement] of VALUE_PATTERNS) out = out.replace(re, replacement);
  return out;
}

/** True when the string still contains something that looks like a live secret. */
export function containsSecret(value) {
  const s = String(value);
  return redactString(s) !== s;
}

/**
 * Recursively redact a value: by key name (whole value dropped) and by value
 * shape, with hard caps on string length, array length and depth.
 */
export function scrub(key, value, opts = {}, depth = 0) {
  const maxString = opts.maxString ?? 512;
  const maxArray = opts.maxArray ?? 20;
  const maxDepth = opts.maxDepth ?? 4;

  if (depth > maxDepth) return "[depth-limit]";
  if (value == null) return value;

  if (typeof value === "string") {
    if (SENSITIVE_KEY_RE.test(String(key))) return "[REDACTED:credential-field]";
    const red = redactString(value);
    return red.length > maxString ? `${red.slice(0, maxString)}…[truncated]` : red;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return SENSITIVE_KEY_RE.test(String(key)) ? "[REDACTED:credential-field]" : value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, maxArray).map((v) => scrub(key, v, opts, depth + 1));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, maxArray)) {
      out[k] = scrub(k, v, opts, depth + 1);
    }
    return out;
  }
  return undefined;
}

/** Strip a URL down to origin + path — query strings routinely carry tokens. */
export function safeUrl(u, maxString = 512) {
  if (typeof u !== "string" || !u) return undefined;
  try {
    const parsed = new URL(u);
    return `${parsed.origin}${parsed.pathname}`.slice(0, maxString);
  } catch {
    return "[unparseable-url]";
  }
}
