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
  [/(?<![A-Za-z0-9])re_[A-Za-z0-9_]{20,}/g, "[REDACTED:resend-key]"],
  // Ovelin org AND agent keys (agent keys were missed).
  [/(?<![A-Za-z0-9])agl_(?:live|agent)_[A-Za-z0-9]{16,}/g, "[REDACTED:agentledger-key]"],
  [/(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{30,}/g, "[REDACTED:github-token]"],
  [/(?<![A-Za-z0-9])sb_secret_[A-Za-z0-9_-]{16,}/g, "[REDACTED:supabase-key]"],
  [/(?<![A-Za-z0-9])whsec_[A-Za-z0-9]{20,}/g, "[REDACTED:webhook-secret]"],
  [/(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}/g, "[REDACTED:huggingface-token]"],
  [/(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g, "[REDACTED:sendgrid-key]"],
  [/(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g, "[REDACTED:stripe-key]"],
  [/(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{16,}/g, "[REDACTED:gitlab-token]"],
  [/(?<![A-Za-z0-9])npm_[A-Za-z0-9]{30,}/g, "[REDACTED:npm-token]"],
  [
    /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    "[REDACTED:jwt]",
  ],
  [
    // " BLOCK" for PGP armour, which the old pattern never matched.
    // To the END line, or over what can be key text. It used to run to the end
    // of the string, so "BEGIN PRIVATE KEY" in front of a command erased the
    // command from the record.
    /-----BEGIN[^-]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:[\sA-Za-z0-9+/=:,.\\-]{0,20000}?-----END[^-]{0,40}PRIVATE KEY(?: BLOCK)?-----|(?:\\n|[\sA-Za-z0-9+/=]){0,20000})/g,
    "[REDACTED:private-key]",
  ],
  // Bounded: unbounded "+" here took ~10 s on 250 KB of "x:yyyyyy…" (each
  // start position scanned to the end looking for "@"), which let a hostile
  // MCP server stall the gateway with one tool result.
  [/(?<!\bmailto:)\b(?!mailto:)[A-Za-z0-9._%+-]{1,256}:[^\s/@]{6,256}@[A-Za-z0-9.-]{1,253}\b/g, "[REDACTED:url-credentials]"],
  // Vendor shapes and command-line flags measured as missed.
  [/(?<![A-Za-z0-9])(?:dop_v1_[a-f0-9]{32,}|shp(?:at|ca|pa|ss)_[a-fA-F0-9]{24,}|sq0(?:atp|csp)-[A-Za-z0-9_-]{20,}|dckr_pat_[A-Za-z0-9_-]{20,}|pypi-[A-Za-z0-9_-]{40,}|lin_api_[A-Za-z0-9]{30,}|ntn_[A-Za-z0-9]{30,}|sntrys_[A-Za-z0-9_=-]{40,}|xapp-[A-Za-z0-9-]{20,}|ya29\.[A-Za-z0-9_-]{20,}|vault:v\d:[A-Za-z0-9+/=]{16,}|hvs\.[A-Za-z0-9_-]{20,}|AC[a-f0-9]{32}:[a-f0-9]{32}|SK[a-f0-9]{32}(?![a-f0-9])|key-[a-f0-9]{32}(?![a-f0-9])|ATBB[A-Za-z0-9]{24,}|access_token\$(?:production|sandbox)\$[a-z0-9]{8,}\$[a-f0-9]{24,}|\d{8,10}:AA[A-Za-z0-9_-]{32,35}(?![A-Za-z0-9_-])|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.(?![A-Za-z0-9_-]))/g, "[REDACTED:vendor-token]"],
  [/\b(AccountKey|SharedAccessKey|SharedAccessSignature)=[^;\s"']{16,}/gi, "$1=[REDACTED]"],
  [/(\s--?(?:password|passwd|pass|token|api-key|apikey|secret|auth-token|access-token)[= ])(?!-)("[^"]*"|'[^']*'|\S+)/gi, "$1[REDACTED]"],
  // Passwords given to a program on its command line, and one with a "/" in a URL.
  [/(\bcurl\b[^\n|;&]{0,300}?\s(?:-u|--user)[= ]?["']?[^\s:"']{1,100}:)[^\s"']{3,}/g, "$1[REDACTED]"],
  [/(\bsshpass\s+-p\s*|\bmysql(?:dump|admin)?\b[^\n|;&]{0,200}?\s-p)(?!\s)["']?[^\s"']{4,}/g, "$1[REDACTED]"],
  [/(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql):\/\/[^\s:/@]{0,100}:)[^\s@"']{3,256}@/gi, "$1[REDACTED]@"],
  // Incoming-webhook URLs are bearer credentials.
  [/\bhttps:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9_/-]{20,}/g, "[REDACTED:slack-webhook]"],
  [/\bhttps:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,}/g, "[REDACTED:discord-webhook]"],
  // The credential after an auth scheme. Must run before the bare-assignment
  // rule below: on "authorization: bearer <token>" that rule replaced the
  // word "bearer" and kept the token.
  [/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{16,}/gi, "$1 [REDACTED]"],
  // ENV_STYLE_SECRET=value (identifier that *contains* a secret word)
  [
    // Identifier parts bounded: unbounded "*" on both sides of the keyword was
    // quadratic on a long run of letters (~4 s for 250 KB).
    /\b([A-Za-z_][A-Za-z0-9_]{0,63}?(?:SECRET|TOKEN|PASSWORD|PASSWD|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY)[A-Za-z0-9_]{0,63})\s*[=:]\s*\S+/gi,
    "$1=[REDACTED]",
  ],
  // Bare assignments and URL query params: token=…, ?api_key=…, &password=…
  // Deliberately broad — over-redaction is the safe direction here.
  [
    /([?&#]|\b)(access[_-]?token|api[_-]?key|apikey|auth|authorization|client[_-]?secret|passwd|password|pwd|secret|session|sig|signature|token)(\s*[=:]\s*)([^\s&"'`;|]+)/gi,
    "$1$2$3[REDACTED]",
  ],
];

/** Characters that render as nothing; a token split by one is still a token. */
// By Unicode property, so tag characters and variation selectors count too.
const INVISIBLE_RE = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;

/** dbPassword, clientSecret, authToken: camelCase names the separator regex misses. */
export function isSensitiveName(name) {
  const w = String(name)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((x) => x.toLowerCase());
  const words = new Set(["password", "passwd", "passphrase", "pwd", "secret", "secrets", "token", "apikey", "authorization", "bearer", "credential", "credentials", "cookie", "privatekey", "ssn", "cvv", "pin", "pw", "passcode", "otp", "auth"]);
  if (w.some((x) => words.has(x))) return true;
  const pairs = [["api", "key"], ["access", "key"], ["access", "token"], ["refresh", "token"], ["private", "key"], ["secret", "key"], ["session", "id"], ["card", "number"], ["client", "secret"], ["auth", "token"], ["account", "key"], ["signing", "key"], ["encryption", "key"], ["service", "key"], ["webhook", "url"]];
  return pairs.some(([a, b]) => w.some((x, i) => x === a && w[i + 1] === b));
}

const sensitiveKey = (k) => SENSITIVE_KEY_RE.test(String(k)) || isSensitiveName(k);

/** Replace every recognizable secret shape inside a string. */
export function redactString(value) {
  const original = String(value);
  const apply = (s) => VALUE_PATTERNS.reduce((acc, [re, replacement]) => acc.replace(re, replacement), s);
  const out = apply(original);
  // Detection also runs without invisible characters; the original text is
  // kept unless that reveals a secret (hidden characters are shown, not
  // silently removed, elsewhere).
  const visible = original.replace(INVISIBLE_RE, "");
  if (visible !== original) {
    const red = apply(visible);
    if (red !== visible) return red;
  }
  return out;
}

/** True when the string still contains something that looks like a live secret. */
export function containsSecret(value) {
  const s = String(value);
  return redactString(s) !== s;
}

/** The start and the end of a long string: what matters is as often last as first. */
function cut(text, max) {
  if (text.length <= max) return text;
  const tail = Math.floor(max / 4);
  return `${text.slice(0, max - tail)}…[${text.length - max} characters cut]…${text.slice(-tail)}`;
}

/**
 * Recursively redact a value: by key name (whole value dropped) and by value
 * shape, with hard caps on string length, array length and depth. Whatever a
 * cap leaves out is said where it was: a list of 21 recipients used to be
 * recorded as 20, with nothing to show for the last.
 */
export function scrub(key, value, opts = {}, depth = 0) {
  const maxString = opts.maxString ?? 512;
  const maxArray = opts.maxArray ?? 20;
  const maxDepth = opts.maxDepth ?? 4;

  if (depth > maxDepth) return "[depth-limit]";
  if (value == null) return value;

  if (typeof value === "string") {
    if (sensitiveKey(key)) return "[REDACTED:credential-field]";
    return cut(redactString(value), maxString);
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return sensitiveKey(key) ? "[REDACTED:credential-field]" : value;
  }
  if (Array.isArray(value)) {
    const out = value.slice(0, maxArray).map((v) => scrub(key, v, opts, depth + 1));
    if (value.length > maxArray) out.push(`[+${value.length - maxArray} items not shown]`);
    return out;
  }
  if (typeof value === "object") {
    const out = {};
    const entries = Object.entries(value);
    // defineProperty, not assignment: "__proto__" as a key set the prototype
    // and vanished from the record. Names are text too, and may hold a secret.
    const set = (k, v) => Object.defineProperty(out, k, { value: v, enumerable: true, configurable: true, writable: true });
    for (const [k, v] of entries.slice(0, maxArray)) set(cut(redactString(k), maxString), scrub(k, v, opts, depth + 1));
    if (entries.length > maxArray) set("[not shown]", `+${entries.length - maxArray} keys: ${cut(entries.slice(maxArray).map(([k]) => redactString(k)).join(", "), maxString)}`);
    return out;
  }
  return undefined;
}

const NO_LIMITS = { maxString: Infinity, maxArray: Infinity, maxDepth: 64 };
/** Secrets replaced, nothing cut. For a reviewer, and for the digest below. */
export const redactOnly = (value) => scrub("arguments", value, NO_LIMITS);

/** Does any part hold what looks like a live credential, by its shape or by the name of its field? */
export function holdsSecret(value) {
  return JSON.stringify(redactOnly(value)) !== JSON.stringify(value);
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
