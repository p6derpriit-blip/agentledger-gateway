/**
 * Sensitivity classification for client-side integrations.
 *
 * The returned values deliberately match SENSITIVE_TYPES in
 * lib/security/detection.ts so the server-side misuse rules (sensitive-data
 * volume, shadow-AI touching protected data) fire on integration traffic the
 * same way they do on webhook traffic.
 *
 * This is a heuristic on names and paths, not content inspection — we never
 * see file contents client-side by design.
 */

const SENSITIVE_PATH_RE =
  /(\.env|\.pem\b|\.key\b|id_rsa|credentials|secrets?|\.aws|\.ssh|passwd|shadow|\.npmrc|\.netrc|keychain|vault)/i;
const PII_RE = /(customer|user|patient|employee|payroll|invoice|contact|crm|gdpr|personal)/i;
const FINANCIAL_RE = /(invoice|payment|billing|stripe|payroll|salary|revenue|ledger|bank|transaction)/i;
const HEALTH_RE = /(patient|health|medical|hipaa|diagnos|clinical)/i;
const NETWORK_RE = /(curl|wget|https?:\/\/|fetch\b|axios|request\()/i;

/**
 * @param {string} text  Concatenated hints — tool name, paths, args, URLs.
 * @param {{ external?: boolean }} [opts] external: force the external_apis tag
 *        (e.g. the tool is known to reach the network).
 * @returns {string[]} one or more classification tags, or ["none"].
 */
export function classifySensitivity(text, opts = {}) {
  const hay = String(text ?? "");
  const types = new Set();

  if (SENSITIVE_PATH_RE.test(hay)) types.add("internal_documents");
  if (PII_RE.test(hay)) types.add("customer_pii");
  if (FINANCIAL_RE.test(hay)) types.add("financial_data");
  if (HEALTH_RE.test(hay)) types.add("health_data");
  if (opts.external || NETWORK_RE.test(hay)) types.add("external_apis");

  return types.size > 0 ? [...types] : ["none"];
}
