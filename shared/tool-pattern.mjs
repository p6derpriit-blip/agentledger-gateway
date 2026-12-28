/**
 * Does a policy rule's pattern name this tool?
 *
 * One definition for the gateway, the Claude Code guard and (as a checked copy,
 * lib/policy-match.ts) the rule tester. A rule may be written in any form the
 * product or a host shows a tool in; each of these used to be saved, shown as
 * active and never match:
 *
 *   github:delete_repo   github__delete_repo   github/delete_repo
 *   mcp:github/delete_repo   mcp__ovelin__github__delete_repo   delete_repo
 *   github:*   *
 *
 * Case does not matter. MCP tool names cannot contain ":", and a server name
 * cannot contain "__", so where the server ends is never ambiguous.
 */
const SEP = "__";
/** Reads and prompts pass the same gate under these names; the slash is theirs. */
const METHODS = new Set(["resources/read", "prompts/get"]);

/** "server__tool", or a bare name. Case is kept; the comparison ignores it. */
export function canonicalTool(name) {
  const s = String(name ?? "")
    .trim()
    .replace(/^mcp:(?=[^/]+\/)/i, "")
    .replace(/^mcp__(?:ovelin|agentledger)__(?=.+?__)/i, "")
    .replace(/^mcp__(?=.+?__)/i, "");
  if (METHODS.has(s.toLowerCase())) return s;
  const colon = s.indexOf(":");
  const sep = s.indexOf(SEP);
  if (colon > 0 && (sep < 0 || colon < sep)) return `${s.slice(0, colon)}${SEP}${s.slice(colon + 1)}`;
  if (sep >= 0) return s;
  const slash = s.indexOf("/");
  return slash > 0 ? `${s.slice(0, slash)}${SEP}${s.slice(slash + 1)}` : s;
}

export function matchesToolPattern(pattern, namespacedTool, originalTool) {
  const raw = String(pattern ?? "").trim();
  if (!raw) return false;
  if (raw === "*") return true;
  const p = canonicalTool(raw).toLowerCase();
  const ns = canonicalTool(namespacedTool).toLowerCase();
  if (p.endsWith(`${SEP}*`)) return ns.startsWith(p.slice(0, -1)); // keep the separator: "git__" is not "github__"
  // The tool's own name, for a rule written without a server. Compared as
  // written too: a tool may itself be called "db:drop".
  const own = String(originalTool ?? "").trim().toLowerCase();
  return p === ns || p === own || raw.toLowerCase() === own;
}

/** A "*" anywhere but alone or after the server matches nothing. */
export function isSupportedToolPattern(pattern) {
  const raw = String(pattern ?? "").trim();
  if (!raw) return false;
  if (raw === "*" || !raw.includes("*")) return true;
  const p = canonicalTool(raw);
  const server = p.slice(0, -(SEP.length + 1));
  return p.endsWith(`${SEP}*`) && server.length > 0 && !server.includes("*") && !server.includes(SEP);
}
