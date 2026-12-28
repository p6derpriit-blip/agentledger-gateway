#!/usr/bin/env node
/**
 * Ovelin — Claude Code guard (PreToolUse)
 *
 * Claude Code's own tools (Bash, Write, Edit, WebFetch…) never pass through the
 * MCP gateway. This hook runs before each of them and applies the same rules:
 * deny, ask a person, the organization-wide halt, a paused or retired agent, a
 * revoked key, and enforce mode's record-before-it-runs. It uses the gateway's
 * own code, so the two can't disagree.
 *
 *  - It only ever says NO. When a call is allowed it says nothing, and Claude
 *    Code's own permission prompts apply as usual. An Ovelin approval never
 *    replaces them.
 *  - Rules see the real arguments. What is recorded or shown to a reviewer is
 *    the reduced form the audit hook uses: paths and sizes, never file contents.
 *  - Keep the audit hook (PostToolUse) too: it records how each call ended.
 *    Both use the same call id.
 *
 * What it can't do: stop someone who can edit Claude Code's settings from
 * removing it. For a team, install it in managed settings, which users and
 * agents can't change.
 *
 * Same variables as the gateway (OVELIN_URL, _ORG_ID, _API_KEY, _MODE,
 * _LOG_FILE, _DENY_TOOLS, _APPROVAL_TIMEOUT_MS). OVELIN_GATEWAY_CONFIG is
 * optional here: only its "policy" is read. Tools are named "claude_code:Bash",
 * or just "Bash"; a tool of an MCP server is "server:tool".
 */
import "../shared/env.mjs"; // OVELIN_* aliases — must stay the first import
import { pathToFileURL } from "node:url";
import { argumentsDigest, Gateway, loadConfig, loadLocalRules } from "../agentledger-gateway.mjs";
import { existsSync, realpathSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { redactString } from "../shared/redact.mjs";
import { callIdFor, describeInput, safePath } from "./agentledger-hook.mjs";

const MAX_STDIN_BYTES = 10_000_000;
const HOST = "claude_code";
// Tools of the gateway itself. It asks for approval and records; asking here
// too would ask a person twice. Its deny rules and the halt are still applied:
// the name proves nothing, and any server called "ovelin" used to be exempt from
// all of it.
const GATEWAY_SERVERS = new Set(["ovelin", "agentledger"]);

/**
 * "Bash" → claude_code:Bash. "mcp__github__create_issue" → github:create_issue.
 * "mcp__ovelin__github__create_issue" → github:create_issue, through the gateway.
 */
export function toolIdentity(name) {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  if (!m) return { upstream: HOST, original: name };
  const inner = GATEWAY_SERVERS.has(m[1]) ? /^(.+?)__(.+)$/.exec(m[2]) : null;
  return inner ? { upstream: inner[1], original: inner[2], viaGateway: true } : { upstream: m[1], original: m[2] };
}

// ── The guard's own files ───────────────────────────────────────────────────

const HERE = dirname(fileURLToPath(import.meta.url));
const WRITERS = new Set(["Write", "Edit", "MultiEdit", "NotebookEdit"]);

/** The real path, following links, of a file that may not exist yet. */
function realPath(path) {
  let head = resolve(path);
  const tail = [];
  while (!existsSync(head) && dirname(head) !== head) {
    tail.unshift(basename(head));
    head = dirname(head);
  }
  try {
    return join(realpathSync(head), ...tail);
  } catch {
    return resolve(path);
  }
}

/**
 * An agent could switch all of this off with one edit: remove the hook, point
 * it elsewhere, or break a file it imports.
 * So changing these is for a person. It is a check on the file tools, and on
 * shell commands that name such a file and write; a shell can always be made to
 * hide what it does. Managed settings and files the agent's user cannot write
 * are what closes that (README).
 */
export function touchesGuard(hook, cfg) {
  const input = hook.tool_input ?? {};
  const integration = realPath(join(HERE, ".."));
  const own = [cfg.configPath, cfg.spoolDir, process.env.AGENTLEDGER_API_KEY_FILE].filter(Boolean).map((p) => realPath(p));
  const guarded = (path) => {
    const p = realPath(resolve(typeof hook.cwd === "string" ? hook.cwd : ".", String(path)));
    return (
      /[\\/]\.claude[\\/]settings(\.[\w-]+)?\.json$/i.test(p) || /[\\/]\.mcp\.json$/i.test(p) || /[\\/]\.claude\.json$/i.test(p) ||
      p === integration || p.startsWith(`${integration}/`) || own.some((o) => p === o || p.startsWith(`${o}/`))
    );
  };
  if (WRITERS.has(hook.tool_name)) return guarded(input.file_path ?? input.notebook_path ?? "");
  if (hook.tool_name !== "Bash") return false;
  const command = String(input.command ?? "");
  const names = command.match(/[^\s"'`;|&<>()=]+/g) ?? [];
  const writes = />|\b(?:tee|sed\s+-[a-z]*i|perl\s+-[a-z]*i|rm|mv|cp|ln|chmod|chown|truncate|dd|install|patch|node|python3?|ruby|php)\b/i.test(command);
  return writes && names.some((n) => /[/\\.]/.test(n) && guarded(n.replace(/^~(?=\/)/, process.env.HOME ?? "~")));
}

/** What a reviewer needs to decide: the content too, redacted, unlike the record. */
const REVIEW_CHARS = 6_000;
export function describeForReview(toolName, input) {
  const show = (v) => {
    const text = redactString(typeof v === "string" ? v : JSON.stringify(v ?? null));
    return text.length > REVIEW_CHARS ? `${text.slice(0, REVIEW_CHARS)}… [CUT: ${text.length - REVIEW_CHARS} more characters are not shown]` : text;
  };
  const base = describeInput(toolName, input);
  switch (toolName) {
    case "Bash":
      return { ...base, command: show(input?.command ?? "") };
    case "Write":
      return { ...base, content: show(input?.content ?? "") };
    case "Edit":
      return { ...base, replace: show(input?.old_string ?? ""), with: show(input?.new_string ?? "") };
    case "MultiEdit":
      return { ...base, edits: show(input?.edits ?? []) };
    case "NotebookEdit":
      return { ...base, new_source: show(input?.new_source ?? "") };
    default:
      return base;
  }
}

class Guard extends Gateway {
  constructor(cfg, hook) {
    super(cfg, []);
    this.hook = hook;
  }

  describe(args) {
    return describeInput(this.hook.tool_name, args);
  }

  ev({ tool, args, phase, status, callId, detail }) {
    const { session_id: _own, ...rest } = detail ?? {};
    return {
      source: "claude_code",
      ...(this.cfg.agent ? { agent_name: this.cfg.agent } : {}),
      action: `tool:${this.hook.tool_name}`,
      timestamp: new Date().toISOString(),
      outcome: status,
      data_accessed: [],
      actor: this.cfg.actor ?? undefined,
      metadata: {
        integration: "claude-code-guard",
        tool: this.hook.tool_name,
        tool_name: tool,
        phase,
        call_id: callId,
        mode: this.cfg.mode,
        policy_version: this.policy.version ?? null,
        claude_session: typeof this.hook.session_id === "string" ? this.hook.session_id.slice(0, 64) : undefined,
        cwd: safePath(this.hook.cwd),
        input: this.describe(args),
        ...argumentsDigest(args),
        ...rest,
      },
    };
  }

  awaitApproval(request) {
    return super.awaitApproval({ ...request, args: describeForReview(this.hook.tool_name, request.args), bound: request.args });
  }

  /**
   * This process ends with the decision: send what is waiting, or keep it for
   * later. What earlier runs kept is sent here too, since with only the guard
   * installed nothing else would. It is loaded last, so a hook stopped
   * while waiting for an approval doesn't take it along, and only when Ovelin
   * is answering.
   */
  async finish() {
    const until = Date.now() + 2_500;
    await Promise.race([Promise.allSettled([...this.pendingWrites]), new Promise((r) => setTimeout(r, 2_500))]);
    if (this.policy.everLoaded && !this.policy.fromDisk && !this.refusal && this.waiting.length === 0) {
      this.loadSpool();
      // It schedules a send of its own; two at once would store records twice.
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
      await this.retryWaiting(until);
      await Promise.allSettled([...this.pendingWrites]);
    }
    clearTimeout(this.retryTimer);
    this.saveWaiting();
  }
}

const deny = (reason) =>
  process.stdout.write(
    JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason } }),
  );

async function readStdin() {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    total += chunk.length;
    // Read to the end even so: a broken pipe could look like a failed hook,
    // which doesn't block the call.
    if (total <= MAX_STDIN_BYTES) chunks.push(chunk);
  }
  if (total > MAX_STDIN_BYTES) {
    // Only for the record. The name comes before the input in what Claude Code sends.
    const start = Buffer.concat(chunks).toString("utf8", 0, 65_536);
    return { tool_name: /"tool_name"\s*:\s*"([^"\\]{1,200})"/.exec(start)?.[1] ?? "unknown", tooLarge: true };
  }
  const hook = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (typeof hook?.tool_name !== "string" || !hook.tool_name) throw new Error("no tool name in the hook input");
  return hook;
}

/** Returns the reason the call must not run, or null. */
export async function decide(hook, cfg) {
  const { upstream, original, viaGateway } = toolIdentity(hook.tool_name);

  const partly = [cfg.url, cfg.orgId, cfg.apiKey].some(Boolean);
  if (!cfg.configured && (partly || !cfg.logFile) && !(cfg.allowUnlogged && cfg.mode !== "enforce" && !partly)) {
    return (
      "Blocked by Ovelin: the guard is installed but has nowhere to record. Set OVELIN_URL, OVELIN_ORG_ID and " +
      "OVELIN_API_KEY (or OVELIN_LOG_FILE) in the environment Claude Code starts from, or in the \"env\" block of its settings."
    );
  }
  const guard = new Guard(cfg, hook);
  guard.loadPolicy();
  try {
    if (!hook.tooLarge && touchesGuard(hook, cfg)) {
      const reason = "Blocked by Ovelin: this would change the files that Ovelin's checks run from or are configured in. A person has to make that change outside the agent.";
      await guard.auditRefusal(
        guard.ev({
          tool: original, args: hook.tool_input ?? {}, phase: "outcome", status: "failure", callId: callIdFor(hook),
          detail: { blocked: true, block_reason: reason, policy_rule: "built-in: Ovelin's own files" },
        }),
      );
      return reason;
    }
    if (viaGateway && !hook.tooLarge) {
      const verdict = await guard.evaluatePolicy(`${upstream}__${original}`, original, hook.tool_input ?? {});
      if (verdict.action !== "deny") return null;
      await guard.auditRefusal(
        guard.ev({
          tool: original, args: hook.tool_input ?? {}, phase: "outcome", status: "failure", callId: callIdFor(hook),
          detail: { blocked: true, block_reason: verdict.reason, ...(verdict.rule?.name ? { policy_rule: verdict.rule.name } : {}) },
        }),
      );
      return verdict.reason;
    }
    if (hook.tooLarge) {
      // A limit, not an outage: monitor mode must not let it past a deny rule.
      const reason = "Blocked by Ovelin: the tool call is too large to check, so it was not run.";
      guard.auditAsync(
        guard.ev({
          tool: original, args: {}, phase: "outcome", status: "failure", callId: callIdFor(hook),
          detail: { blocked: true, block_reason: reason },
        }),
      );
      return reason;
    }
    const gate = await guard.gate({
      namespaced: `${upstream}__${original}`,
      upstream,
      original,
      args: hook.tool_input ?? {},
      callId: callIdFor(hook),
    });
    return gate.refused;
  } finally {
    await guard.finish();
  }
}

async function main() {
  // Closed until shown otherwise: with a broken configuration, nothing says
  // which mode was meant.
  let mode = "enforce";
  try {
    const cfg = loadConfig();
    mode = cfg.mode;
    if (cfg.agent === "MCP Gateway" && !process.env.AGENTLEDGER_AGENT) cfg.agent = "Claude Code";
    cfg.localRules = loadLocalRules(cfg.configPath);
    // A hook that Claude Code has to kill doesn't block the call. So this one
    // answers by itself, well before the timeout its settings give it.
    const late = setTimeout(() => {
      deny("Blocked by Ovelin: the check took too long, so the call was not run.");
      process.exit(0);
    }, cfg.approvalTimeoutMs + 45_000);
    const refused = await decide(await readStdin(), cfg);
    clearTimeout(late);
    if (refused) deny(refused);
  } catch (e) {
    if (mode === "enforce") deny(`Blocked by Ovelin: the check failed (${e?.message ?? e}), so the call was not run.`);
    else console.error(`[ovelin-guard] check failed, call not blocked (monitor mode): ${e?.message ?? e}`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().finally(() => process.exit(0));
}
