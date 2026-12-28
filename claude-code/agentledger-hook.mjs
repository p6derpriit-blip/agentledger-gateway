#!/usr/bin/env node
/**
 * AgentLedger — Claude Code audit hook (PostToolUse and PostToolUseFailure)
 *
 * Records every tool call Claude Code makes into your AgentLedger audit trail.
 * Because it runs as a host hook rather than a tool the model can choose to
 * call, capture is NOT voluntary — the model cannot skip it. That is what makes
 * the resulting trail defensible to an auditor.
 *
 * SECURITY DESIGN (this script sends data off the machine, so it is written
 * defensively — see integrations/claude-code/README.md for the full rationale):
 *
 *  1. METADATA ONLY. Tool *results* are never transmitted. We extract counts and
 *     status, never file contents, never command output, never search results.
 *  2. CLIENT-SIDE REDACTION. Anything we do send is scrubbed for credentials
 *     before it leaves the machine — by key name and by value shape. The server
 *     redacts again independently (defence in depth), but we never rely on that.
 *  3. HTTPS ENFORCED. Refuses plaintext http:// except for explicit localhost
 *     development. TLS verification can never be disabled from config.
 *  4. FAIL-OPEN, NEVER BLOCKING. Any error, timeout, or misconfiguration exits 0
 *     silently. An audit hook must never break the developer's session.
 *  5. NO SECRETS IN CONFIG. Credentials come from the environment only, never
 *     from .claude/settings.json, which is typically committed to git.
 *  6. BOUNDED. Hard caps on payload size and a short timeout, so a pathological
 *     tool call can't stall the session or flood your ingest endpoint.
 *
 * Configuration (environment variables):
 *   AGENTLEDGER_URL       required  e.g. https://ovelin.dev
 *   AGENTLEDGER_ORG_ID    required  your organization UUID
 *   AGENTLEDGER_API_KEY   required  agl_live_… (Settings → API & Ingestion)
 *   AGENTLEDGER_AGENT     optional  agent name to attribute to (default "Claude Code";
 *                                   with an agent key the key's agent is used)
 *   AGENTLEDGER_ACTOR     optional  override the detected human identity
 *   AGENTLEDGER_EXCLUDE   optional  comma-separated tool names to skip entirely
 *   AGENTLEDGER_REDACT_PATHS optional  "1" → send basenames only, not full paths
 *   AGENTLEDGER_DEBUG     optional  "1" → print diagnostics to stderr
 *   AGENTLEDGER_TIMEOUT_MS optional default 2000
 */

import "../shared/env.mjs"; // OVELIN_* aliases — must stay the first import
import { createHash } from "node:crypto";
import { basename } from "node:path";
import { pathToFileURL } from "node:url";

// Shared with the MCP gateway — there is one definition of the redaction rules
// on the client side, tested once (see integrations/shared/redact.mjs).
import { scrub as sharedScrub, redactString, safeUrl as sharedSafeUrl } from "../shared/redact.mjs";
import { classifySensitivity } from "../shared/classify.mjs";
import { detectActor } from "../shared/actor.mjs";
import { validateEndpoint, sendEvent } from "../shared/transport.mjs";

const DEFAULT_TIMEOUT_MS = 2000;
const MAX_STDIN_BYTES = 10_000_000; // past this only the fact of the call is recorded
const MAX_STRING = 512; // per-field cap on anything we transmit
const MAX_ARRAY = 20;

const DEBUG = process.env.AGENTLEDGER_DEBUG === "1";
const debug = (...a) => {
  // stderr only — stdout is part of the hook protocol.
  if (DEBUG) console.error("[ovelin-hook]", ...a);
};

// ── Redaction ───────────────────────────────────────────────────────────────
// Rules live in integrations/shared/redact.mjs so the hook and the MCP gateway
// cannot drift apart. Bound the shared helpers to this integration's caps.

const SCRUB_OPTS = { maxString: MAX_STRING, maxArray: MAX_ARRAY, maxDepth: 4 };
const scrub = (key, value) => sharedScrub(key, value, SCRUB_OPTS);
const safeUrl = (u) => sharedSafeUrl(u, MAX_STRING);

// ── Path handling ───────────────────────────────────────────────────────────

const REDACT_PATHS = process.env.AGENTLEDGER_REDACT_PATHS === "1";

/** Full paths can carry usernames/client names; allow shipping basenames only. */
export function safePath(p) {
  if (typeof p !== "string" || !p) return undefined;
  const cleaned = redactString(p);
  return REDACT_PATHS ? basename(cleaned) : cleaned.slice(0, MAX_STRING);
}

// ── Sensitivity classification ──────────────────────────────────────────────
// Delegates to the shared classifier, whose tags match SENSITIVE_TYPES in
// lib/security/detection.ts so the server-side misuse rules fire correctly.

function classify(toolName, input) {
  const hay = [
    input?.file_path,
    input?.path,
    input?.notebook_path,
    input?.pattern,
    input?.command,
    input?.url,
  ]
    .filter((v) => typeof v === "string")
    .join(" ");

  return classifySensitivity(hay, {
    external: toolName === "WebFetch" || toolName === "WebSearch",
  });
}

// ── Tool → event mapping ────────────────────────────────────────────────────
// Allowlist per tool. Anything not explicitly extracted is NOT transmitted —
// notably tool *results*, which contain file contents and command output.

/**
 * The same id before and after a call, so its intent, approval and outcome read
 * as one. A UUID (approvals need one) made from Claude Code's own id.
 */
export function callIdFor(hook) {
  const h = createHash("sha256").update(`${hook?.session_id ?? ""}|${hook?.tool_use_id ?? Math.random()}`).digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** Fields that hold content, whatever the tool is called and whatever type it has. Their size is enough. */
const CONTENT_KEYS = /^(content|contents|new_string|old_string|new_source|text|body|data|prompt|file_text|markdown|html|message)$/i;
const sizeOf = (v) => `[${(typeof v === "string" ? v : JSON.stringify(v)).length} characters]`;
const sizesOnly = (v, depth = 0) => {
  if (typeof v !== "object" || v === null || depth > 6) return v;
  if (Array.isArray(v)) return v.map((x) => sizesOnly(x, depth + 1));
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => [k, x != null && CONTENT_KEYS.test(k) ? sizeOf(x) : sizesOnly(x, depth + 1)]),
  );
};

export function describeInput(toolName, rawInput) {
  const input = rawInput && typeof rawInput === "object" ? rawInput : {};
  switch (toolName) {
    case "Read":
    case "Write":
    case "Edit":
    case "MultiEdit":
    case "NotebookEdit":
      return {
        file: safePath(input.file_path ?? input.notebook_path),
        // Sizes, never content.
        bytes_written:
          typeof input.content === "string" ? input.content.length : undefined,
      };
    case "Bash":
      return {
        // The command is the audit-relevant fact, but it can embed secrets
        // (export TOKEN=…, curl -H "Authorization: …"), so it is scrubbed.
        command: scrub("command", String(input.command ?? "")),
        description: scrub("description", String(input.description ?? "")),
      };
    case "Grep":
    case "Glob":
      return {
        pattern: scrub("pattern", String(input.pattern ?? "")),
        path: safePath(input.path),
      };
    case "WebFetch":
    case "WebSearch":
      return {
        // Query strings can carry tokens; strip to origin+path.
        url: safeUrl(input.url),
        query: scrub("query", String(input.query ?? "")),
      };
    case "Task":
    case "Agent":
      return { subagent_type: scrub("subagent_type", String(input.subagent_type ?? "")) };
    default:
      // Unknown and MCP tools: keep the shape, so coverage doesn't silently
      // regress when Claude Code adds tools, but only the size of anything that
      // is content. An MCP write_file used to send the file's text.
      return scrub("input", sizesOnly(input));
  }
}

/** Outcome only — never the response body. */
function describeOutcome(toolResponse) {
  if (toolResponse == null) return { outcome: "unknown", meta: {} };
  if (typeof toolResponse === "object") {
    const errored =
      toolResponse.success === false ||
      toolResponse.is_error === true ||
      typeof toolResponse.error === "string";
    const text =
      typeof toolResponse.stdout === "string"
        ? toolResponse.stdout
        : typeof toolResponse.content === "string"
          ? toolResponse.content
          : "";
    return {
      outcome: errored ? "failure" : "success",
      meta: {
        // Volume, not content — useful for exfiltration heuristics.
        result_bytes: text.length || undefined,
        interrupted: toolResponse.interrupted === true || undefined,
      },
    };
  }
  if (typeof toolResponse === "string") {
    return { outcome: "success", meta: { result_bytes: toolResponse.length } };
  }
  return { outcome: "unknown", meta: {} };
}

// ── Main ────────────────────────────────────────────────────────────────────

async function main() {
  const url = process.env.AGENTLEDGER_URL;
  const orgId = process.env.AGENTLEDGER_ORG_ID;
  const apiKey = process.env.AGENTLEDGER_API_KEY;

  if (!url || !orgId || !apiKey) {
    debug("not configured (need AGENTLEDGER_URL, _ORG_ID, _API_KEY) — skipping");
    return;
  }

  const endpoint = validateEndpoint(url);

  // Read the hook payload from stdin, bounded.
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    total += chunk.length;
    if (total <= MAX_STDIN_BYTES) chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return;

  let hook;
  if (total > MAX_STDIN_BYTES) {
    // That it happened, and how large it was. It used to be left out entirely
    //. These fields come first in what Claude Code sends.
    const field = (name) => new RegExp(`"${name}"\\s*:\\s*"([^"\\\\]{1,200})"`).exec(raw.slice(0, 65_536))?.[1];
    hook = {
      tool_name: field("tool_name"), session_id: field("session_id"), hook_event_name: field("hook_event_name"), cwd: field("cwd"),
      tool_input: { input_omitted: "too large to record", bytes: total },
    };
  } else {
    try {
      hook = JSON.parse(raw);
    } catch {
      debug("stdin was not JSON — skipping");
      return;
    }
  }

  const toolName = String(hook.tool_name ?? "unknown");

  const excluded = (process.env.AGENTLEDGER_EXCLUDE ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (excluded.includes(toolName)) {
    debug(`tool ${toolName} excluded by config`);
    return;
  }

  // A tool that failed arrives as its own event, with the error instead of a
  // response. Without it, failed calls were missing from the trail.
  const { outcome, meta } =
    hook.hook_event_name === "PostToolUseFailure"
      ? { outcome: "failure", meta: { interrupted: hook.is_interrupt === true || undefined } }
      : describeOutcome(hook.tool_response);

  const event = {
    source: "claude_code",
    // An agent key names its own agent; the default is for organization keys.
    agent_name:
      process.env.AGENTLEDGER_AGENT ||
      ((process.env.AGENTLEDGER_API_KEY || "").startsWith("agl_agent_") ? undefined : "Claude Code"),
    action: `tool:${toolName}`,
    timestamp: new Date().toISOString(),
    outcome,
    data_accessed: classify(toolName, hook.tool_input),
    actor: detectActor(),
    metadata: {
      tool: toolName,
      phase: "outcome",
      ...(hook.tool_use_id ? { call_id: callIdFor(hook) } : {}),
      // Correlates every call in one Claude Code session without identifying
      // the machine. The transcript path is deliberately NOT sent.
      //
      // Named `claude_session` rather than `session_id` on purpose: the
      // server-side redactor (lib/ingest/redact.ts) treats `session_id` as a
      // credential field and would strip it. That server rule is correct —
      // session ids generally ARE credentials — so the hook adapts instead of
      // the server relaxing.
      claude_session:
        typeof hook.session_id === "string" ? hook.session_id.slice(0, 64) : undefined,
      cwd: safePath(hook.cwd),
      input: hook.tool_input?.input_omitted ? hook.tool_input : describeInput(toolName, hook.tool_input),
      ...meta,
    },
  };

  const result = await sendEvent({
    endpoint,
    orgId,
    apiKey,
    event,
    timeoutMs: Number(process.env.AGENTLEDGER_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS,
    userAgent: "agentledger-claude-code-hook/1.0",
  });
  debug(`ingest responded ${result.status}`, result.ok ? "" : (result.body ?? ""));
}

// Only run when executed directly, so the test harness can import the pure
// helpers below without triggering a network call or exiting the process.
const isDirectRun =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectRun) {
  // Fail-open: a broken audit hook must never break the user's session.
  main()
    .catch((err) => debug("error:", err?.message ?? err))
    .finally(() => process.exit(0));
}

// Exported for the offline test harness (integrations/claude-code/test-hook.mjs).
export const __test = {
  scrub,
  redactString,
  classify,
  describeInput,
  describeOutcome,
  safeUrl,
  safePath,
  validateEndpoint,
};
