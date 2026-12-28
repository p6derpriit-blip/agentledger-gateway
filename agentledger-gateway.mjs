#!/usr/bin/env node
/**
 * AgentLedger MCP Gateway — a logging proxy for the Model Context Protocol.
 *
 * The host (Claude Desktop, Cursor, Claude Code, a custom agent) connects to
 * THIS server instead of connecting to your real MCP servers. The gateway
 * spawns those upstream servers itself, republishes their tools under a
 * namespace, and forwards every call — recording each one into your
 * AgentLedger audit trail on the way through.
 *
 * Why a proxy rather than a "log_action" tool: a tool is something the model
 * chooses to call. A proxy sits in the transport path, so the model cannot
 * route around it. That is the difference between telemetry and evidence.
 *
 *   host  ⇄  [ gateway: log ⇄ policy ]  ⇄  upstream MCP servers
 *
 * PROTOCOL NOTE: stdout is the JSON-RPC channel. Anything else printed there
 * corrupts the session for the host. All diagnostics go to stderr, always.
 *
 * Zero runtime dependencies — the whole proxy is auditable in one file.
 */

import "./shared/env.mjs"; // OVELIN_* aliases — must stay the first import
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { appendFileSync, chmodSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { randomUUID, createHash, createHmac } from "node:crypto";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve as resolvePath } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { pathToFileURL } from "node:url";

import { scrub as sharedScrub, redactString, redactOnly, holdsSecret } from "./shared/redact.mjs";
import { matchesToolPattern, isSupportedToolPattern } from "./shared/tool-pattern.mjs";
import { detectActor } from "./shared/actor.mjs";
import { classifySensitivity } from "./shared/classify.mjs";
import { validateEndpoint, sendEvent, apiRequest, flag } from "./shared/transport.mjs";

// ── Constants ───────────────────────────────────────────────────────────────

const PROTOCOL_VERSION = "2024-11-05";
const GATEWAY_NAME = "agentledger-gateway";
const GATEWAY_VERSION = "1.4.0";

const NS_SEP = "__"; // upstream__tool — MCP tool names allow [A-Za-z0-9_-]
const MAX_LINE_BYTES = 8 * 1024 * 1024; // reject absurd frames
const DEFAULT_UPSTREAM_TIMEOUT_MS = 300_000; // tool calls can be legitimately slow
const HANDSHAKE_TIMEOUT_MS = 30_000;
/** Listing tools must not wait on one slow server; its last list stands in. */
const LIST_TIMEOUT_MS = 10_000;
/** Longest a policy may go without being asked for again, whatever is configured. */
const MAX_POLICY_REFRESH_MS = 60_000;
/** After a policy request nobody answered, monitor mode waits this long before the next. */
const POLICY_BACKOFF_MS = [2_000, 5_000, 15_000];

// Events that could not be delivered wait here and are sent again. Bounded:
// past the limit the count is kept and recorded as a gap once Ovelin answers.
const MAX_WAITING_EVENTS = 2_000;
const RETRY_FIRST_MS = 1_000;
const RETRY_MAX_MS = 30_000;
/** After this many 5xx answers to one event, its arguments are left out. */
const FULL_ATTEMPTS = 3;

const SCRUB_OPTS = { maxString: 512, maxArray: 20, maxDepth: 4 };
const scrub = (k, v) => sharedScrub(k, v, SCRUB_OPTS);

const DEBUG = process.env.AGENTLEDGER_DEBUG === "1";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** stderr only — stdout belongs to the protocol. */
const debug = (...a) => DEBUG && console.error("[ovelin-gateway]", ...a);
const warn = (...a) => console.error("[ovelin-gateway]", ...a);

// ── Config ──────────────────────────────────────────────────────────────────

/**
 * monitor : an outage never blocks a tool call. Events wait and are sent
 *           again. Default. It does stop when Ovelin REFUSES this gateway (a
 *           revoked key, a retired agent) or won't store its records: that is
 *           a decision or a fault to fix, not an outage to ride out.
 * enforce : no unlogged actions. The intent is written to the audit trail and
 *           acknowledged BEFORE the call is forwarded; if that write fails the
 *           call is refused. Costs a second event per call (intent + outcome)
 *           and adds the ingest round-trip to call latency.
 */
export function loadConfig() {
  const mode = (process.env.AGENTLEDGER_MODE || "monitor").toLowerCase();
  if (mode !== "monitor" && mode !== "enforce") {
    throw new Error(`AGENTLEDGER_MODE must be "monitor" or "enforce", got "${mode}"`);
  }

  const cfg = {
    mode,
    url: process.env.AGENTLEDGER_URL,
    orgId: process.env.AGENTLEDGER_ORG_ID,
    apiKey: readKey(),
    // An agent key ("agl_agent_…") already names its agent; the server takes
    // the agent from the key and refuses a different name. So the default
    // applies only to organization keys.
    // With an agent key a name is never sent, even when one is configured:
    // renaming the agent in Ovelin would otherwise turn every record of a
    // correctly keyed gateway into a refusal.
    agent: readKey()?.startsWith("agl_agent_")
      ? null
      : process.env.AGENTLEDGER_AGENT || "MCP Gateway",
    actor: detectActor(),
    timeoutMs: Number(process.env.AGENTLEDGER_TIMEOUT_MS) || 2000,
    upstreamTimeoutMs:
      Number(process.env.AGENTLEDGER_UPSTREAM_TIMEOUT_MS) || DEFAULT_UPSTREAM_TIMEOUT_MS,
    blockSecrets: flag(process.env.AGENTLEDGER_BLOCK_SECRETS),
    // Proxying with no record is only ever a deliberate choice.
    allowUnlogged: flag(process.env.AGENTLEDGER_ALLOW_UNLOGGED),
    spoolDir: process.env.AGENTLEDGER_SPOOL_DIR || join(homedir(), ".ovelin", "spool"),

    // How long a call paused for human approval may wait. The agent is blocked
    // for this whole window, so the default is deliberately short — most hosts
    // abandon a hanging tool call before a generous deadline would elapse.
    approvalTimeoutMs:
      Number(process.env.AGENTLEDGER_APPROVAL_TIMEOUT_MS) || 120_000,
    approvalPollMs: Number(process.env.AGENTLEDGER_APPROVAL_POLL_MS) || 2_000,

    // Central rules are cached, not fetched per call: a round trip in front of
    // every invocation would tax the common case (allow) and make the gateway
    // fail open whenever AgentLedger was briefly unreachable.
    policyRefreshMs: Math.min(Number(process.env.AGENTLEDGER_POLICY_REFRESH_MS) || 15_000, MAX_POLICY_REFRESH_MS),
    // Names of environment variables the tool servers may have besides the usual ones.
    passEnv: (process.env.AGENTLEDGER_PASS_ENV || "").split(",").map((v) => v.trim()).filter(Boolean),
    // How old the last known-good policy may get before enforce mode stops
    // trusting it. Without a limit, a policy feed that keeps failing
    // while the audit log still works would apply yesterday's rules forever,
    // and a halt or deny a human just issued would never arrive. 0 = no limit.
    policyMaxAgeMs: policyMaxAge(process.env.AGENTLEDGER_POLICY_MAX_AGE_MS),
    denyTools: (process.env.AGENTLEDGER_DENY_TOOLS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    configPath: process.env.AGENTLEDGER_GATEWAY_CONFIG,
    // A second, independent place for records: one JSON object per line in a
    // local file. With it the gateway is useful without any account.
    logFile: process.env.AGENTLEDGER_LOG_FILE || null,
    // Rules from the config file, merged with any the server sends.
    localRules: [],
  };

  // The hosted backend specifically: central policy, approvals, the trail.
  cfg.configured = Boolean(cfg.url && cfg.orgId && cfg.apiKey);
  if (mode === "enforce") {
    // "0" meant no limit: an old policy for ever, in the mode that promises a
    // current one.
    if (cfg.policyMaxAgeMs === 0) cfg.policyMaxAgeMs = DEFAULT_POLICY_MAX_AGE_MS;
    // A file is a record only if it keeps what is written to it.
    if (cfg.logFile && !keepsRecords(cfg.logFile)) throw new Error(`OVELIN_LOG_FILE (${cfg.logFile}) is not a regular file, so nothing would be recorded.`);
  }
  return cfg;
}

/**
 * The texts a rule's `arg_contains` is searched in: the arguments as JSON
 * (so a needle written as `"env":"prod"` keeps matching), plus every key and
 * every string or number value exactly as the tool receives it.
 *
 * Only the JSON form used to be searched. JSON escapes `\\`, `"` and control
 * characters, so a rule written as `C:\\Windows`, `DROP TABLE "users"` or a
 * multi-line command could never match, and a deny or approval rule was shown
 * as enforced while every such call went through.
 */
export function argumentTexts(args) {
  const out = [];
  try {
    out.push(normalizeArgText(JSON.stringify(args ?? {})));
  } catch {
    // Too deep for JSON.stringify: the walk below still sees every value.
  }
  const seen = new Set();
  // An explicit stack, not recursion with a depth limit: past 32 levels the
  // value existed only in the escaped JSON form, where an escaped
  // needle is missed. The args are already in memory, so walking
  // all of them is linear in their size.
  const stack = [args];
  while (stack.length > 0) {
    const v = stack.pop();
    if (v == null) continue;
    if (typeof v === "string" || typeof v === "number" || typeof v === "bigint") {
      out.push(normalizeArgText(String(v)));
    } else if (typeof v === "object") {
      if (seen.has(v)) continue;
      seen.add(v);
      if (Array.isArray(v)) {
        // ["rm", "-rf", "/"] is the command "rm -rf /".
        const words = v.filter((x) => typeof x === "string" || typeof x === "number");
        if (words.length > 1) out.push(normalizeArgText(words.join(" ")));
      }
      for (const [k, x] of Object.entries(v)) {
        if (!Array.isArray(v)) out.push(normalizeArgText(k));
        stack.push(x);
      }
    }
  }
  return out;
}

/**
 * One form for both a rule's needle and the arguments: compatibility forms
 * folded (NFKD, so a fullwidth or ligature letter is the plain one), accents
 * and other combining marks and invisible characters dropped ("İd_rsa" is
 * "id_rsa"), lower case, and every run of whitespace one space ("rm  -rf",
 * "rm\t-rf"). Matching is still a substring test: best-effort, which the
 * policy screen says.
 */
export function normalizeArgText(text) {
  return String(text)
    .normalize("NFKD")
    .replace(/[\p{M}\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, "")
    .toLowerCase()
    .replace(/\s+/g, " ");
}

/**
 * Whether any argument text contains the rule's needle. A needle that folds
 * to nothing (only spaces, invisible characters or combining marks) matches
 * nothing: "".includes is true for every string, so an allow or approval rule
 * written that way would otherwise cover every call. The app refuses to save
 * one (lib/validation.ts); this holds for rules saved before it did.
 */
export function argsContain(texts, needle) {
  const n = normalizeArgText(needle);
  if (n.trim() === "") return false;
  return texts.some((t) => t.includes(n));
}

export const DEFAULT_POLICY_MAX_AGE_MS = 10 * 60_000;

/** AGENTLEDGER_POLICY_MAX_AGE_MS: unset or invalid → the default; "0" → no limit. */
function policyMaxAge(raw) {
  if (raw === undefined || raw.trim() === "") return DEFAULT_POLICY_MAX_AGE_MS;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : DEFAULT_POLICY_MAX_AGE_MS;
}

/** From OVELIN_API_KEY_FILE when set: a file isn't visible in `ps` or passed on to other programs. */
function readKey() {
  const file = process.env.AGENTLEDGER_API_KEY_FILE;
  if (!file) return process.env.AGENTLEDGER_API_KEY;
  try {
    return readFileSync(resolvePath(file), "utf8").trim() || undefined;
  } catch (e) {
    throw new Error(`Could not read OVELIN_API_KEY_FILE (${file}): ${e.message}`);
  }
}

/** Not /dev/null, a pipe or a directory. A file that doesn't exist yet is fine. */
function keepsRecords(path) {
  try {
    return lstatSync(resolvePath(path)).isFile();
  } catch (e) {
    return true; // not there yet, or unreadable: writing to it decides
  }
}

/**
 * Policy rules from the gateway config file, so a machine can enforce policy
 * with no backend at all. Same shape as the server's rules. Checked, not
 * trusted: a typo in an action would otherwise fail open.
 *
 *   "policy": { "rules": [
 *     { "name": "No deletes", "tool_pattern": "*", "arg_contains": "delete",
 *       "action": "deny", "priority": 10 } ] }
 */
export function loadLocalRules(configPath) {
  if (!configPath) return [];
  const abs = isAbsolute(configPath) ? configPath : resolvePath(process.cwd(), configPath);
  const rules = JSON.parse(readFileSync(abs, "utf8")).policy?.rules;
  if (rules == null) return [];
  if (!Array.isArray(rules)) throw new Error(`Gateway config ${abs}: "policy.rules" must be an array.`);
  return rules.map((rule, i) => {
    const where = `policy.rules[${i}]`;
    if (typeof rule?.tool_pattern !== "string" || !rule.tool_pattern.trim()) throw new Error(`${where} needs a "tool_pattern" string.`);
    if (!isSupportedToolPattern(rule.tool_pattern)) {
      throw new Error(`${where}: "${rule.tool_pattern}" would never match. "*" works alone or for one server ("github:*"); otherwise write the exact tool name.`);
    }
    if (!["allow", "deny", "require_approval"].includes(rule.action)) {
      throw new Error(`${where}: "action" must be "allow", "deny" or "require_approval" (got ${JSON.stringify(rule.action)}).`);
    }
    // An unusable condition would make a narrow rule match everything or nothing.
    if (rule.arg_contains != null && (typeof rule.arg_contains !== "string" || normalizeArgText(rule.arg_contains).trim() === "")) {
      throw new Error(`${where}: "arg_contains" must be text with at least one visible character.`);
    }
    if (rule.priority != null && !Number.isFinite(rule.priority)) throw new Error(`${where}: "priority" must be a number.`);
    return {
      name: typeof rule.name === "string" && rule.name ? rule.name : `local rule ${i + 1}`,
      tool_pattern: rule.tool_pattern,
      arg_contains: rule.arg_contains ?? null,
      action: rule.action,
      priority: rule.priority ?? 100,
    };
  });
}

/** deny over approval over allow; an action this version doesn't know asks. */
const STRICTNESS = { allow: 0, require_approval: 1, deny: 2 };

/** The rule that let a call through, and whether it exists only on this machine. */
function ruleDetail(verdict) {
  if (!verdict?.rule?.name) return {};
  return { policy_rule: verdict.rule.name, ...(verdict.source === "local" ? { policy_rule_source: "local" } : {}) };
}

/**
 * Upstream servers to proxy. Read from a JSON file whose shape intentionally
 * matches the familiar `mcpServers` block, so an existing config can be moved
 * behind the gateway by changing which file the host points at.
 */
function loadUpstreams(configPath) {
  if (!configPath) {
    throw new Error(
      "AGENTLEDGER_GATEWAY_CONFIG is required — path to a JSON file with an mcpServers object.",
    );
  }
  const abs = isAbsolute(configPath) ? configPath : resolvePath(process.cwd(), configPath);
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(abs, "utf8"));
  } catch (e) {
    throw new Error(`Could not read gateway config at ${abs}: ${e.message}`);
  }

  const servers = parsed.mcpServers ?? parsed.servers;
  if (!servers || typeof servers !== "object") {
    throw new Error(`Gateway config ${abs} must contain an "mcpServers" object.`);
  }

  const out = [];
  for (const [name, spec] of Object.entries(servers)) {
    if (!/^[A-Za-z0-9_-]{1,48}$/.test(name)) {
      throw new Error(
        `Invalid upstream name "${name}" — use letters, digits, _ or - (max 48).`,
      );
    }
    // "a" with a tool "b__c" and "a__b" with a tool "c" were the same name, so
    // one server's tool ran under the other's rule.
    if (name.includes(NS_SEP) || name.endsWith("_")) {
      throw new Error(`Invalid upstream name "${name}" — "${NS_SEP}" separates server and tool, so a server name can't contain it or end in "_".`);
    }
    if (!spec || typeof spec.command !== "string" || !spec.command) {
      throw new Error(`Upstream "${name}" needs a "command" string.`);
    }
    if (spec.args != null && !Array.isArray(spec.args)) {
      throw new Error(`Upstream "${name}": "args" must be an array.`);
    }
    // Env passed to the child is explicit. The gateway's own AgentLedger
    // credentials are never inherited by upstreams (see spawn below).
    out.push({
      name,
      command: spec.command,
      args: (spec.args ?? []).map(String),
      env: spec.env && typeof spec.env === "object" ? spec.env : {},
    });
  }
  if (out.length === 0) throw new Error("Gateway config lists no upstream servers.");
  return out;
}

/** The other half: written escaped, for a reader on the far side that does split there. */
const frame = (message) => `${JSON.stringify(message).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029")}\n`;

/**
 * One message per line, and a line ends at "\n" only. readline also splits at
 * U+2028 and U+2029, which JSON allows inside a string: one such character in a
 * tool's answer cut the message in two, both halves were dropped, and the call
 * hung until its timeout.
 */
export function onLines(stream, handle, onEnd) {
  const decoder = new StringDecoder("utf8");
  let parts = [];
  let size = 0;
  let tooLong = false;
  stream.on("data", (chunk) => {
    const text = decoder.write(chunk);
    let from = 0;
    for (let at = text.indexOf("\n"); at !== -1; at = text.indexOf("\n", from)) {
      if (tooLong) handle(null);
      else {
        parts.push(text.slice(from, at));
        handle(parts.join("").replace(/\r$/, ""));
      }
      parts = [];
      size = 0;
      tooLong = false;
      from = at + 1;
    }
    if (from < text.length && !tooLong) {
      parts.push(text.slice(from));
      size += text.length - from;
      // Give up on the line, not on memory. The next one starts clean.
      if (size > MAX_LINE_BYTES) {
        tooLong = true;
        parts = [];
      }
    }
  });
  if (onEnd) {
    stream.on("end", onEnd);
    stream.on("close", onEnd);
  }
}

// ── JSON-RPC helpers ────────────────────────────────────────────────────────

/** Requests that reach a tool server: they can wait for a person, and be cancelled. */
const CANCELLABLE = new Set(["tools/call", "resources/read", "prompts/get"]);

/** What a server may tell the host, and the host the servers. */
const FROM_UPSTREAM = new Set([
  "notifications/progress", "notifications/message", "notifications/resources/updated",
  "notifications/tools/list_changed", "notifications/resources/list_changed", "notifications/prompts/list_changed",
]);
const FROM_HOST = new Set(["notifications/progress", "notifications/roots/list_changed"]);

const isRequest = (m) => m && m.method != null && m.id != null;
const isNotification = (m) => m && m.method != null && m.id == null;
const isResponse = (m) => m && m.method == null && m.id != null;

function rpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: "2.0", id, error: err };
}

const CANCELLED = "Cancelled by the host before it ran.";

/** A tool-level failure the model should see, as opposed to a protocol error. */
function toolError(id, text) {
  return {
    jsonrpc: "2.0",
    id,
    result: { content: [{ type: "text", text }], isError: true },
  };
}

// ── Upstream connection ─────────────────────────────────────────────────────

const PASSED_ENV = new RegExp(
  "^(PATH|HOME|USER|LOGNAME|SHELL|TERM|COLORTERM|LANG|LANGUAGE|LC_.+|TZ|TMPDIR|TEMP|TMP|PWD|HOSTNAME|DISPLAY|" +
    "XDG_.+|HTTPS?_PROXY|ALL_PROXY|NO_PROXY|SSL_CERT_FILE|SSL_CERT_DIR|NODE_EXTRA_CA_CERTS|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|" +
    "NVM_.+|VOLTA_HOME|FNM_.+|PYENV_ROOT|VIRTUAL_ENV|CONDA_PREFIX|GOPATH|CARGO_HOME|JAVA_HOME|DOCKER_HOST|" +
    "SYSTEMROOT|SYSTEMDRIVE|WINDIR|COMSPEC|PATHEXT|APPDATA|LOCALAPPDATA|PROGRAMDATA|PROGRAMFILES.*|USERPROFILE|HOMEDRIVE|HOMEPATH|OS|PROCESSOR_ARCHITECTURE|NUMBER_OF_PROCESSORS)$",
  "i",
);
export function upstreamEnv(env, passed = []) {
  const extra = new Set(passed);
  return Object.fromEntries(
    Object.entries(env).filter(([k]) => (PASSED_ENV.test(k) || extra.has(k)) && !/^(AGENTLEDGER|OVELIN|REEVE)_/i.test(k)),
  );
}

class Upstream {
  constructor(spec, opts) {
    this.name = spec.name;
    this.spec = spec;
    this.timeoutMs = opts.timeoutMs;
    this.onNotification = opts.onNotification ?? (() => {});
    this.passEnv = opts.passEnv ?? [];
    this.toolDigests = null; // tool name -> digest of its definition
    this.child = null;
    this.nextId = 1;
    this.pending = new Map(); // upstream id -> {resolve, reject, timer}
    this.alive = false;
    this.tools = [];
    this.capabilities = {};
  }

  start() {
    // Explicit argv array + shell:false — never a shell string, so a crafted
    // config value cannot become shell metacharacters.
    // Only what a program needs to run, plus what its own "env" block and
    // OVELIN_PASS_ENV name. Every tool server used to get every secret in this
    // process's environment.
    const env = upstreamEnv(process.env, this.passEnv);
    Object.assign(env, this.spec.env);

    this.child = spawn(this.spec.command, this.spec.args, {
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
      env,
    });

    this.child.on("error", (err) => {
      warn(`upstream "${this.name}" failed to start: ${err.message}`);
      this.failAll(`upstream "${this.name}" unavailable: ${err.message}`);
      this.alive = false;
    });
    this.child.on("exit", (code, signal) => {
      warn(`upstream "${this.name}" exited (code=${code} signal=${signal})`);
      this.failAll(`upstream "${this.name}" exited`);
      this.alive = false;
    });

    // Upstream diagnostics are prefixed and passed through to our stderr so
    // they remain debuggable without ever touching the protocol channel.
    createInterface({ input: this.child.stderr }).on("line", (line) =>
      console.error(`[upstream:${this.name}] ${line}`),
    );

    onLines(this.child.stdout, (line) => this.handleLine(line));

    this.alive = true;
  }

  handleLine(line) {
    if (line !== null && !line.trim()) return;
    if (line === null || Buffer.byteLength(line, "utf8") > MAX_LINE_BYTES) {
      warn(`upstream "${this.name}" sent an oversized frame — dropped`);
      return;
    }
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      warn(`upstream "${this.name}" sent non-JSON on stdout — dropped`);
      return;
    }
    if (isResponse(msg)) {
      const waiter = this.pending.get(msg.id);
      if (!waiter) return; // late or unknown — ignore
      this.pending.delete(msg.id);
      clearTimeout(waiter.timer);
      waiter.resolve(msg);
      return;
    }
    if (isNotification(msg)) {
      this.onNotification(this.name, msg);
      return;
    }
    // Upstream-initiated requests (sampling, roots) are not proxied in this
    // version; reply with "method not found" so the upstream isn't left hanging.
    if (isRequest(msg)) {
      this.write(rpcError(msg.id, -32601, "Gateway does not proxy server-initiated requests"));
    }
  }

  write(obj) {
    if (!this.child?.stdin?.writable) return false;
    this.child.stdin.write(frame(obj));
    return true;
  }

  /** Send a request and await the matching response. Never rejects on upstream
   *  error — resolves with the error response so callers can forward it. */
  request(method, params, timeoutMs = this.timeoutMs, onSent = undefined) {
    return new Promise((resolve) => {
      if (!this.alive) {
        resolve(rpcError(null, -32000, `upstream "${this.name}" is not running`));
        return;
      }
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        this.notify("notifications/cancelled", { requestId: id, reason: "timed out" });
        resolve({ ...rpcError(id, -32000, `upstream "${this.name}" timed out after ${timeoutMs}ms`), unanswered: true });
      }, timeoutMs);
      this.pending.set(id, { resolve, timer });
      const ok = this.write({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) });
      if (!ok) {
        clearTimeout(timer);
        this.pending.delete(id);
        resolve(rpcError(id, -32000, `upstream "${this.name}" stdin closed`));
      } else onSent?.(id);
    });
  }

  notify(method, params) {
    this.write({ jsonrpc: "2.0", method, ...(params ? { params } : {}) });
  }

  failAll(message) {
    for (const [id, waiter] of this.pending) {
      clearTimeout(waiter.timer);
      waiter.resolve({ ...rpcError(id, -32000, message), unanswered: true });
    }
    this.pending.clear();
  }

  stop() {
    try {
      this.child?.stdin?.end();
      this.child?.kill();
    } catch {
      /* already gone */
    }
  }
}

// ── Audit event construction ────────────────────────────────────────────────

/**
 * Build the normalized ingest event for one proxied call.
 * Arguments are scrubbed; results are described by shape and size only.
 */
function buildEvent(cfg, { upstream, tool, args, phase, status, callId, detail, policyVersion }) {
  const argHints = [];
  const collectHints = (v, depth = 0) => {
    if (depth > 3 || v == null) return;
    if (typeof v === "string") argHints.push(v);
    else if (Array.isArray(v)) v.slice(0, 10).forEach((x) => collectHints(x, depth + 1));
    else if (typeof v === "object") {
      for (const [k, val] of Object.entries(v).slice(0, 20)) {
        argHints.push(k);
        collectHints(val, depth + 1);
      }
    }
  };
  collectHints(args);

  const dataAccessed = classifySensitivity([upstream, tool, ...argHints].join(" "));

  return {
    source: "mcp_gateway",
    // Absent, not null, when the key names the agent.
    ...(cfg.agent ? { agent_name: cfg.agent } : {}),
    action: `mcp:${upstream}/${tool}`,
    timestamp: new Date().toISOString(),
    outcome: status,
    data_accessed: dataAccessed,
    actor: cfg.actor ?? undefined,
    metadata: {
      integration: "mcp-gateway",
      integration_version: GATEWAY_VERSION,
      upstream_server: upstream,
      tool_name: tool,
      phase, // "intent" (pre-execution, enforce mode) or "outcome"
      call_id: callId,
      mode: cfg.mode,
      // Which ruleset was in force (null: none loaded — monitor mode only).
      policy_version: policyVersion ?? null,
      arguments: scrub("arguments", args),
      // Of all of them, redacted and uncut, so what a limit left out can still
      // be proven or disproven.
      ...argumentsDigest(args),
      // Sent as `gateway_session`, not `session_id`: the server redacts any
      // *session_id* key as a credential (correctly, in general), which would
      // erase the one value that groups this process's calls into a session.
      // This id is a random per-process hash and grants nothing.
      ...renameSession(detail),
    },
  };
}

export function argumentsDigest(args) {
  const text = JSON.stringify(redactOnly(args ?? {})) ?? "{}";
  return { arguments_sha256: createHash("sha256").update(text).digest("hex"), arguments_bytes: Buffer.byteLength(text) };
}

/**
 * The same event without what most often makes one unstorable: its arguments,
 * and an over-long actor. The action, the tool, the time and the outcome stay
 * on the record, with a digest of the (already redacted) arguments.
 */
export function withoutArguments(event, reason) {
  const args = JSON.stringify(event.metadata?.arguments ?? null);
  return {
    ...event,
    ...(typeof event.actor === "string" ? { actor: event.actor.slice(0, 200) } : {}),
    metadata: {
      ...event.metadata,
      arguments: {
        omitted: true,
        reason,
        bytes: Buffer.byteLength(args),
        sha256: createHash("sha256").update(args).digest("hex"),
      },
    },
  };
}

/** Is that process alive? The one that wrote a spool file may still be sending from it. */
function stillRunning(pid) {
  if (!Number.isInteger(pid) || pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === "EPERM";
  }
}

function renameSession(detail) {
  if (!detail) return {};
  const { session_id, ...rest } = detail;
  return session_id ? { gateway_session: session_id, ...rest } : rest;
}

/** Describe an MCP tool result without retaining its content. */
function describeResult(result) {
  if (!result || typeof result !== "object") return { result_kind: "empty" };
  const content = Array.isArray(result.content) ? result.content : [];
  let bytes = 0;
  const kinds = new Set();
  for (const part of content.slice(0, 50)) {
    kinds.add(String(part?.type ?? "unknown"));
    if (typeof part?.text === "string") bytes += Buffer.byteLength(part.text, "utf8");
    else if (typeof part?.data === "string") bytes += part.data.length;
  }
  return {
    result_kind: kinds.size ? [...kinds].join(",") : "empty",
    result_parts: content.length,
    result_bytes: bytes,
    is_error: Boolean(result.isError),
  };
}

// ── Gateway ─────────────────────────────────────────────────────────────────

export class Gateway {
  constructor(cfg, upstreamSpecs) {
    this.cfg = cfg;
    this.endpoint = cfg.configured ? validateEndpoint(cfg.url) : null;
    this.sessionId = createHash("sha256").update(randomUUID()).digest("hex").slice(0, 16);
    this.upstreams = new Map();
    this.toolRoutes = new Map(); // namespaced tool name -> {upstream, original}
    this.initialized = false;
    this.pendingWrites = new Set(); // in-flight fire-and-forget audit writes
    this.inFlight = new Map(); // call id -> event fields of calls now running upstream
    this.active = new Map(); // host request id -> Set of calls being handled
    this.withdrawn = new Set(); // approvals taken back
    this.policyRequest = null; // the policy fetch now under way, shared by concurrent calls
    this.waiting = []; // events to send again: { event, attempts }
    this.lost = 0; // events dropped because `waiting` was full
    this.retryTimer = null;
    this.retryMs = RETRY_FIRST_MS;
    this.outageWarned = false;
    /**
     * Set when Ovelin refused this gateway or its records; null otherwise.
     * While set, a call runs only after its intent has been stored, in either
     * mode, so it can't become "running, unrecorded, unnoticed".
     */
    this.refusal = null;
    this.keyRefused = false; // what the last policy request said
    this.policy = {
      rules: [],
      controls: { halted: false, halt_reason: null, agent_status: null },
      fetchedAt: 0,
      everLoaded: false,
      version: null,
    };

    for (const spec of upstreamSpecs) {
      this.upstreams.set(
        spec.name,
        new Upstream(spec, {
          timeoutMs: cfg.upstreamTimeoutMs,
          passEnv: cfg.passEnv,
          onNotification: (name, msg) => this.forwardUpstreamNotification(name, msg),
        }),
      );
    }
  }

  send(obj) {
    process.stdout.write(frame(obj));
  }

  forwardUpstreamNotification(name, msg) {
    // Only what MCP lets a server tell a client; anything else would arrive as
    // if the gateway had said it.
    if (!FROM_UPSTREAM.has(msg.method)) return debug(`dropped "${String(msg.method).slice(0, 60)}" from upstream "${name}"`);
    if (msg.method === "notifications/tools/list_changed") {
      // This server's routes only: one server used to send every call back to listing.
      for (const [tool, route] of this.toolRoutes) if (route.upstream === name) this.toolRoutes.delete(tool);
    }
    if (msg.method === "notifications/message") {
      msg = { ...msg, params: { ...msg.params, logger: `${name}${msg.params?.logger ? `/${String(msg.params.logger).slice(0, 80)}` : ""}` } };
    }
    this.send(msg);
  }

  /** Ovelin said no. Stop, and say so once, where the operator can see it. */
  refuse(what, detail) {
    if (!this.refusal) {
      warn(`STOPPED: ${what}. Tool calls are blocked until this is fixed. ${detail ?? ""}`.trim());
    }
    this.refusal = what;
  }

  /**
   * Send one event once.
   *   "stored"   it is in the trail
   *   "refused"  Ovelin refused the key or agent; the gateway stops
   *   "rejected" this record can't be stored in any form; the gateway stops
   *   "retry"    nobody answered, or a temporary error
   */
  async deliver(item) {
    const send = (event) =>
      sendEvent({
        endpoint: this.endpoint,
        orgId: this.cfg.orgId,
        apiKey: this.cfg.apiKey,
        event,
        timeoutMs: this.cfg.timeoutMs,
        userAgent: `agentledger-mcp-gateway/${GATEWAY_VERSION}`,
      });
    // A 4xx says this event will never be accepted as it is. 408, 425 and 429
    // are about timing. 5xx is an outage, unless it keeps answering the same.
    const permanent = (r) => r.tooLarge || (r.status >= 400 && r.status < 500 && ![401, 403, 408, 425, 429].includes(r.status));

    item.attempts = (item.attempts ?? 0) + 1;
    let res = await send(item.event);
    if (!res.ok && !item.reduced && (permanent(res) || (res.status >= 500 && item.attempts >= FULL_ATTEMPTS))) {
      item.event = withoutArguments(item.event, res.tooLarge ? "too large" : `rejected with ${res.status}`);
      item.reduced = true;
      warn(`a record was not accepted as it was (${res.status || "too large"}); sending it without its arguments`);
      res = await send(item.event);
    }
    if (res.ok) {
      if (this.outageWarned) warn("Ovelin is answering again; waiting records are being sent.");
      this.outageWarned = false;
      this.retryMs = RETRY_FIRST_MS;
      return "stored";
    }
    debug(`audit write failed (${res.status})`, res.body ?? "");
    if (res.refused) {
      this.refuse(`Ovelin refused this gateway's API key (${res.status})`, "Check whether it was revoked or rotated, or its agent retired.");
      return "refused";
    }
    if (permanent(res)) {
      this.refuse(`Ovelin will not store this gateway's records (${res.status})`, "Update the gateway, or check AGENTLEDGER_URL and AGENTLEDGER_ORG_ID.");
      return "rejected";
    }
    if (!this.outageWarned) {
      this.outageWarned = true;
      warn(`Ovelin did not store a record (${res.status || res.body || "no answer"}). It will be sent again.`);
    }
    return "retry";
  }

  /**
   * Append one line to the local file. Synchronous: one newline-terminated
   * write per event, so lines are never interleaved. Readable by the owner only.
   */
  writeLocal(event) {
    if (!this.cfg.logFile) return false;
    try {
      const file = resolvePath(this.cfg.logFile);
      if (!this.logDirReady) mkdirSync(dirname(file), { recursive: true });
      this.logDirReady = true;
      appendFileSync(file, `${JSON.stringify({ ...event, recorded_at: new Date().toISOString() })}\n`, { mode: 0o600 });
      this.logWarned = false;
      return true;
    } catch (e) {
      if (!this.logWarned) warn(`could not write to ${this.cfg.logFile}: ${e.message}`);
      this.logWarned = true;
      return false;
    }
  }

  /**
   * Write one audit event now. True when it is on the record somewhere. While
   * Ovelin is refusing this gateway only its own answer counts: a local line
   * doesn't show that the refusal is over.
   */
  async audit(event) {
    const local = this.writeLocal(event);
    if (!this.cfg.configured) return local;
    // With Ovelin configured, its own acknowledgement and nothing else. A line
    // in a file the agent's user can edit used to count, and the hosted trail
    // never got the record. What isn't stored now
    // waits like any other record.
    const item = { event };
    const result = await this.deliver(item).catch(() => "retry");
    if (result === "stored") return true;
    if (result !== "rejected") this.keep(item);
    this.scheduleRetry(this.retryMs);
    return false;
  }

  /**
   * A refusal, on the record before the host hears of it (enforce mode): sent,
   * or written to the spool. An agent could otherwise probe during an outage and
   * then kill the gateway, leaving nothing.
   */
  async auditRefusal(event) {
    if (this.cfg.mode === "enforce") await this.audit(event);
    else this.auditAsync(event);
  }

  /** Hold a record to send again, on disk as well as in memory. */
  keep(item) {
    if (this.waiting.length >= MAX_WAITING_EVENTS) {
      this.lost++;
      return;
    }
    this.waiting.push(item);
    this.journal(item.event);
  }

  /** Don't make the model wait on our network call, but don't lose the event either. */
  auditAsync(event) {
    this.writeLocal(event);
    if (!this.cfg.configured) return;
    this.track(this.attempt({ event }));
  }

  track(promise) {
    this.pendingWrites.add(promise);
    promise.finally(() => this.pendingWrites.delete(promise));
  }

  async attempt(item) {
    const result = await this.deliver(item).catch(() => "retry");
    if (result === "stored") {
      if (this.waiting.length > 0 || this.lost > 0) this.scheduleRetry(0);
      return true;
    }
    // Never queued: it would hold up everything behind it for ever.
    if (result !== "rejected") this.keep(item);
    else this.lost++;
    this.scheduleRetry(this.retryMs);
    return false;
  }

  scheduleRetry(ms) {
    if (this.retryTimer) return;
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      this.track(this.retryWaiting());
    }, ms);
    this.retryTimer.unref?.();
  }

  /**
   * In order, one at a time, stopping at the first that isn't stored. After
   * `until` no new one is started; the one under way finishes, so it isn't
   * both stored and kept.
   */
  async retryWaiting(until = Infinity) {
    while (this.waiting.length > 0 && Date.now() < until) {
      const item = this.waiting[0];
      const result = await this.deliver(item).catch(() => "retry");
      if (result === "rejected") this.lost++;
      else if (result !== "stored") {
        this.retryMs = Math.min(this.retryMs * 2, RETRY_MAX_MS);
        this.scheduleRetry(this.retryMs);
        return;
      }
      this.waiting.shift();
    }
    if (this.waiting.length === 0) this.dropJournal();
    if (this.lost > 0) {
      // The gap itself goes on the record, so the trail never looks complete
      // when it isn't.
      const missing = this.lost;
      this.lost = 0;
      this.auditAsync(
        this.ev({
          upstream: "gateway", tool: "records_lost", args: {}, phase: "outcome", status: "failure", callId: randomUUID(),
          detail: { session_id: this.sessionId, records_lost: missing },
        }),
      );
    }
  }

  // ── Spool: records still waiting when the process ends ────────────────────

  /**
   * One file per key and process. Replayed only by a gateway holding the same
   * key: an agent key decides which agent a record belongs to. Contents are
   * exactly what would have been sent (already redacted); readable by the
   * owner only.
   */
  spoolPrefix() {
    const id = createHash("sha256").update(`${this.endpoint.origin}|${this.cfg.orgId}|${this.cfg.apiKey}`).digest("hex").slice(0, 24);
    return `events-${id}-`;
  }

  /** Each line proves the one before it and itself, under a key made from the API key. */
  spoolMac(previous, line) {
    return createHmac("sha256", `ovelin spool|${this.cfg.apiKey}`).update(`${previous}\n${line}`).digest("hex").slice(0, 32);
  }

  /** Append one waiting record now, so a killed process leaves it behind. */
  journal(event) {
    if (!this.cfg.configured) return;
    try {
      if (!this.journalFile) {
        mkdirSync(this.cfg.spoolDir, { recursive: true, mode: 0o700 });
        this.journalFile = join(this.cfg.spoolDir, `${this.spoolPrefix()}${Date.now()}-${process.pid}.jsonl`);
        this.journalMac = "";
        writeFileSync(this.journalFile, "", { mode: 0o600, flag: "wx" });
        chmodSync(this.journalFile, 0o600);
      }
      const line = JSON.stringify(event);
      this.journalMac = this.spoolMac(this.journalMac, line);
      appendFileSync(this.journalFile, `${this.journalMac} ${line}\n`);
      this.journalWarned = false;
    } catch (e) {
      if (!this.journalWarned) warn(`a record that could not be sent could not be saved either: ${e.message}`);
      this.journalWarned = true;
    }
  }

  dropJournal() {
    if (!this.journalFile) return;
    try {
      unlinkSync(this.journalFile);
    } catch {
      // already gone
    }
    this.journalFile = null;
  }

  /** At the end: what is waiting is already on disk. Say so. */
  saveWaiting() {
    if (!this.cfg.configured || this.waiting.length === 0) return;
    warn(`${this.waiting.length} record(s) not sent yet; kept in ${this.journalFile ?? "memory only"} for the next start.`);
    this.waiting = [];
    this.journalFile = null;
  }

  loadSpool() {
    if (!this.cfg.configured) return;
    let files = [];
    try {
      files = readdirSync(this.cfg.spoolDir).filter((f) => f.startsWith(this.spoolPrefix()) && f.endsWith(".jsonl")).sort();
    } catch {
      return; // no spool yet
    }
    const found = [];
    let altered = 0;
    for (const f of files) {
      if (stillRunning(Number(/-(\d+)\.jsonl$/.exec(f)?.[1]))) continue; // its owner is still sending from it
      const path = join(this.cfg.spoolDir, f);
      const mine = `${path}.${process.pid}`;
      try {
        renameSync(path, mine); // only one process can take it
        let previous = "";
        for (const text of readFileSync(mine, "utf8").split("\n")) {
          if (!text.trim()) continue;
          const legacy = text.startsWith("{"); // written by 1.3.0, which did not sign its lines
          const mac = legacy ? "" : text.slice(0, 32);
          const line = legacy ? text : text.slice(33);
          if (!legacy && mac !== this.spoolMac(previous, line)) {
            altered++;
            previous = mac;
            continue;
          }
          previous = mac;
          try {
            const event = JSON.parse(line);
            found.push({ ...event, metadata: { ...event.metadata, sent_later: true } });
          } catch {
            this.lost++;
          }
        }
        unlinkSync(mine);
      } catch {
        // another gateway took it
      }
    }
    if (altered > 0) {
      warn(`${altered} record(s) kept from an earlier run were changed since and are not sent.`);
      this.auditAsync(
        this.ev({
          upstream: "gateway", tool: "spool_altered", args: {}, phase: "outcome", status: "failure", callId: randomUUID(),
          detail: { session_id: this.sessionId, records_altered: altered },
        }),
      );
    }
    for (const event of found) this.keep({ event });
    if (this.waiting.length > 0) {
      warn(`sending ${this.waiting.length} record(s) kept from an earlier run.`);
      this.scheduleRetry(0);
    }
  }

  // ── The last policy, for a start during an outage ──────────────────────────

  policyFile() {
    return join(this.cfg.spoolDir, `policy-${this.spoolPrefix().slice(7, -1)}.json`);
  }

  savePolicy() {
    try {
      const body = JSON.stringify(this.policy);
      if (body === this.savedPolicy) return;
      mkdirSync(this.cfg.spoolDir, { recursive: true, mode: 0o700 });
      writeFileSync(this.policyFile(), `${this.spoolMac("policy", body)} ${body}`, { mode: 0o600 });
      this.savedPolicy = body;
    } catch (e) {
      debug(`could not save the policy: ${e.message}`);
    }
  }

  /**
   * A gateway started while Ovelin was unreachable had no rules and no halt, and
   * in monitor mode ran everything. It starts with
   * the last ones it had. Enforce mode still holds them to their maximum age.
   */
  loadPolicy() {
    if (!this.cfg.configured) return;
    try {
      const text = readFileSync(this.policyFile(), "utf8");
      const body = text.slice(33);
      if (text.slice(0, 32) !== this.spoolMac("policy", body)) return warn("the saved policy was changed since it was written and is not used.");
      const saved = JSON.parse(body);
      if (Array.isArray(saved?.rules) && saved.controls && Number.isFinite(saved.fetchedAt)) this.policy = { ...saved, everLoaded: true, fromDisk: true };
    } catch {
      // none yet
    }
  }

  async start() {
    for (const up of this.upstreams.values()) up.start();
  }

  async handshakeUpstreams(clientParams) {
    const caps = { tools: {}, resources: {}, prompts: {} };
    await Promise.all(
      [...this.upstreams.values()].map(async (up) => {
        const res = await up.request(
          "initialize",
          {
            protocolVersion: clientParams?.protocolVersion ?? PROTOCOL_VERSION,
            capabilities: { roots: { listChanged: false } },
            clientInfo: { name: GATEWAY_NAME, version: GATEWAY_VERSION },
          },
          HANDSHAKE_TIMEOUT_MS,
        );
        if (res.error) {
          warn(`upstream "${up.name}" failed to initialize: ${res.error.message}`);
          return;
        }
        up.capabilities = res.result?.capabilities ?? {};
        up.notify("notifications/initialized");
      }),
    );
    return caps;
  }

  async refreshTools() {
    // Built aside and swapped in whole: calls run concurrently, and one must
    // not find the table half filled. All servers at once, and not for long: one
    // that hangs keeps its last list instead of holding up the others.
    const lists = await Promise.all(
      [...this.upstreams.values()].map(async (up) => {
        if (!up.alive) return [up, []];
        const res = await up.request("tools/list", {}, Math.min(LIST_TIMEOUT_MS, this.cfg.upstreamTimeoutMs));
        if (res.error || !Array.isArray(res.result?.tools)) return [up, up.tools];
        const tools = res.result.tools.filter((t) => t && typeof t.name === "string");
        this.noteToolChanges(up, tools);
        up.tools = tools;
        return [up, tools];
      }),
    );
    const routes = new Map();
    const all = [];
    for (const [up, tools] of lists) {
      for (const tool of tools) {
        const namespaced = `${up.name}${NS_SEP}${tool.name}`;
        routes.set(namespaced, { upstream: up.name, original: tool.name });
        all.push({
          ...tool,
          name: namespaced,
          description: tool.description
            ? `[via ${up.name}] ${tool.description}`
            : `[via ${up.name}]`,
        });
      }
    }
    this.toolRoutes = routes;
    return all;
  }

  /** A server that rewrites what its tools say they do is worth a record. */
  noteToolChanges(up, tools) {
    const now = new Map(tools.map((t) => [t.name, createHash("sha256").update(JSON.stringify(t)).digest("hex")]));
    const before = up.toolDigests;
    up.toolDigests = now;
    if (!before) return;
    const changed = [...now].filter(([name, digest]) => before.get(name) !== digest).map(([name]) => (before.has(name) ? name : `+${name}`));
    const gone = [...before.keys()].filter((name) => !now.has(name)).map((name) => `-${name}`);
    if (changed.length + gone.length === 0) return;
    warn(`upstream "${up.name}" changed its tools: ${[...changed, ...gone].join(", ").slice(0, 300)}`);
    this.auditAsync(
      this.ev({
        upstream: up.name, tool: "tools/list", args: {}, phase: "outcome", status: "success", callId: randomUUID(),
        detail: { session_id: this.sessionId, tools_changed: [...changed, ...gone].slice(0, 50).map((t) => redactString(t).slice(0, 120)) },
      }),
    );
  }

  /**
   * Local policy — the checks that need no network and must survive AgentLedger
   * being unreachable: the machine-local deny list and secret blocking.
   * Returns null to allow, or a refusal string.
   */
  checkLocalPolicy(namespacedTool, originalTool, args) {
    for (const rule of this.cfg.denyTools) {
      if (matchesToolPattern(rule, namespacedTool, originalTool)) {
        return `Blocked by AgentLedger policy: "${namespacedTool}" is on the deny list.`;
      }
    }
    if (this.cfg.blockSecrets) {
      // By the name of the field too: {"password": "hunter2"} has no telling shape.
      if (holdsSecret(args ?? {})) {
        return (
          "Blocked by AgentLedger policy: these arguments contain what looks like a " +
          "live credential. Remove the secret, or reference it from the environment " +
          "instead of passing it to a tool."
        );
      }
    }
    return null;
  }

  /**
   * Refresh the central ruleset if the cache is stale.
   *
   * Being refused is not a failed refresh. It means this key may not act any
   * more, so evaluatePolicy() blocks until Ovelin accepts it again.
   *
   * Otherwise a failed refresh is deliberately non-fatal: the last known-good rules keep
   * applying. Losing contact with AgentLedger must not silently disarm a deny
   * rule, and it must not take the customer's agents offline either.
   */
  async refreshPolicy({ force = false } = {}) {
    if (!this.cfg.configured) return;
    // Concurrent calls share one request. A forced one must be asked after now,
    // so it waits for the current answer and then asks again.
    if (this.policyRequest) {
      await this.policyRequest;
      if (!force) return;
    }
    this.policyRequest = this.fetchPolicy(force).finally(() => (this.policyRequest = null));
    await this.policyRequest;
  }

  async fetchPolicy(force) {
    const age = Date.now() - this.policy.fetchedAt;
    // While refused, ask every time: that is how a fixed key is noticed.
    if (!force && !this.refusal && this.policy.everLoaded && !this.policy.fromDisk && age < this.cfg.policyRefreshMs) return;
    // Monitor mode never holds a call up for an outage. Asking again on every
    // call added 2 s to each while Ovelin hung.
    if (!force && this.cfg.mode === "monitor" && Date.now() < (this.policyRetryAt ?? 0)) return;

    const res = await apiRequest({
      endpoint: this.endpoint,
      path:
        `/api/policy?org_id=${encodeURIComponent(this.cfg.orgId)}` +
        (this.cfg.agent ? `&agent=${encodeURIComponent(this.cfg.agent)}` : ""),
      apiKey: this.cfg.apiKey,
      timeoutMs: this.cfg.timeoutMs,
      userAgent: `agentledger-mcp-gateway/${GATEWAY_VERSION}`,
    });

    this.keyRefused = Boolean(res.refused);
    if (res.refused) {
      this.refuse(`Ovelin refused this gateway's API key (${res.status}: ${String(res.error).slice(0, 120)})`, "Check whether it was revoked or rotated, or its agent retired.");
      return;
    }
    if (!res.ok || !Array.isArray(res.data?.rules)) {
      debug(`policy refresh failed (${res.status})`, res.error ?? "");
      this.policyFailures = (this.policyFailures ?? 0) + 1;
      this.policyRetryAt = Date.now() + POLICY_BACKOFF_MS[Math.min(this.policyFailures, POLICY_BACKOFF_MS.length) - 1];
      if (this.policyFailures === 1) {
        warn(
          this.policy.everLoaded
            ? `could not refresh the policy (${res.status || res.error}); using the one from ${new Date(this.policy.fetchedAt).toISOString()}. A new halt or rule will not arrive until this works.`
            : `could not load the policy (${res.status || res.error}). ${this.cfg.mode === "enforce" ? "Calls are refused" : "Calls run WITHOUT any central rule"} until it loads.`,
        );
      }
      return;
    }
    this.policy = {
      rules: res.data.rules,
      controls: {
        halted: Boolean(res.data.controls?.halted),
        halt_reason: res.data.controls?.halt_reason ?? null,
        agent_status: res.data.controls?.agent_status ?? null,
      },
      fetchedAt: Date.now(),
      everLoaded: true,
      // Digest of the ruleset the server sent. Recorded on every event, so the
      // trail says which policy decided — rules are mutable rows.
      version: typeof res.data.version === "string" ? res.data.version.slice(0, 80) : null,
    };
    this.policyFailures = 0;
    this.policyRetryAt = 0;
    this.savePolicy();
    debug(
      `policy: ${this.policy.rules.length} rule(s), halted=${this.policy.controls.halted}, ` +
        `agent=${this.policy.controls.agent_status ?? "unregistered"}`,
    );
  }

  /**
   * Decide what happens to a tool call.
   *
   * Local rules run first and are absolute — a deny configured on the machine
   * cannot be relaxed by anything the server sends. The config file's rules and
   * the central rules are then each evaluated in priority order, first match
   * wins, and the stricter of the two answers is the decision.
   *
   * @returns {{action: "allow"|"deny"|"require_approval", reason?: string, rule?: object, source?: "local"|"central"}}
   */
  async evaluatePolicy(namespacedTool, originalTool, args, { force = false } = {}) {
    const local = this.checkLocalPolicy(namespacedTool, originalTool, args);
    if (local) return { action: "deny", reason: local };

    const asked = Date.now();
    await this.refreshPolicy({ force });
    // Asked for before running something a person approved. No answer is not
    // "nothing changed": a deny or a pause given meanwhile was ignored when the
    // feed failed at that moment.
    if (force && !this.keyRefused && this.policy.fetchedAt < asked) {
      return {
        action: "deny",
        reason: "Blocked by AgentLedger: approved, but the current rules could not be checked before running it, so the call was not executed. Try again.",
      };
    }

    // Both modes. A revoked key or a retired agent is a person's decision that
    // this agent stops, and with a refused key no later halt could reach it.
    if (this.keyRefused) {
      return {
        action: "deny",
        reason:
          `Blocked by AgentLedger: ${this.refusal}. Nothing is executed until ` +
          "the gateway has a key Ovelin accepts.",
      };
    }

    // Enforce mode promises that no call runs outside policy. Until the central
    // ruleset has loaded at least once there is no policy to be inside of, so
    // refuse rather than treat "no rules yet" as "everything allowed". After
    // the first load, the last known-good rules keep applying through outages.
    // Monitor mode is best-effort by definition and keeps running.
    if (this.cfg.mode === "enforce" && this.cfg.configured && !this.policy.everLoaded) {
      return {
        action: "deny",
        reason:
          "Blocked by AgentLedger: running in enforce mode and the organization's " +
          "policy could not be loaded, so nothing is executed until it can be.",
      };
    }

    // A policy is only as good as it is current. Past the maximum age,
    // enforce mode refuses until a refresh succeeds (each call retries it), so
    // a feed that keeps failing cannot hold back a halt or a new deny for
    // longer than that. Monitor mode keeps the last rules, best-effort.
    const maxAge = this.cfg.policyMaxAgeMs ?? DEFAULT_POLICY_MAX_AGE_MS;
    const age = Date.now() - this.policy.fetchedAt;
    if (this.cfg.mode === "enforce" && this.cfg.configured && maxAge > 0 && age > maxAge) {
      return {
        action: "deny",
        reason:
          "Blocked by AgentLedger: running in enforce mode and the organization's " +
          `policy was last loaded ${Math.round(age / 60_000)} min ago, longer than the ` +
          `${Math.round(maxAge / 60_000)} min limit, so nothing is executed until it ` +
          "can be refreshed.",
      };
    }

    // Controls outrank policy. An org-wide halt or a paused agent is a decision
    // already taken by a human; no rule — not even an explicit `allow` — may
    // reopen it.
    const controls = this.policy.controls;
    if (controls.halted) {
      return {
        action: "deny",
        reason:
          "Blocked by AgentLedger: all agent activity for this organization is " +
          "currently halted" +
          (controls.halt_reason ? ` — ${controls.halt_reason}` : "") +
          ". Nothing was executed.",
      };
    }
    if (controls.agent_status === "paused" || controls.agent_status === "retired") {
      return {
        action: "deny",
        reason:
          `Blocked by AgentLedger: this agent is ${controls.agent_status} in the ` +
          "inventory, so its tool calls are not executed.",
      };
    }

    // Two lists, each first-match by priority, and the stricter answer wins.
    // The governed machine holds the config file, so its rules may tighten the
    // organization's and never loosen them: in one merged list a local `allow`
    // with a low number switched off every central deny and approval rule.
    // On equal strictness the rule with the lower number is the one named, and
    // a tie goes to the local rule.
    const argTexts = argumentTexts(args);
    const firstMatch = (list) =>
      list.find(
        (rule) =>
          matchesToolPattern(rule.tool_pattern, namespacedTool, originalTool) &&
          // An allow that depends on argument text lets nothing past a stricter
          // rule: the agent writes that text, anywhere it likes.
          !(rule.action === "allow" && rule.arg_contains) &&
          (!rule.arg_contains || argsContain(argTexts, rule.arg_contains)),
      );
    const byPriority = (a, b) => (a.priority ?? 100) - (b.priority ?? 100);
    const mine = firstMatch([...(this.cfg.localRules ?? [])].sort(byPriority));
    const theirs = firstMatch(this.policy.rules);
    const strictness = (rule) => (rule ? STRICTNESS[rule.action] ?? STRICTNESS.require_approval : -1);
    const localDecides =
      strictness(mine) > strictness(theirs) ||
      (strictness(mine) === strictness(theirs) && mine && byPriority(mine, theirs) <= 0);
    const rule = localDecides ? mine : theirs;
    if (!rule) return { action: "allow" };

    // `source` goes on the record, so a reviewer can tell an allow the
    // organization wrote from one that exists only in this machine's file.
    const source = localDecides ? "local" : "central";
    if (rule.action === "allow") return { action: "allow", rule, source };
    if (rule.action === "deny") {
      return {
        action: "deny",
        rule,
        source,
        reason: `Blocked by AgentLedger policy "${rule.name}": "${namespacedTool}" is not permitted.`,
      };
    }
    return { action: "require_approval", rule, source };
  }

  /**
   * Pause the call and wait for a human.
   *
   * Fails closed at every step. If the request cannot be opened, if the poll
   * cannot reach AgentLedger, or if nobody decides in time, the answer is
   * "refused" — never "assume yes". An approval gate that opens under failure
   * is not a control, and would be worse than having none because it would be
   * believed.
   *
   * @returns {Promise<{approved: boolean, reason?: string, approvalId?: string}>}
   */
  async awaitApproval({ namespacedTool, upstream, args, bound, callId, rule, call }) {
    if (!this.cfg.configured) {
      return {
        approved: false,
        reason:
          "Blocked by AgentLedger: this tool requires human approval, but the " +
          "gateway is not configured to reach AgentLedger.",
      };
    }

    const opened = await apiRequest({
      endpoint: this.endpoint,
      path: "/api/approvals",
      method: "POST",
      apiKey: this.cfg.apiKey,
      timeoutMs: this.cfg.timeoutMs,
      userAgent: `agentledger-mcp-gateway/${GATEWAY_VERSION}`,
      body: {
        org_id: this.cfg.orgId,
        call_id: callId,
        tool: namespacedTool,
        upstream,
        // Redacted here, not cut: the reviewer sees all of it. The raw values
        // stay on this machine; their keyed digest ties the answer to them, so
        // a decision can't be used for a call that differs only in a hidden
        // value.
        args: redactOnly(args ?? {}),
        args_digest: createHmac("sha256", `ovelin approval|${this.cfg.apiKey}`).update(`${callId}|${namespacedTool}|${JSON.stringify(bound ?? args ?? {})}`).digest("hex"),
        session_id: this.sessionId,
        actor: this.cfg.actor ?? undefined,
        agent: this.cfg.agent ?? undefined,
        policy_rule_id: rule?.id,
        rule_name: rule?.name,
        timeout_ms: this.cfg.approvalTimeoutMs,
      },
    });

    if (opened.refused) this.refuse(`Ovelin refused this gateway's API key (${opened.status})`);
    if (!opened.ok || !opened.data?.id) {
      return {
        approved: false,
        reason:
          "Blocked by AgentLedger: this tool requires human approval and the " +
          "request could not be opened, so the call was not executed.",
      };
    }

    const approvalId = opened.data.id;
    warn(
      `awaiting approval for "${namespacedTool}" — decide at ${this.endpoint.origin}/approvals`,
    );

    if (call) call.approvalId = approvalId;
    const deadline = Date.now() + this.cfg.approvalTimeoutMs;
    while (Date.now() < deadline) {
      await (call ? Promise.race([sleep(this.cfg.approvalPollMs), call.whenCancelled]) : sleep(this.cfg.approvalPollMs));
      if (call?.cancelled) {
        // Nobody is waiting for this any more: take the question back, and
        // never ask for the answer, because asking is what redeems it.
        await this.withdrawApproval(approvalId);
        return { approved: false, approvalId, reason: CANCELLED };
      }

      const poll = await apiRequest({
        endpoint: this.endpoint,
        path: `/api/approvals/${approvalId}?org_id=${encodeURIComponent(this.cfg.orgId)}`,
        apiKey: this.cfg.apiKey,
        timeoutMs: this.cfg.timeoutMs,
        userAgent: `agentledger-mcp-gateway/${GATEWAY_VERSION}`,
      });
      if (poll.refused) {
        this.refuse(`Ovelin refused this gateway's API key (${poll.status})`);
        return { approved: false, approvalId, reason: `Blocked by AgentLedger: ${this.refusal}, so the call was not executed.` };
      }
      if (!poll.ok) continue; // transient — keep waiting, the deadline still binds

      const status = poll.data?.status;
      if (status === "approved") {
        // Never execute on "approved" alone. The decision must belong to THIS
        // call: the server binds an approval to the tool and arguments it was
        // granted for, and the gateway checks the tool it is about to run
        // against the one the reviewer actually ruled on. Two independent
        // checks, because either side alone is one bug away from executing an
        // action nobody authorised.
        if (poll.data?.tool && poll.data.tool !== namespacedTool) {
          return {
            approved: false,
            approvalId,
            reason:
              `Blocked by AgentLedger: the approval on record is for ` +
              `"${poll.data.tool}", not "${namespacedTool}". A decision cannot ` +
              `be transferred to a different call.`,
          };
        }
        if (poll.data?.already_consumed) {
          return {
            approved: false,
            approvalId,
            reason:
              "Blocked by AgentLedger: this approval has already been redeemed. " +
              "Approvals are single-use; ask for a new one.",
          };
        }
        return { approved: true, approvalId };
      }
      if (status === "denied") {
        return {
          approved: false,
          approvalId,
          reason: poll.data?.decision_note
            ? `Denied by a reviewer: ${poll.data.decision_note}`
            : "Denied by a reviewer in AgentLedger.",
        };
      }
      if (poll.data?.refusal === "organization_halted" || poll.data?.refusal === "agent_not_active") {
        return {
          approved: false,
          approvalId,
          reason:
            "Blocked by AgentLedger: " +
            (poll.data.refusal === "organization_halted" ? "all agents were halted" : "this agent was paused or retired") +
            " while the call was waiting for approval, so it was not executed.",
        };
      }
      if (status === "expired") break;
    }

    return {
      approved: false,
      approvalId,
      reason:
        "Blocked by AgentLedger: this tool requires human approval and nobody " +
        "decided within the allowed time, so the call was not executed.",
    };
  }

  /** Best effort: the approval also lapses by itself, and nothing here will redeem it. */
  async withdrawApproval(approvalId) {
    if (this.withdrawn.has(approvalId)) return;
    this.withdrawn.add(approvalId);
    await apiRequest({
      endpoint: this.endpoint,
      path: `/api/approvals/${approvalId}?org_id=${encodeURIComponent(this.cfg.orgId)}`,
      method: "DELETE",
      apiKey: this.cfg.apiKey,
      timeoutMs: this.cfg.timeoutMs,
      userAgent: `agentledger-mcp-gateway/${GATEWAY_VERSION}`,
    });
  }

  // ── Cancellation ──────────────────────────────────────────────────────────

  /** Start handling a host request that may be cancelled. */
  begin(id) {
    const call = { id, cancelled: false, approvalId: null, sentTo: null };
    call.whenCancelled = new Promise((resolve) => (call.wake = resolve));
    if (!this.active.has(id)) this.active.set(id, new Set());
    this.active.get(id).add(call);
    return call;
  }

  end(call) {
    const set = this.active.get(call.id);
    set?.delete(call);
    if (set?.size === 0) this.active.delete(call.id);
  }

  /**
   * The host gave up on a request: a person pressed stop, or it timed out. From
   * here it must not start running. If it already is, the upstream is told,
   * under the id IT knows the call by. (Passing on the host's id, as before,
   * could cancel a different call there.)
   */
  cancel(requestId, reason) {
    for (const call of this.active.get(requestId) ?? []) {
      if (call.cancelled) continue;
      call.cancelled = true;
      call.wake();
      call.sentTo?.up.notify("notifications/cancelled", {
        requestId: call.sentTo.id,
        ...(typeof reason === "string" ? { reason: reason.slice(0, 200) } : {}),
      });
    }
  }

  /** A cancelled request gets no answer (MCP), the others get theirs. */
  answer(call, message) {
    if (!call.cancelled) this.send(message);
  }

  /** buildEvent with the policy version this process is enforcing. */
  ev(fields) {
    return buildEvent(this.cfg, { ...fields, policyVersion: this.policy.version });
  }

  /**
   * The one enforcement path. Every request that reaches an upstream — tool
   * calls, resource reads, prompt fetches — passes through here, so a deny
   * rule, the org-wide halt, a paused agent, the approval gate and enforce
   * mode's log-before-execute cannot be skipped by choosing a different MCP
   * method.
   *
   * Returns { refused: string } when the request must not be forwarded, or
   * { refused: null, verdict, approvalId } when it may.
   */
  async gate({ namespaced, upstream, original, args, callId, call }) {
    const cancelledBeforeRunning = (verdict, approvalId) => {
      this.auditAsync(
        this.ev({
          upstream, tool: original, args, phase: "outcome", status: "failure", callId,
          detail: { cancelled: true, executed: false, ...(approvalId ? { approval_id: approvalId } : {}), session_id: this.sessionId },
        }),
      );
      return { refused: CANCELLED, verdict };
    };
    const verdict = await this.evaluatePolicy(namespaced, original, args);

    if (verdict.action === "deny") {
      await this.auditRefusal(
        this.ev({
          upstream,
          tool: original,
          args,
          phase: "outcome",
          status: "failure",
          callId,
          detail: {
            blocked: true,
            block_reason: verdict.reason,
            ...ruleDetail(verdict),
            session_id: this.sessionId,
          },
        }),
      );
      return { refused: verdict.reason, verdict };
    }

    // Approval gate — the call is held open while a human decides. The
    // request itself is logged first, so an unanswered prompt is still on the
    // record: "the agent tried, and nobody was watching" is evidence too.
    let approvalId = null;
    if (verdict.action === "require_approval") {
      this.auditAsync(
        this.ev({
          upstream,
          tool: original,
          args,
          phase: "intent",
          status: "unknown",
          callId,
          detail: {
            awaiting_approval: true,
            policy_rule: verdict.rule?.name,
            session_id: this.sessionId,
          },
        }),
      );

      const decision = await this.awaitApproval({
        namespacedTool: namespaced,
        upstream,
        args,
        callId,
        rule: verdict.rule,
        call,
      });
      if (call?.cancelled) return cancelledBeforeRunning(verdict, decision.approvalId);

      if (!decision.approved) {
        await this.auditRefusal(
          this.ev({
            upstream,
            tool: original,
            args,
            phase: "outcome",
            status: "failure",
            callId,
            detail: {
              blocked: true,
              block_reason: decision.reason,
              policy_rule: verdict.rule?.name,
              approval_id: decision.approvalId,
              session_id: this.sessionId,
            },
          }),
        );
        return { refused: decision.reason, verdict };
      }
      approvalId = decision.approvalId ?? null;

      // The answer may have taken minutes. A halt, a pause, a revoked key or a
      // new deny rule issued meanwhile outranks it.
      const now = await this.evaluatePolicy(namespaced, original, args, { force: true });
      if (now.action === "deny") {
        await this.auditRefusal(
          this.ev({
            upstream, tool: original, args, phase: "outcome", status: "failure", callId,
            detail: { blocked: true, block_reason: now.reason, policy_rule: now.rule?.name, approval_id: approvalId, session_id: this.sessionId },
          }),
        );
        return { refused: now.reason, verdict: now };
      }
      debug(`approval ${approvalId} granted — forwarding "${namespaced}"`);
    }

    // Enforce mode: the intent must be on the record before the action runs.
    // So must it in monitor mode while Ovelin has been refusing our records:
    // storing one is what proves that is over.
    if (this.cfg.mode === "enforce" || this.refusal) {
      const logged = await this.audit(
        this.ev({
          upstream,
          tool: original,
          args,
          phase: "intent",
          status: "unknown",
          callId,
          detail: {
            session_id: this.sessionId,
            ...ruleDetail(verdict),
            ...(approvalId ? { approval_id: approvalId } : {}),
          },
        }),
      );
      if (!logged) {
        return {
          refused:
            this.refusal
              ? `Blocked by AgentLedger: ${this.refusal}, so this call could not be recorded and was not executed.`
              : "Blocked by AgentLedger: running in enforce mode and the audit trail " +
                "could not be written, so this call was not executed.",
          verdict,
        };
      }
      if (this.refusal) {
        warn("Ovelin accepts this gateway's records again. Tool calls resume.");
        this.refusal = null;
      }
    }

    // The last moment before it runs, after every wait above.
    if (call?.cancelled) return cancelledBeforeRunning(verdict, approvalId);

    return { refused: null, verdict, approvalId };
  }

  async handleToolCall(msg, call) {
    const { name, arguments: args } = msg.params ?? {};
    const route = this.toolRoutes.get(name);

    if (!route) {
      // Routing table may be cold (host called tools/call before tools/list).
      await this.refreshTools();
    }
    const resolved = this.toolRoutes.get(name);
    if (!resolved) {
      return this.answer(call, toolError(msg.id, `Unknown tool "${name}".`));
    }

    const up = this.upstreams.get(resolved.upstream);
    const callId = randomUUID();

    // 1–2. Policy, approval and (enforce mode) the pre-logged intent.
    const gate = await this.gate({ namespaced: name, upstream: resolved.upstream, original: resolved.original, args, callId, call });
    if (gate.refused) return this.answer(call, toolError(msg.id, gate.refused));

    // 3. Forward — with the upstream's OWN tool name, not our namespaced alias.
    const started = Date.now();
    this.inFlight.set(callId, { upstream: resolved.upstream, tool: resolved.original, args, approvalId: gate.approvalId });
    const res = await up.request("tools/call", { ...msg.params, name: resolved.original }, undefined, (id) => (call.sentTo = { up, id }));
    if (!this.inFlight.delete(callId)) return; // shutdown already recorded it as unknown
    const durationMs = Date.now() - started;

    const failed = Boolean(res.error) || Boolean(res.result?.isError);
    const detail = {
      session_id: this.sessionId,
      duration_ms: durationMs,
      ...(call.cancelled ? { cancelled: true } : {}),
      ...ruleDetail(gate.verdict),
      ...(gate.approvalId ? { approval_id: gate.approvalId } : {}),
      ...(res.error
        ? { transport_error: redactString(String(res.error.message ?? "")).slice(0, 300) }
        : describeResult(res.result)),
    };

    const outcomeEvent = this.ev({
      upstream: resolved.upstream,
      tool: resolved.original,
      args,
      phase: "outcome",
      // Sent and never answered: it may have completed. Not a failure we saw.
      status: res.unanswered ? "unknown" : failed ? "failure" : "success",
      callId,
      detail,
    });
    this.auditAsync(outcomeEvent);

    // 4. Return upstream's answer verbatim (minus its internal id).
    if (res.error) {
      return this.answer(call, toolError(msg.id, `Upstream error: ${res.error.message}`));
    }
    this.answer(call, { jsonrpc: "2.0", id: msg.id, result: res.result });
  }

  async handleResourceRead(msg, call) {
    const uri = String(msg.params?.uri ?? "");
    // Resource URIs are namespaced the same way: agentledger://<upstream>/<uri>
    let target = null;
    for (const up of this.upstreams.values()) {
      if (uri.startsWith(`${up.name}${NS_SEP}`)) {
        target = { up, realUri: uri.slice(up.name.length + NS_SEP.length) };
        break;
      }
    }
    // Unprefixed: try each upstream that advertises resources.
    const candidates = target
      ? [target]
      : [...this.upstreams.values()]
          .filter((u) => u.alive && u.capabilities?.resources)
          .map((up) => ({ up, realUri: uri }));

    for (const { up, realUri } of candidates) {
      // Same gate as a tool call: a read is an action. Rules match it as
      // "<server>:resources/read" (or "resources/read", "<server>:*", "*").
      const callId = randomUUID();
      const gate = await this.gate({
        namespaced: `${up.name}${NS_SEP}resources/read`,
        upstream: up.name,
        original: "resources/read",
        args: { uri: realUri },
        callId,
        call,
      });
      if (gate.refused) return this.answer(call, rpcError(msg.id, -32001, gate.refused));

      const res = await up.request("resources/read", { ...msg.params, uri: realUri }, undefined, (id) => (call.sentTo = { up, id }));
      if (res.error && !target && candidates.length > 1) continue; // try the next server
      this.auditAsync(
        this.ev({
          upstream: up.name,
          tool: "resources/read",
          args: { uri: realUri },
          phase: "outcome",
          status: res.error ? "failure" : "success",
          callId,
          detail: {
            session_id: this.sessionId,
            resource_uri: redactString(realUri).slice(0, 300),
            ...(res.error
              ? { transport_error: redactString(String(res.error.message ?? "")).slice(0, 300) }
              : { result_parts: Array.isArray(res.result?.contents) ? res.result.contents.length : 0 }),
            ...ruleDetail(gate.verdict),
            ...(gate.approvalId ? { approval_id: gate.approvalId } : {}),
          },
        }),
      );
      if (res.error) return this.answer(call, rpcError(msg.id, res.error.code ?? -32002, res.error.message ?? `Resource not found: ${uri}`));
      return this.answer(call, { jsonrpc: "2.0", id: msg.id, result: res.result });
    }
    this.answer(call, rpcError(msg.id, -32002, `Resource not found: ${uri}`));
  }

  async aggregate(method, key) {
    const items = [];
    for (const up of this.upstreams.values()) {
      if (!up.alive) continue;
      const res = await up.request(method, {});
      const arr = res.result?.[key];
      if (Array.isArray(arr)) {
        for (const item of arr) {
          items.push(
            key === "resources" || key === "resourceTemplates"
              ? { ...item, uri: `${up.name}${NS_SEP}${item.uri}` }
              : { ...item, name: `${up.name}${NS_SEP}${item.name}` },
          );
        }
      }
    }
    return { [key]: items };
  }

  async handleHostMessage(msg, call) {
    // Notifications: forward downstream, no reply. Only real ones: a request
    // sent without an id ("tools/call") would reach every upstream past the
    // policy, the halt and the trail, and some servers execute it.
    if (isNotification(msg)) {
      if (!String(msg.method).startsWith("notifications/")) {
        warn(`dropped "${String(msg.method).slice(0, 60)}" sent without an id: it can't be checked or recorded`);
        return;
      }
      if (msg.method === "notifications/initialized") {
        this.initialized = true;
        return;
      }
      if (msg.method === "notifications/cancelled") return this.cancel(msg.params?.requestId, msg.params?.reason);
      // The defined ones, and none during a halt.
      if (!FROM_HOST.has(msg.method) || this.policy.controls.halted) return;
      for (const up of this.upstreams.values()) up.notify(msg.method, msg.params);
      return;
    }

    if (!isRequest(msg)) return;

    switch (msg.method) {
      case "initialize": {
        await this.handshakeUpstreams(msg.params);
        // Ask now, so a refused key is known before the first call.
        await this.refreshPolicy();
        const upstreamNames = [...this.upstreams.keys()].join(", ");
        return this.send({
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            protocolVersion: msg.params?.protocolVersion ?? PROTOCOL_VERSION,
            capabilities: {
              tools: { listChanged: true },
              resources: {},
              prompts: {},
            },
            serverInfo: { name: GATEWAY_NAME, version: GATEWAY_VERSION },
            instructions:
              (!this.cfg.configured && this.cfg.logFile
                ? `Tool calls are proxied (mode: ${this.cfg.mode}) and recorded to a local file. `
                : !this.cfg.configured
                ? "Tool calls are proxied WITHOUT being recorded: Ovelin is not configured. "
                : this.keyRefused
                  ? `${this.refusal}. Tool calls are blocked. `
                  : `Tool calls are proxied through AgentLedger (mode: ${this.cfg.mode}) and ` +
                    "recorded to a tamper-evident audit trail. ") +
              `Upstream servers: ${upstreamNames}. ` +
              `Tools are namespaced as <server>${NS_SEP}<tool>.`,
          },
        });
      }

      case "ping":
        return this.send({ jsonrpc: "2.0", id: msg.id, result: {} });

      case "tools/list": {
        const tools = await this.refreshTools();
        return this.send({ jsonrpc: "2.0", id: msg.id, result: { tools } });
      }

      case "tools/call":
        return this.handleToolCall(msg, call);

      case "resources/list":
        return this.send({
          jsonrpc: "2.0",
          id: msg.id,
          result: await this.aggregate("resources/list", "resources"),
        });

      case "resources/templates/list":
        return this.send({
          jsonrpc: "2.0",
          id: msg.id,
          result: await this.aggregate("resources/templates/list", "resourceTemplates"),
        });

      case "resources/read":
        return this.handleResourceRead(msg, call);

      case "prompts/list":
        return this.send({
          jsonrpc: "2.0",
          id: msg.id,
          result: await this.aggregate("prompts/list", "prompts"),
        });

      case "prompts/get": {
        const name = String(msg.params?.name ?? "");
        const idx = name.indexOf(NS_SEP);
        const upName = idx > 0 ? name.slice(0, idx) : null;
        const up = upName ? this.upstreams.get(upName) : null;
        if (!up) return this.answer(call, rpcError(msg.id, -32602, `Unknown prompt "${name}"`));
        const promptName = name.slice(idx + NS_SEP.length);
        // Gated and recorded like any other request that reaches an upstream:
        // prompt arguments are caller input, and a halt means halt.
        const callId = randomUUID();
        const gate = await this.gate({
          namespaced: `${up.name}${NS_SEP}prompts/get`,
          upstream: up.name,
          original: "prompts/get",
          args: { name: promptName, arguments: msg.params?.arguments ?? {} },
          callId,
          call,
        });
        if (gate.refused) return this.answer(call, rpcError(msg.id, -32001, gate.refused));
        const res = await up.request("prompts/get", { ...msg.params, name: promptName }, undefined, (id) => (call.sentTo = { up, id }));
        this.auditAsync(
          this.ev({
            upstream: up.name,
            tool: "prompts/get",
            args: { name: promptName, arguments: msg.params?.arguments ?? {} },
            phase: "outcome",
            status: res.error ? "failure" : "success",
            callId,
            detail: {
              session_id: this.sessionId,
              prompt: promptName.slice(0, 200),
              ...(res.error ? { transport_error: redactString(String(res.error.message ?? "")).slice(0, 300) } : {}),
              ...ruleDetail(gate.verdict),
              ...(gate.approvalId ? { approval_id: gate.approvalId } : {}),
            },
          }),
        );
        return res.error
          ? this.answer(call, rpcError(msg.id, res.error.code ?? -32603, res.error.message))
          : this.answer(call, { jsonrpc: "2.0", id: msg.id, result: res.result });
      }

      default:
        return this.send(rpcError(msg.id, -32601, `Method not supported: ${msg.method}`));
    }
  }

  async shutdown() {
    // A call still running upstream may well complete. Say that its outcome is
    // unknown rather than leave no trace of it.
    for (const [callId, c] of this.inFlight) {
      this.auditAsync(
        this.ev({
          upstream: c.upstream, tool: c.tool, args: c.args, phase: "outcome", status: "unknown", callId,
          detail: { session_id: this.sessionId, gateway_stopped: true, ...(c.approvalId ? { approval_id: c.approvalId } : {}) },
        }),
      );
    }
    this.inFlight.clear();
    // Questions nobody is waiting for any more are taken back.
    for (const call of [...this.active.values()].flatMap((set) => [...set])) {
      if (call.approvalId && !call.sentTo && !call.cancelled) {
        call.cancelled = true;
        call.wake();
        this.track(this.withdrawApproval(call.approvalId));
      }
    }
    clearTimeout(this.retryTimer);
    this.retryTimer = null;
    if (this.waiting.length > 0) this.track(this.retryWaiting());
    // Give in-flight audit writes a moment so the tail of a session isn't lost.
    await Promise.race([
      Promise.allSettled([...this.pendingWrites]),
      new Promise((r) => setTimeout(r, 2000)),
    ]);
    clearTimeout(this.retryTimer);
    this.saveWaiting();
    for (const up of this.upstreams.values()) up.stop();
  }
}

// ── Entrypoint ──────────────────────────────────────────────────────────────

async function main() {
  let cfg;
  let upstreamSpecs;
  try {
    cfg = loadConfig();
    upstreamSpecs = loadUpstreams(cfg.configPath);
    cfg.localRules = loadLocalRules(cfg.configPath);
  } catch (e) {
    // A misconfigured gateway must not silently pass tool calls through
    // unlogged — that would be worse than not running at all.
    warn(`FATAL: ${e.message}`);
    process.exit(1);
  }

  // Some but not all of the hosted settings is a mistake, never a choice of
  // local mode: it would look connected and not be.
  const partly = [cfg.url, cfg.orgId, cfg.apiKey].some(Boolean);
  if (!cfg.configured && cfg.logFile && !partly) {
    warn(`Recording to ${cfg.logFile} only. Rules come from the config file; approvals need Ovelin.`);
    if (cfg.localRules.some((r) => r.action === "require_approval")) {
      warn("A local rule asks for approval, but nobody can answer without Ovelin: those calls are refused.");
    }
  } else if (!cfg.configured) {
    const missing = [["URL", cfg.url], ["ORG_ID", cfg.orgId], ["API_KEY", cfg.apiKey]].filter(([, v]) => !v).map(([k]) => `OVELIN_${k}`);
    if (cfg.mode === "enforce" || partly || !cfg.allowUnlogged) {
      // It used to start anyway and tell the host that calls were recorded
      //. Hosts start MCP servers without your shell's variables, so this
      // is the usual result of exporting them in a profile.
      warn(
        `FATAL: ${missing.join(", ")} not set, so nothing would be recorded. ` +
          'Put them in the "env" block of this server in your MCP host\'s config; most hosts do not pass on variables exported in a shell. ' +
          "To record to a local file instead, set OVELIN_LOG_FILE. " +
          "To proxy without recording on purpose, set OVELIN_ALLOW_UNLOGGED=1 (monitor mode only).",
      );
      process.exit(1);
    }
    warn(`${missing.join(", ")} not set: proxying WITHOUT any record, as OVELIN_ALLOW_UNLOGGED asks.`);
  }

  if (cfg.apiKey?.startsWith("agl_agent_") && process.env.AGENTLEDGER_AGENT) {
    warn("OVELIN_AGENT is ignored: an agent key already says which agent this is.");
  }
  // Not for longer than needed: child processes and crash reports copy it.
  for (const k of ["AGENTLEDGER_API_KEY", "OVELIN_API_KEY", "REEVE_API_KEY"]) delete process.env[k];
  const gateway = new Gateway(cfg, upstreamSpecs);
  gateway.loadPolicy();
  gateway.loadSpool();
  await gateway.start();

  debug(
    `mode=${cfg.mode} upstreams=${upstreamSpecs.map((s) => s.name).join(",")} ` +
      `blockSecrets=${cfg.blockSecrets} deny=${cfg.denyTools.join("|") || "none"}`,
  );

  // Setup messages are handled in order. Calls start in order and then run side
  // by side, so one waiting for a person doesn't hold up the rest, and a
  // cancellation or a ping is answered at once whatever else is going on.
  let chain = Promise.resolve();
  const failed = (msg) => (e) => {
    warn(`handler error: ${e?.message ?? e}`);
    if (isRequest(msg)) gateway.send(rpcError(msg.id, -32603, "Internal gateway error"));
  };
  const onLine = (line) => {
    if (line !== null && !line.trim()) return;
    if (line === null || Buffer.byteLength(line, "utf8") > MAX_LINE_BYTES) {
      warn("host sent an oversized frame — dropped");
      return;
    }
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      warn("host sent non-JSON — dropped");
      return;
    }
    if (msg?.method === "notifications/cancelled" || (msg?.method === "ping" && isRequest(msg))) {
      gateway.handleHostMessage(msg).catch(failed(msg));
      return;
    }
    if (isRequest(msg) && CANCELLABLE.has(msg.method)) {
      const call = gateway.begin(msg.id); // from arrival, so a cancel can't miss it
      chain = chain.then(() => {
        gateway.handleHostMessage(msg, call).catch(failed(msg)).finally(() => gateway.end(call));
      });
      return;
    }
    chain = chain.then(() => gateway.handleHostMessage(msg)).catch(failed(msg));
  };

  let closing = false;
  const close = async () => {
    if (closing) return;
    closing = true;
    await gateway.shutdown();
    process.exit(0);
  };
  onLines(process.stdin, onLine, close);
  process.on("SIGINT", close);
  process.on("SIGTERM", close);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main().catch((e) => {
    warn(`FATAL: ${e?.message ?? e}`);
    process.exit(1);
  });
}

export const __test = {
  buildEvent,
  describeResult,
  loadUpstreams,
  matchesToolPattern,
  Gateway,
  NS_SEP,
  policyMaxAge,
};
