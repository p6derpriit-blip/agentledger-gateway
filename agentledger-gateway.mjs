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

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { readFileSync, appendFileSync, mkdirSync } from "node:fs";
import { randomUUID, createHash } from "node:crypto";
import { userInfo, hostname } from "node:os";
import { resolve as resolvePath, isAbsolute, dirname } from "node:path";
import { pathToFileURL } from "node:url";

import { scrub as sharedScrub, redactString, containsSecret } from "./shared/redact.mjs";
import { classifySensitivity } from "./shared/classify.mjs";
import { validateEndpoint, sendEvent, apiRequest } from "./shared/transport.mjs";

// ── Constants ───────────────────────────────────────────────────────────────

const PROTOCOL_VERSION = "2024-11-05";
const GATEWAY_NAME = "agentledger-gateway";
const GATEWAY_VERSION = "1.0.0";

const NS_SEP = "__"; // upstream__tool — MCP tool names allow [A-Za-z0-9_-]
const MAX_LINE_BYTES = 8 * 1024 * 1024; // reject absurd frames
const DEFAULT_UPSTREAM_TIMEOUT_MS = 300_000; // tool calls can be legitimately slow
const HANDSHAKE_TIMEOUT_MS = 30_000;

const SCRUB_OPTS = { maxString: 512, maxArray: 20, maxDepth: 4 };
const scrub = (k, v) => sharedScrub(k, v, SCRUB_OPTS);

const DEBUG = process.env.AGENTLEDGER_DEBUG === "1";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Match a tool against a policy pattern.
 *
 * Three forms, deliberately no more: an exact name, a "prefix:*" wildcard so a
 * whole upstream server can be covered by one rule, and "*" for everything.
 * Both the namespaced name ("github:create_issue") and the upstream's own name
 * ("create_issue") are considered, because a customer writing a rule should not
 * have to know which of the two the gateway happens to use internally.
 */
function matchesToolPattern(pattern, namespacedTool, originalTool) {
  const p = String(pattern ?? "").trim();
  if (!p) return false;
  if (p === "*") return true;
  if (p.endsWith(":*")) {
    const prefix = p.slice(0, -1); // keep the colon
    return String(namespacedTool ?? "").startsWith(prefix);
  }
  return p === namespacedTool || p === originalTool;
}

/** stderr only — stdout belongs to the protocol. */
const debug = (...a) => DEBUG && console.error("[agentledger-gateway]", ...a);
const warn = (...a) => console.error("[agentledger-gateway]", ...a);

// ── Config ──────────────────────────────────────────────────────────────────

/**
 * monitor : log best-effort; never block a tool call. Default.
 * enforce : no unlogged actions. The intent is written to the audit trail and
 *           acknowledged BEFORE the call is forwarded; if that write fails the
 *           call is refused. Costs a second event per call (intent + outcome)
 *           and adds the ingest round-trip to call latency.
 */
function loadConfig() {
  const mode = (process.env.AGENTLEDGER_MODE || "monitor").toLowerCase();
  if (mode !== "monitor" && mode !== "enforce") {
    throw new Error(`AGENTLEDGER_MODE must be "monitor" or "enforce", got "${mode}"`);
  }

  const cfg = {
    mode,
    url: process.env.AGENTLEDGER_URL,
    orgId: process.env.AGENTLEDGER_ORG_ID,
    apiKey: process.env.AGENTLEDGER_API_KEY,
    agent: process.env.AGENTLEDGER_AGENT || "MCP Gateway",
    actor: process.env.AGENTLEDGER_ACTOR || detectActor(),
    timeoutMs: Number(process.env.AGENTLEDGER_TIMEOUT_MS) || 2000,
    upstreamTimeoutMs:
      Number(process.env.AGENTLEDGER_UPSTREAM_TIMEOUT_MS) || DEFAULT_UPSTREAM_TIMEOUT_MS,
    blockSecrets: process.env.AGENTLEDGER_BLOCK_SECRETS === "1",

    // How long a call paused for human approval may wait. The agent is blocked
    // for this whole window, so the default is deliberately short — most hosts
    // abandon a hanging tool call before a generous deadline would elapse.
    approvalTimeoutMs:
      Number(process.env.AGENTLEDGER_APPROVAL_TIMEOUT_MS) || 120_000,
    approvalPollMs: Number(process.env.AGENTLEDGER_APPROVAL_POLL_MS) || 2_000,

    // Central rules are cached, not fetched per call: a round trip in front of
    // every invocation would tax the common case (allow) and make the gateway
    // fail open whenever AgentLedger was briefly unreachable.
    policyRefreshMs: Number(process.env.AGENTLEDGER_POLICY_REFRESH_MS) || 15_000,
    denyTools: (process.env.AGENTLEDGER_DENY_TOOLS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    configPath: process.env.AGENTLEDGER_GATEWAY_CONFIG,
    // Rules from the local config file. Merged with any fetched from a hosted
    // backend and sorted by priority, so a machine can enforce policy offline.
    localRules: [],
  };

  // Two independent sinks. The gateway is useful with either, which is what
  // lets it run with no account at all: a local JSONL file is a real audit
  // record, it just is not a hosted one.
  cfg.remote = Boolean(cfg.url && cfg.orgId && cfg.apiKey);
  cfg.logFile = process.env.AGENTLEDGER_LOG_FILE || null;
  cfg.hasSink = cfg.remote || Boolean(cfg.logFile);

  // Retained name: everything that specifically needs the hosted backend
  // (central policy, approval gates) checks this rather than `hasSink`.
  cfg.configured = cfg.remote;
  return cfg;
}

function detectActor() {
  const fromEnv =
    process.env.AGENTLEDGER_ACTOR ||
    process.env.GIT_AUTHOR_EMAIL ||
    process.env.EMAIL;
  if (fromEnv) return fromEnv;
  try {
    return `${userInfo().username}@${hostname()}`;
  } catch {
    return null;
  }
}

/**
 * Upstream servers to proxy. Read from a JSON file whose shape intentionally
 * matches the familiar `mcpServers` block, so an existing config can be moved
 * behind the gateway by changing which file the host points at.
 */
/**
 * Read policy rules from the gateway config file.
 *
 * This is what lets a machine enforce policy with no hosted backend: the same
 * rule shape the server sends, written by hand. Rules are validated here rather
 * than trusted, because a typo in an action would otherwise fail open.
 *
 *   "policy": {
 *     "rules": [
 *       { "name": "No deletes", "tool_pattern": "*", "arg_contains": "delete",
 *         "action": "deny", "priority": 10 }
 *     ]
 *   }
 */
function loadLocalRules(configPath) {
  if (!configPath) return [];
  const abs = isAbsolute(configPath) ? configPath : resolvePath(process.cwd(), configPath);
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(abs, "utf8"));
  } catch {
    return []; // loadUpstreams reports an unreadable config; don't duplicate it
  }

  const rules = parsed.policy?.rules;
  if (rules == null) return [];
  if (!Array.isArray(rules)) {
    throw new Error(`Gateway config ${abs}: "policy.rules" must be an array.`);
  }

  return rules.map((r, i) => {
    const where = `policy.rules[${i}]`;
    if (!r || typeof r.tool_pattern !== "string" || !r.tool_pattern) {
      throw new Error(`${where} needs a "tool_pattern" string.`);
    }
    if (!["allow", "deny", "require_approval"].includes(r.action)) {
      throw new Error(
        `${where}: "action" must be "allow", "deny" or "require_approval" (got ${JSON.stringify(r.action)}).`,
      );
    }
    if (r.action === "require_approval") {
      // Say so at startup rather than at 3am when a call hangs and is refused.
      warn(
        `${where} uses require_approval, which needs a hosted AgentLedger backend ` +
          "(there is nowhere local for a human to answer). Without one, matching calls are refused.",
      );
    }
    return {
      id: null,
      name: typeof r.name === "string" && r.name ? r.name : `local rule ${i + 1}`,
      tool_pattern: r.tool_pattern,
      arg_contains: typeof r.arg_contains === "string" ? r.arg_contains : null,
      action: r.action,
      priority: Number.isFinite(r.priority) ? r.priority : 100,
      source: "local",
    };
  });
}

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

// ── JSON-RPC helpers ────────────────────────────────────────────────────────

const isRequest = (m) => m && m.method != null && m.id != null;
const isNotification = (m) => m && m.method != null && m.id == null;
const isResponse = (m) => m && m.method == null && m.id != null;

function rpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: "2.0", id, error: err };
}

/** A tool-level failure the model should see, as opposed to a protocol error. */
function toolError(id, text) {
  return {
    jsonrpc: "2.0",
    id,
    result: { content: [{ type: "text", text }], isError: true },
  };
}

// ── Upstream connection ─────────────────────────────────────────────────────

class Upstream {
  constructor(spec, opts) {
    this.name = spec.name;
    this.spec = spec;
    this.timeoutMs = opts.timeoutMs;
    this.onNotification = opts.onNotification ?? (() => {});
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
    const env = { ...process.env };
    // Do not leak the gateway's own AgentLedger credentials into upstreams;
    // they have no need for them and upstreams are third-party code.
    delete env.AGENTLEDGER_API_KEY;
    delete env.AGENTLEDGER_ORG_ID;
    delete env.AGENTLEDGER_URL;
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

    const rl = createInterface({ input: this.child.stdout });
    rl.on("line", (line) => this.handleLine(line));

    this.alive = true;
  }

  handleLine(line) {
    if (!line.trim()) return;
    if (Buffer.byteLength(line, "utf8") > MAX_LINE_BYTES) {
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
    this.child.stdin.write(`${JSON.stringify(obj)}\n`);
    return true;
  }

  /** Send a request and await the matching response. Never rejects on upstream
   *  error — resolves with the error response so callers can forward it. */
  request(method, params, timeoutMs = this.timeoutMs) {
    return new Promise((resolve) => {
      if (!this.alive) {
        resolve(rpcError(null, -32000, `upstream "${this.name}" is not running`));
        return;
      }
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve(rpcError(id, -32000, `upstream "${this.name}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, timer });
      const ok = this.write({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) });
      if (!ok) {
        clearTimeout(timer);
        this.pending.delete(id);
        resolve(rpcError(id, -32000, `upstream "${this.name}" stdin closed`));
      }
    });
  }

  notify(method, params) {
    this.write({ jsonrpc: "2.0", method, ...(params ? { params } : {}) });
  }

  failAll(message) {
    for (const [id, waiter] of this.pending) {
      clearTimeout(waiter.timer);
      waiter.resolve(rpcError(id, -32000, message));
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
function buildEvent(cfg, { upstream, tool, args, phase, status, callId, detail }) {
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
    agent_name: cfg.agent,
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
      arguments: scrub("arguments", args),
      ...(detail ?? {}),
    },
  };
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

class Gateway {
  constructor(cfg, upstreamSpecs) {
    this.cfg = cfg;
    this.endpoint = cfg.configured ? validateEndpoint(cfg.url) : null;
    this.sessionId = createHash("sha256").update(randomUUID()).digest("hex").slice(0, 16);
    this.upstreams = new Map();
    this.toolRoutes = new Map(); // namespaced tool name -> {upstream, original}
    this.initialized = false;
    this.pendingWrites = new Set(); // in-flight fire-and-forget audit writes
    this.logDirReady = false;
    this.policy = {
      rules: [],
      controls: { halted: false, halt_reason: null, agent_status: null },
      fetchedAt: 0,
      everLoaded: false,
    };

    for (const spec of upstreamSpecs) {
      this.upstreams.set(
        spec.name,
        new Upstream(spec, {
          timeoutMs: cfg.upstreamTimeoutMs,
          onNotification: (name, msg) => this.forwardUpstreamNotification(name, msg),
        }),
      );
    }
  }

  send(obj) {
    process.stdout.write(`${JSON.stringify(obj)}\n`);
  }

  forwardUpstreamNotification(name, msg) {
    // Tool-list changes invalidate our routing table.
    if (msg.method === "notifications/tools/list_changed") {
      this.toolRoutes.clear();
    }
    this.send(msg);
  }

  /**
   * Write one audit event to every configured sink.
   *
   * Returns true when AT LEAST ONE sink durably accepted it. That is what
   * enforce mode checks, and the choice is deliberate: an event written to the
   * local JSONL file is genuinely on the record, so refusing the call because a
   * remote backend happened to be unreachable would stop work without adding
   * any safety. If you need the hosted copy to be the guarantee, run with only
   * that sink configured.
   */
  async audit(event) {
    if (!this.cfg.hasSink) return false;

    const results = await Promise.all([
      this.cfg.logFile ? this.auditToFile(event) : null,
      this.cfg.remote ? this.auditToRemote(event) : null,
    ]);
    return results.some((r) => r === true);
  }

  /**
   * Append one JSON line to the local audit file.
   *
   * Synchronous on purpose. This is the sink that works with no account, so it
   * is the one people will rely on, and an interleaved partial write would
   * corrupt the record it exists to protect. appendFileSync with a single
   * newline-terminated write is atomic enough for the sizes involved here.
   */
  async auditToFile(event) {
    try {
      if (!this.logDirReady) {
        mkdirSync(dirname(resolvePath(this.cfg.logFile)), { recursive: true });
        this.logDirReady = true;
      }
      appendFileSync(
        this.cfg.logFile,
        JSON.stringify({ ...event, recorded_at: new Date().toISOString() }) + "\n",
        "utf8",
      );
      return true;
    } catch (err) {
      debug(`file audit write failed: ${err?.message ?? err}`);
      return false;
    }
  }

  async auditToRemote(event) {
    const res = await sendEvent({
      endpoint: this.endpoint,
      orgId: this.cfg.orgId,
      apiKey: this.cfg.apiKey,
      event,
      timeoutMs: this.cfg.timeoutMs,
      userAgent: `agentledger-mcp-gateway/${GATEWAY_VERSION}`,
    });
    if (!res.ok) debug(`audit write failed (${res.status})`, res.body ?? "");
    return res.ok;
  }

  /** Monitor mode: don't make the model wait on our network call. */
  auditAsync(event) {
    const p = this.audit(event).catch(() => false);
    this.pendingWrites.add(p);
    p.finally(() => this.pendingWrites.delete(p));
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
    this.toolRoutes.clear();
    const all = [];
    for (const up of this.upstreams.values()) {
      if (!up.alive) continue;
      const res = await up.request("tools/list", {});
      if (res.error || !Array.isArray(res.result?.tools)) continue;
      for (const tool of res.result.tools) {
        if (!tool || typeof tool.name !== "string") continue;
        const namespaced = `${up.name}${NS_SEP}${tool.name}`;
        this.toolRoutes.set(namespaced, { upstream: up.name, original: tool.name });
        all.push({
          ...tool,
          name: namespaced,
          description: tool.description
            ? `[via ${up.name}] ${tool.description}`
            : `[via ${up.name}]`,
        });
      }
    }
    return all;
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
      const serialized = JSON.stringify(args ?? {});
      if (containsSecret(serialized)) {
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
   * A failed refresh is deliberately non-fatal: the last known-good rules keep
   * applying. Losing contact with AgentLedger must not silently disarm a deny
   * rule, and it must not take the customer's agents offline either.
   */
  async refreshPolicy() {
    // No hosted backend: local rules still apply, there is simply nothing to
    // fetch. Not an error, and not a reason to stop enforcing.
    if (!this.cfg.remote) return;
    const age = Date.now() - this.policy.fetchedAt;
    if (this.policy.everLoaded && age < this.cfg.policyRefreshMs) return;

    const res = await apiRequest({
      endpoint: this.endpoint,
      path:
        `/api/policy?org_id=${encodeURIComponent(this.cfg.orgId)}` +
        `&agent=${encodeURIComponent(this.cfg.agent ?? "")}`,
      apiKey: this.cfg.apiKey,
      timeoutMs: this.cfg.timeoutMs,
      userAgent: `agentledger-mcp-gateway/${GATEWAY_VERSION}`,
    });

    if (!res.ok || !Array.isArray(res.data?.rules)) {
      debug(`policy refresh failed (${res.status})`, res.error ?? "");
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
    };
    debug(
      `policy: ${this.policy.rules.length} rule(s), halted=${this.policy.controls.halted}, ` +
        `agent=${this.policy.controls.agent_status ?? "unregistered"}`,
    );
  }

  /**
   * Decide what happens to a tool call.
   *
   * Local rules run first and are absolute — a deny configured on the machine
   * cannot be relaxed by anything the server sends. Central rules are then
   * evaluated in priority order, first match wins.
   *
   * @returns {{action: "allow"|"deny"|"require_approval", reason?: string, rule?: object}}
   */
  async evaluatePolicy(namespacedTool, originalTool, args) {
    const local = this.checkLocalPolicy(namespacedTool, originalTool, args);
    if (local) return { action: "deny", reason: local };

    await this.refreshPolicy();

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

    // Local rules and any fetched from a hosted backend are one list, ordered
    // by priority. Ties go to the local rule: the machine's own config should
    // win a coin toss against a server that could be misconfigured or stale.
    const merged = [...this.cfg.localRules, ...this.policy.rules].sort(
      (a, b) => (a.priority ?? 100) - (b.priority ?? 100),
    );

    const serialized = JSON.stringify(args ?? {}).toLowerCase();
    for (const rule of merged) {
      if (!matchesToolPattern(rule.tool_pattern, namespacedTool, originalTool)) continue;
      if (rule.arg_contains && !serialized.includes(String(rule.arg_contains).toLowerCase())) {
        continue;
      }
      if (rule.action === "allow") return { action: "allow", rule };
      if (rule.action === "deny") {
        return {
          action: "deny",
          rule,
          reason: `Blocked by AgentLedger policy "${rule.name}": "${namespacedTool}" is not permitted.`,
        };
      }
      return { action: "require_approval", rule };
    }
    return { action: "allow" };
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
  async awaitApproval({ namespacedTool, originalTool, upstream, args, callId, rule }) {
    if (!this.cfg.configured) {
      return {
        approved: false,
        reason:
          "Blocked by AgentLedger: this tool requires human approval, but no " +
          "AgentLedger backend is configured — there is nowhere for a person to " +
          "answer, so the call was not executed.",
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
        args,
        session_id: this.sessionId,
        actor: this.cfg.actor ?? undefined,
        agent: this.cfg.agent ?? undefined,
        policy_rule_id: rule?.id,
        rule_name: rule?.name,
        timeout_ms: this.cfg.approvalTimeoutMs,
      },
    });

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

    const deadline = Date.now() + this.cfg.approvalTimeoutMs;
    while (Date.now() < deadline) {
      await sleep(this.cfg.approvalPollMs);

      const poll = await apiRequest({
        endpoint: this.endpoint,
        path: `/api/approvals/${approvalId}?org_id=${encodeURIComponent(this.cfg.orgId)}`,
        apiKey: this.cfg.apiKey,
        timeoutMs: this.cfg.timeoutMs,
        userAgent: `agentledger-mcp-gateway/${GATEWAY_VERSION}`,
      });
      if (!poll.ok) continue; // transient — keep waiting, the deadline still binds

      const status = poll.data?.status;
      if (status === "approved") return { approved: true, approvalId };
      if (status === "denied") {
        return {
          approved: false,
          approvalId,
          reason: poll.data?.decision_note
            ? `Denied by a reviewer: ${poll.data.decision_note}`
            : "Denied by a reviewer in AgentLedger.",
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

  async handleToolCall(msg) {
    const { name, arguments: args } = msg.params ?? {};
    const route = this.toolRoutes.get(name);

    if (!route) {
      // Routing table may be cold (host called tools/call before tools/list).
      await this.refreshTools();
    }
    const resolved = this.toolRoutes.get(name);
    if (!resolved) {
      return this.send(toolError(msg.id, `Unknown tool "${name}".`));
    }

    const up = this.upstreams.get(resolved.upstream);
    const callId = randomUUID();

    // 1. Policy — decide before anything executes.
    const verdict = await this.evaluatePolicy(name, resolved.original, args);

    if (verdict.action === "deny") {
      this.auditAsync(
        buildEvent(this.cfg, {
          upstream: resolved.upstream,
          tool: resolved.original,
          args,
          phase: "outcome",
          status: "failure",
          callId,
          detail: {
            blocked: true,
            block_reason: verdict.reason,
            policy_rule: verdict.rule?.name,
            session_id: this.sessionId,
          },
        }),
      );
      return this.send(toolError(msg.id, verdict.reason));
    }

    // 1b. Approval gate — the call is held open while a human decides. The
    // request itself is logged first, so an unanswered prompt is still on the
    // record: "the agent tried, and nobody was watching" is evidence too.
    if (verdict.action === "require_approval") {
      this.auditAsync(
        buildEvent(this.cfg, {
          upstream: resolved.upstream,
          tool: resolved.original,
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
        namespacedTool: name,
        originalTool: resolved.original,
        upstream: resolved.upstream,
        args,
        callId,
        rule: verdict.rule,
      });

      if (!decision.approved) {
        this.auditAsync(
          buildEvent(this.cfg, {
            upstream: resolved.upstream,
            tool: resolved.original,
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
        return this.send(toolError(msg.id, decision.reason));
      }

      debug(`approval ${decision.approvalId} granted — forwarding "${name}"`);
    }

    // 2. Enforce mode: the intent must be on the record before the action runs.
    if (this.cfg.mode === "enforce") {
      const logged = await this.audit(
        buildEvent(this.cfg, {
          upstream: resolved.upstream,
          tool: resolved.original,
          args,
          phase: "intent",
          status: "unknown",
          callId,
          detail: { session_id: this.sessionId },
        }),
      );
      if (!logged) {
        const text =
          "Blocked by AgentLedger: running in enforce mode and the audit trail " +
          "could not be written, so this call was not executed.";
        return this.send(toolError(msg.id, text));
      }
    }

    // 3. Forward — with the upstream's OWN tool name, not our namespaced alias.
    const started = Date.now();
    const res = await up.request("tools/call", {
      ...msg.params,
      name: resolved.original,
    });
    const durationMs = Date.now() - started;

    const failed = Boolean(res.error) || Boolean(res.result?.isError);
    const detail = {
      session_id: this.sessionId,
      duration_ms: durationMs,
      ...(res.error
        ? { transport_error: redactString(String(res.error.message ?? "")).slice(0, 300) }
        : describeResult(res.result)),
    };

    const outcomeEvent = buildEvent(this.cfg, {
      upstream: resolved.upstream,
      tool: resolved.original,
      args,
      phase: "outcome",
      status: failed ? "failure" : "success",
      callId,
      detail,
    });
    this.auditAsync(outcomeEvent);

    // 4. Return upstream's answer verbatim (minus its internal id).
    if (res.error) {
      return this.send(toolError(msg.id, `Upstream error: ${res.error.message}`));
    }
    this.send({ jsonrpc: "2.0", id: msg.id, result: res.result });
  }

  async handleResourceRead(msg) {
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
      const res = await up.request("resources/read", { ...msg.params, uri: realUri });
      if (res.error) continue;
      this.auditAsync(
        buildEvent(this.cfg, {
          upstream: up.name,
          tool: "resources/read",
          args: { uri: realUri },
          phase: "outcome",
          status: "success",
          callId: randomUUID(),
          detail: {
            session_id: this.sessionId,
            resource_uri: redactString(realUri).slice(0, 300),
            result_parts: Array.isArray(res.result?.contents) ? res.result.contents.length : 0,
          },
        }),
      );
      return this.send({ jsonrpc: "2.0", id: msg.id, result: res.result });
    }
    this.send(rpcError(msg.id, -32002, `Resource not found: ${uri}`));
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

  async handleHostMessage(msg) {
    // Notifications: forward downstream, no reply.
    if (isNotification(msg)) {
      if (msg.method === "notifications/initialized") {
        this.initialized = true;
        return;
      }
      for (const up of this.upstreams.values()) up.notify(msg.method, msg.params);
      return;
    }

    if (!isRequest(msg)) return;

    switch (msg.method) {
      case "initialize": {
        await this.handshakeUpstreams(msg.params);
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
              `Tool calls are proxied through AgentLedger (mode: ${this.cfg.mode}) and ` +
              `recorded to a tamper-evident audit trail. Upstream servers: ${upstreamNames}. ` +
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
        return this.handleToolCall(msg);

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
        return this.handleResourceRead(msg);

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
        if (!up) return this.send(rpcError(msg.id, -32602, `Unknown prompt "${name}"`));
        const res = await up.request("prompts/get", {
          ...msg.params,
          name: name.slice(idx + NS_SEP.length),
        });
        return res.error
          ? this.send(rpcError(msg.id, res.error.code ?? -32603, res.error.message))
          : this.send({ jsonrpc: "2.0", id: msg.id, result: res.result });
      }

      default:
        return this.send(rpcError(msg.id, -32601, `Method not supported: ${msg.method}`));
    }
  }

  async shutdown() {
    // Give in-flight audit writes a moment so the tail of a session isn't lost.
    await Promise.race([
      Promise.allSettled([...this.pendingWrites]),
      new Promise((r) => setTimeout(r, 2000)),
    ]);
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

  if (!cfg.hasSink) {
    if (cfg.mode === "enforce") {
      // Enforce means "no unlogged actions". With nowhere to write, every call
      // would be refused; failing at startup says so once instead of failing
      // every tool call with the same message.
      warn(
        "FATAL: enforce mode needs somewhere to record events. Set " +
          "AGENTLEDGER_LOG_FILE for a local audit file, or AGENTLEDGER_URL / " +
          "_ORG_ID / _API_KEY for a hosted one.",
      );
      process.exit(1);
    }
    warn(
      "No audit sink configured — proxying WITHOUT recording anything. Set " +
        "AGENTLEDGER_LOG_FILE=./agent-audit.jsonl to keep a local record.",
    );
  } else if (!cfg.remote) {
    warn(
      `Recording to ${cfg.logFile} (local only). Policy comes from the config ` +
        "file; approval gates need a hosted backend.",
    );
  }

  const gateway = new Gateway(cfg, upstreamSpecs);
  await gateway.start();

  debug(
    `mode=${cfg.mode} upstreams=${upstreamSpecs.map((s) => s.name).join(",")} ` +
      `blockSecrets=${cfg.blockSecrets} deny=${cfg.denyTools.join("|") || "none"}`,
  );

  const rl = createInterface({ input: process.stdin });
  // Serialize host messages so ordering (and the enforce-mode pre-log) is
  // deterministic; upstream calls still run to completion individually.
  let chain = Promise.resolve();
  rl.on("line", (line) => {
    if (!line.trim()) return;
    if (Buffer.byteLength(line, "utf8") > MAX_LINE_BYTES) {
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
    chain = chain
      .then(() => gateway.handleHostMessage(msg))
      .catch((e) => {
        warn(`handler error: ${e?.message ?? e}`);
        if (isRequest(msg)) {
          gateway.send(rpcError(msg.id, -32603, "Internal gateway error"));
        }
      });
  });

  const close = async () => {
    await gateway.shutdown();
    process.exit(0);
  };
  rl.on("close", close);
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
};
