#!/usr/bin/env node
/**
 * Offline test suite for the AgentLedger MCP gateway.
 *
 *   node integrations/mcp-gateway/test-gateway.mjs
 *
 * Spawns the real gateway binary with a real (mock) upstream MCP server and a
 * local capture server standing in for /api/ingest, then drives it over stdio
 * exactly as a host would. No AgentLedger instance or database required.
 *
 * The important assertions are the negative ones: tool RESULTS and resource
 * bodies must never appear in what the gateway sends to the audit trail.
 */

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const GATEWAY = join(HERE, "agentledger-gateway.mjs");
const MOCK = join(HERE, "fixtures", "mock-upstream.mjs");

let failures = 0;
const check = (name, cond, extra) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${name}`);
  if (!cond) {
    failures++;
    if (extra !== undefined) console.log(`      ${String(extra).slice(0, 400)}`);
  }
};
const section = (t) => console.log(`\n— ${t} —`);

// ── Capture server (stands in for /api/ingest) ──────────────────────────────

/**
 * `failRequests` fails ingest only. `policy` is what GET /api/policy serves:
 * an object ({ rules, controls, version }) or "fail" for a 500. Policy fetches
 * are counted in `policyHits`, not mixed into `received`.
 */
function startCapture({ failRequests = false, policy } = {}) {
  const received = [];
  const policyHits = { n: 0 };
  const feed = policy ?? { rules: [], controls: {}, version: "sha256:testpolicy" };
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (req.url?.startsWith("/api/policy")) {
        policyHits.n++;
        if (feed === "fail") {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end('{"error":"policy down"}');
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(feed));
        return;
      }
      received.push({
        url: req.url,
        auth: req.headers.authorization,
        userAgent: req.headers["user-agent"],
        body: (() => {
          try {
            return JSON.parse(body);
          } catch {
            return { unparseable: body };
          }
        })(),
      });
      if (failRequests) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end('{"error":"nope"}');
        return;
      }
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end('{"ok":true,"id":"test"}');
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () =>
      resolve({ server, received, policyHits, port: server.address().port }),
    );
  });
}

// ── Gateway harness ─────────────────────────────────────────────────────────

function makeConfig(upstreams) {
  const dir = mkdtempSync(join(tmpdir(), "agl-gw-"));
  const path = join(dir, "gateway.config.json");
  writeFileSync(path, JSON.stringify({ mcpServers: upstreams }, null, 2));
  return path;
}

class Host {
  constructor(child) {
    this.child = child;
    this.nextId = 1;
    this.pending = new Map();
    this.notifications = [];
    this.stdoutLines = [];
    this.stderr = "";

    createInterface({ input: child.stdout }).on("line", (line) => {
      if (!line.trim()) return;
      this.stdoutLines.push(line);
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        return; // recorded raw; purity test will catch it
      }
      if (msg.id != null && this.pending.has(msg.id)) {
        const { resolve, timer } = this.pending.get(msg.id);
        clearTimeout(timer);
        this.pending.delete(msg.id);
        resolve(msg);
      } else if (msg.method) {
        this.notifications.push(msg);
      }
    });
    child.stderr.on("data", (d) => (this.stderr += d.toString()));
  }

  request(method, params, timeoutMs = 15000) {
    const id = this.nextId++;
    return new Promise((resolve) => {
      const timer = setTimeout(
        () => {
          this.pending.delete(id);
          resolve({ error: { message: `host timeout waiting for ${method}` } });
        },
        timeoutMs,
      );
      this.pending.set(id, { resolve, timer });
      this.child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) })}\n`,
      );
    });
  }

  notify(method, params) {
    this.child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", method, ...(params ? { params } : {}) })}\n`,
    );
  }

  raw(text) {
    this.child.stdin.write(`${text}\n`);
  }

  async close() {
    this.child.stdin.end();
    await new Promise((r) => {
      this.child.on("exit", r);
      setTimeout(() => {
        try {
          this.child.kill();
        } catch {
          /* gone */
        }
        r();
      }, 2000);
    });
  }
}

function startGateway({ port, env = {}, upstreams }) {
  const configPath = makeConfig(
    upstreams ?? {
      alpha: { command: process.execPath, args: [MOCK], env: { MOCK_NAME: "alpha" } },
    },
  );
  const child = spawn(process.execPath, [GATEWAY], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      AGENTLEDGER_GATEWAY_CONFIG: configPath,
      AGENTLEDGER_URL: port ? `http://127.0.0.1:${port}` : "",
      AGENTLEDGER_ORG_ID: port ? "00000000-0000-0000-0000-0000000000ab" : "",
      AGENTLEDGER_API_KEY: port ? "agl_live_testkey000000000000000000" : "",
      AGENTLEDGER_ACTOR: "tester@example.com",
      AGENTLEDGER_DEBUG: "",
      // Never the developer's own ~/.ovelin/spool.
      AGENTLEDGER_SPOOL_DIR: join(dirname(configPath), "spool"),
      ...env,
    },
  });
  return new Host(child);
}

const settle = (ms = 350) => new Promise((r) => setTimeout(r, ms));

// ── Tests ───────────────────────────────────────────────────────────────────

async function main() {
  // ═══ Protocol correctness ═══
  section("protocol");
  {
    const cap = await startCapture();
    const host = startGateway({ port: cap.port });

    const init = await host.request("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "test-host", version: "1" },
    });
    check("initialize returns a result", !!init.result, JSON.stringify(init));
    check(
      "advertises tools capability",
      !!init.result?.capabilities?.tools,
      JSON.stringify(init.result?.capabilities),
    );
    check(
      "serverInfo identifies the gateway",
      init.result?.serverInfo?.name === "agentledger-gateway",
    );
    check(
      "instructions mention the audit mode",
      /audit trail/i.test(init.result?.instructions ?? ""),
    );
    host.notify("notifications/initialized");

    const tools = await host.request("tools/list");
    const names = (tools.result?.tools ?? []).map((t) => t.name);
    check("tools are namespaced by upstream", names.includes("alpha__echo"), names.join(","));
    check("all upstream tools are republished", names.length === 3, names.join(","));
    check(
      "tool schemas are preserved",
      tools.result?.tools?.find((t) => t.name === "alpha__echo")?.inputSchema?.type === "object",
    );

    const called = await host.request("tools/call", {
      name: "alpha__echo",
      arguments: { text: "hello" },
    });
    check(
      "tool call routes to the upstream and returns its result",
      called.result?.content?.[0]?.text === "alpha:hello",
      JSON.stringify(called),
    );

    // Regression: the upstream must receive its OWN tool name, not our
    // namespaced alias. A permissive mock once hid this — read_file silently
    // fell through to the echo branch and returned the wrong result.
    const routed = await host.request("tools/call", {
      name: "alpha__read_file",
      arguments: { path: "/x.txt" },
    });
    check(
      "upstream receives its own tool name, not the namespaced alias",
      routed.result?.isError !== true &&
        /SUPER_SECRET_FILE_BODY/.test(routed.result?.content?.[0]?.text ?? ""),
      JSON.stringify(routed.result),
    );

    const ping = await host.request("ping");
    check("ping answered", !!ping.result);

    const unknown = await host.request("tools/call", { name: "alpha__nope", arguments: {} });
    check("unknown tool returns a tool error, not a crash", unknown.result?.isError === true);

    const badMethod = await host.request("does/not/exist");
    check("unsupported method returns -32601", badMethod.error?.code === -32601);

    // stdout must contain ONLY valid JSON-RPC — a stray print corrupts the host.
    const allValid = host.stdoutLines.every((l) => {
      try {
        const m = JSON.parse(l);
        return m.jsonrpc === "2.0";
      } catch {
        return false;
      }
    });
    check("stdout carries only valid JSON-RPC frames", allValid);

    await settle();
    check("audit events were sent", cap.received.length >= 1, `got ${cap.received.length}`);
    // Assert against the specific event, not "the last one" — ordering changes
    // whenever a test is added above.
    const echoReq = cap.received.find((r) => r.body?.action === "mcp:alpha/echo");
    const ev = echoReq?.body;
    check("ingest called with the org path", /\/api\/ingest\//.test(echoReq?.url ?? ""));
    check(
      "API key sent as a bearer header",
      (echoReq?.auth ?? "").startsWith("Bearer agl_live_"),
    );
    check("source identifies the gateway", ev?.source === "mcp_gateway");
    check(
      "action names upstream and tool",
      ev?.action === "mcp:alpha/echo",
      cap.received.map((r) => r.body?.action).join(","),
    );
    check("actor recorded", ev?.actor === "tester@example.com");
    check("outcome recorded", ev?.outcome === "success");
    check("duration recorded", typeof ev?.metadata?.duration_ms === "number");

    await host.close();
    cap.server.close();
  }

  // ═══ Result confidentiality ═══
  section("results are never logged");
  {
    const cap = await startCapture();
    const host = startGateway({ port: cap.port });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");

    const res = await host.request("tools/call", {
      name: "alpha__read_file",
      arguments: { path: "/tmp/customers.csv" },
    });
    check(
      "model still receives the full result",
      /SUPER_SECRET_FILE_BODY/.test(res.result?.content?.[0]?.text ?? ""),
    );

    await settle();
    const wire = JSON.stringify(cap.received);
    check("result body never reaches the audit trail", !wire.includes("SUPER_SECRET_FILE_BODY"), wire);
    check("secret inside the result is not logged", !wire.includes("sk-mockliveKEY0123456789abcd"));

    const ev = cap.received.at(-1)?.body;
    check("result size is recorded instead", typeof ev?.metadata?.result_bytes === "number");
    check("result kind is recorded", ev?.metadata?.result_kind === "text");
    check(
      "argument path is retained for audit value",
      JSON.stringify(ev?.metadata?.arguments).includes("customers.csv"),
    );
    check(
      "sensitive path classified",
      Array.isArray(ev?.data_accessed) && ev.data_accessed.includes("customer_pii"),
      JSON.stringify(ev?.data_accessed),
    );

    // Resource bodies are data access too, and equally must not be stored.
    await host.request("resources/read", { uri: "alpha__file:///notes.txt" });
    await settle();
    const wire2 = JSON.stringify(cap.received);
    check("resource body never reaches the audit trail", !wire2.includes("RESOURCE_BODY_SECRET"));
    check(
      "resource read is recorded",
      cap.received.some((r) => r.body?.action === "mcp:alpha/resources/read"),
    );

    await host.close();
    cap.server.close();
  }

  // ═══ Argument redaction ═══
  section("argument redaction");
  {
    const cap = await startCapture();
    const host = startGateway({ port: cap.port });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");

    await host.request("tools/call", {
      name: "alpha__echo",
      arguments: {
        text: "deploy with sk-live1234567890abcdefgh and https://api.co/v1?api_key=zzzz9999",
        api_key: "agl_live_shouldneverappear0000000",
        nested: { authorization: "Bearer abcdef123456", safe: "keep-me" },
      },
    });
    await settle();
    const wire = JSON.stringify(cap.received);
    check("openai-style key redacted", !wire.includes("sk-live1234567890abcdefgh"), wire);
    check("credential field redacted", !wire.includes("agl_live_shouldneverappear0000000"));
    check("nested authorization redacted", !wire.includes("abcdef123456"));
    check("query-string token redacted", !wire.includes("zzzz9999"));
    check("non-secret sibling preserved", wire.includes("keep-me"));

    await host.close();
    cap.server.close();
  }

  // ═══ Policy enforcement ═══
  section("policy");
  {
    const cap = await startCapture();
    const host = startGateway({
      port: cap.port,
      env: { AGENTLEDGER_DENY_TOOLS: "alpha__boom", AGENTLEDGER_BLOCK_SECRETS: "1" },
    });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");

    const denied = await host.request("tools/call", { name: "alpha__boom", arguments: {} });
    check("deny-listed tool is blocked", denied.result?.isError === true);
    check(
      "refusal explains the policy",
      /deny list/i.test(denied.result?.content?.[0]?.text ?? ""),
      denied.result?.content?.[0]?.text,
    );

    const withSecret = await host.request("tools/call", {
      name: "alpha__echo",
      arguments: { text: "here is sk-live1234567890abcdefgh" },
    });
    check("call carrying a live secret is blocked", withSecret.result?.isError === true);
    check(
      "secret refusal is actionable",
      /credential/i.test(withSecret.result?.content?.[0]?.text ?? ""),
    );

    await settle();
    const blockedEvents = cap.received.filter((r) => r.body?.metadata?.blocked === true);
    check("blocked calls are still audited", blockedEvents.length === 2, `${blockedEvents.length}`);
    check("blocked events record failure", blockedEvents.every((e) => e.body.outcome === "failure"));
    const blockedWire = JSON.stringify(blockedEvents);
    check("blocked event does not leak the secret", !blockedWire.includes("sk-live1234567890abcdefgh"));

    const allowed = await host.request("tools/call", {
      name: "alpha__echo",
      arguments: { text: "clean" },
    });
    check("clean call still passes through", allowed.result?.content?.[0]?.text === "alpha:clean");

    await host.close();
    cap.server.close();
  }

  // ═══ Enforce mode ═══
  section("enforce mode");
  {
    // Ingest is failing → enforce mode must refuse to execute anything.
    const cap = await startCapture({ failRequests: true });
    const host = startGateway({ port: cap.port, env: { AGENTLEDGER_MODE: "enforce" } });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");

    const res = await host.request("tools/call", {
      name: "alpha__echo",
      arguments: { text: "should not run" },
    });
    check("enforce mode blocks when the audit write fails", res.result?.isError === true);
    check(
      "refusal names enforce mode",
      /enforce mode/i.test(res.result?.content?.[0]?.text ?? ""),
      res.result?.content?.[0]?.text,
    );
    check(
      "intent was attempted before execution",
      cap.received.some((r) => r.body?.metadata?.phase === "intent"),
    );

    await host.close();
    cap.server.close();
  }
  {
    // Ingest healthy → enforce mode records intent AND outcome, call proceeds.
    const cap = await startCapture();
    const host = startGateway({ port: cap.port, env: { AGENTLEDGER_MODE: "enforce" } });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");

    const res = await host.request("tools/call", {
      name: "alpha__echo",
      arguments: { text: "ok" },
    });
    check("enforce mode allows the call when logging succeeds", res.result?.content?.[0]?.text === "alpha:ok");
    await settle();
    const phases = cap.received.map((r) => r.body?.metadata?.phase);
    check("intent event written", phases.includes("intent"));
    check("outcome event written", phases.includes("outcome"));
    const ids = cap.received.map((r) => r.body?.metadata?.call_id).filter(Boolean);
    check("intent and outcome share a call_id", new Set(ids).size < ids.length);

    await host.close();
    cap.server.close();
  }

  // ═══ Central policy, end to end ═══
  section("central policy on real names");
  {
    // Rules exactly as the dashboard tells people to write them.
    const cap = await startCapture({
      policy: {
        rules: [
          { id: "r1", name: "No echo", tool_pattern: "alpha:echo", action: "deny", priority: 10 },
          { id: "r2", name: "No reads of notes", tool_pattern: "alpha:resources/read", action: "deny", priority: 20 },
        ],
        controls: {},
        version: "sha256:v1",
      },
    });
    const host = startGateway({ port: cap.port });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");

    // echo succeeds on its own, so a refusal here can only come from policy.
    const denied = await host.request("tools/call", { name: "alpha__echo", arguments: { text: "should not run" } });
    check("server:tool deny rule blocks the namespaced tool", denied.result?.isError === true, JSON.stringify(denied));
    check("refusal names the rule", /No echo/.test(denied.result?.content?.[0]?.text ?? ""));
    check("the upstream never ran", !JSON.stringify(denied).includes("alpha:should not run"));

    const ok = await host.request("tools/call", { name: "alpha__read_file", arguments: { path: "/tmp/x" } });
    check("other tools still pass", /SUPER_SECRET_FILE_BODY/.test(ok.result?.content?.[0]?.text ?? ""));

    const read = await host.request("resources/read", { uri: "alpha__file:///notes.txt" });
    check("resources/read is gated by policy", Boolean(read.error), JSON.stringify(read));
    check("resource body was not returned", !JSON.stringify(read).includes("RESOURCE_BODY_SECRET"));

    await settle();
    const blocked = cap.received.filter((r) => r.body?.metadata?.blocked === true);
    check("both refusals are audited", blocked.length === 2, `${blocked.length}`);
    check(
      "every event names the policy version",
      cap.received.length > 0 && cap.received.every((r) => r.body?.metadata?.policy_version === "sha256:v1"),
      JSON.stringify(cap.received.map((r) => r.body?.metadata?.policy_version)),
    );
    check("refusals record the rule", blocked.every((r) => typeof r.body?.metadata?.policy_rule === "string"));

    await host.close();
    cap.server.close();
  }
  {
    // The org-wide halt stops every path, not only tools/call.
    const cap = await startCapture({ policy: { rules: [], controls: { halted: true, halt_reason: "drill" }, version: "sha256:h" } });
    const host = startGateway({ port: cap.port });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");

    const call = await host.request("tools/call", { name: "alpha__echo", arguments: { text: "x" } });
    const read = await host.request("resources/read", { uri: "alpha__file:///notes.txt" });
    check("halt blocks tool calls", call.result?.isError === true);
    check("halt blocks resource reads", Boolean(read.error) && /halted/i.test(read.error?.message ?? ""), JSON.stringify(read));

    await host.close();
    cap.server.close();
  }
  {
    // Enforce mode, ingest healthy, policy feed down from the start: refuse.
    const cap = await startCapture({ policy: "fail" });
    const host = startGateway({ port: cap.port, env: { AGENTLEDGER_MODE: "enforce" } });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");

    const res = await host.request("tools/call", { name: "alpha__echo", arguments: { text: "should not run" } });
    check("enforce mode refuses while policy has never loaded", res.result?.isError === true, JSON.stringify(res));
    check("refusal says the policy could not be loaded", /policy could not be loaded/i.test(res.result?.content?.[0]?.text ?? ""));
    check("the policy feed was actually tried", cap.policyHits.n > 0);
    check("nothing reached the upstream", !JSON.stringify(res).includes("alpha:should not run"));

    await host.close();
    cap.server.close();
  }

  // ═══ Availability / failure handling ═══
  section("resilience");
  {
    // Monitor mode with the audit endpoint down: calls must still work.
    const host = startGateway({ port: 1 /* nothing listening */ });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await host.request("tools/list");
    const res = await host.request("tools/call", {
      name: "alpha__echo",
      arguments: { text: "still works" },
    });
    check(
      "monitor mode never blocks on a dead audit endpoint",
      res.result?.content?.[0]?.text === "alpha:still works",
      JSON.stringify(res),
    );
    await host.close();
  }
  {
    // Upstream dies mid-session: gateway must answer, not hang.
    const cap = await startCapture();
    const host = startGateway({
      port: cap.port,
      upstreams: {
        alpha: {
          command: process.execPath,
          args: [MOCK],
          env: { MOCK_NAME: "alpha", MOCK_CRASH: "1" },
        },
      },
    });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    await settle(400);
    const res = await host.request("tools/call", { name: "alpha__echo", arguments: {} }, 8000);
    check("dead upstream produces an error, not a hang", !!res.result || !!res.error, JSON.stringify(res));
    await host.close();
    cap.server.close();
  }
  {
    const host = startGateway({ port: 0, env: { AGENTLEDGER_ALLOW_UNLOGGED: "1" } });
    host.raw("this is not json");
    host.raw('{"jsonrpc":"2.0","id":99,"method":"ping"}');
    const ok = await new Promise((resolve) => {
      const t = setTimeout(() => resolve(false), 5000);
      const iv = setInterval(() => {
        if (host.stdoutLines.some((l) => l.includes('"id":99'))) {
          clearInterval(iv);
          clearTimeout(t);
          resolve(true);
        }
      }, 50);
    });
    check("malformed input is dropped without killing the session", ok);
    await host.close();
  }

  // ═══ Multiple upstreams ═══
  section("multi-upstream routing");
  {
    const cap = await startCapture();
    const host = startGateway({
      port: cap.port,
      upstreams: {
        alpha: { command: process.execPath, args: [MOCK], env: { MOCK_NAME: "alpha" } },
        beta: { command: process.execPath, args: [MOCK], env: { MOCK_NAME: "beta" } },
      },
    });
    await host.request("initialize", { protocolVersion: "2024-11-05", capabilities: {} });
    host.notify("notifications/initialized");
    const tools = await host.request("tools/list");
    const names = (tools.result?.tools ?? []).map((t) => t.name);
    check("tools from both upstreams are exposed", names.includes("alpha__echo") && names.includes("beta__echo"));
    check("colliding tool names stay distinct", new Set(names).size === names.length);

    const a = await host.request("tools/call", { name: "alpha__echo", arguments: { text: "x" } });
    const b = await host.request("tools/call", { name: "beta__echo", arguments: { text: "x" } });
    check("alpha routed correctly", a.result?.content?.[0]?.text === "alpha:x");
    check("beta routed correctly", b.result?.content?.[0]?.text === "beta:x");

    await settle();
    const servers = new Set(cap.received.map((r) => r.body?.metadata?.upstream_server));
    check("audit records which upstream served the call", servers.has("alpha") && servers.has("beta"));

    await host.close();
    cap.server.close();
  }

  // ═══ Configuration safety ═══
  section("configuration safety");
  {
    const child = spawn(process.execPath, [GATEWAY], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, AGENTLEDGER_GATEWAY_CONFIG: "" },
    });
    let err = "";
    child.stderr.on("data", (d) => (err += d));
    const code = await new Promise((r) => child.on("exit", r));
    check("missing config is fatal, not silently unlogged", code === 1, `exit=${code}`);
    check("failure explains what is missing", /AGENTLEDGER_GATEWAY_CONFIG/.test(err), err);
  }
  {
    const cfg = makeConfig({ "bad name!": { command: "echo" } });
    const child = spawn(process.execPath, [GATEWAY], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, AGENTLEDGER_GATEWAY_CONFIG: cfg },
    });
    let err = "";
    child.stderr.on("data", (d) => (err += d));
    const code = await new Promise((r) => child.on("exit", r));
    check("invalid upstream name rejected", code === 1 && /Invalid upstream name/.test(err), err);
  }
  {
    const cfg = makeConfig({ alpha: { command: process.execPath, args: [MOCK] } });
    const child = spawn(process.execPath, [GATEWAY], {
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        AGENTLEDGER_GATEWAY_CONFIG: cfg,
        AGENTLEDGER_MODE: "enforce",
        AGENTLEDGER_URL: "",
        AGENTLEDGER_ORG_ID: "",
        AGENTLEDGER_API_KEY: "",
      },
    });
    let err = "";
    child.stderr.on("data", (d) => (err += d));
    const code = await new Promise((r) => child.on("exit", r));
    check("enforce mode refuses to start unconfigured", code === 1, `exit=${code}`);
    check("enforce failure names the missing credentials", /OVELIN_URL, OVELIN_ORG_ID, OVELIN_API_KEY not set/.test(err), err);
  }
  {
    const cfg = makeConfig({ alpha: { command: process.execPath, args: [MOCK] } });
    const child = spawn(process.execPath, [GATEWAY], {
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        AGENTLEDGER_GATEWAY_CONFIG: cfg,
        AGENTLEDGER_URL: "http://example.com",
        AGENTLEDGER_ORG_ID: "x",
        AGENTLEDGER_API_KEY: "y",
      },
    });
    let err = "";
    child.stderr.on("data", (d) => (err += d));
    const code = await new Promise((r) => child.on("exit", r));
    check("plaintext http to a remote host is refused", code === 1 && /https/i.test(err), err);
  }

  console.log(
    failures === 0
      ? "\nALL GATEWAY CHECKS PASSED"
      : `\n${failures} CHECK(S) FAILED`,
  );
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error("ERROR:", e);
  process.exit(1);
});
