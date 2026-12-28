#!/usr/bin/env node
/**
 * "A call is recorded, or it does not run".
 *
 *   node integrations/mcp-gateway/test-record-or-stop.mjs
 *
 * Drives the real gateway over stdio against a stand-in for Ovelin whose
 * answers each case chooses, and counts what the upstream ACTUALLY executed.
 * Nothing leaves this machine.
 */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { __test } from "./agentledger-gateway.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ORG = "00000000-0000-0000-0000-0000000000ab";
const ORG_KEY = "agl_live_" + "0".repeat(24);
const AGENT_KEY = "agl_agent_" + "0".repeat(24);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 12_000) => {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(25)) if (await f()) return true;
  return false;
};
const json = (status, data) => ({ status, type: "application/json", body: JSON.stringify(data) });
const STORED = json(201, { ok: true, id: "x" });
const POLICY = (rules = [], controls = {}) =>
  json(200, { rules, controls: { halted: false, ...controls }, version: "sha256:t" });
const REFUSED = json(401, { error: "Invalid API key" });
const CHALLENGE = { status: 403, type: "text/html", body: "<html>Security Checkpoint</html>" };

let failures = 0;
const cases = [];
const suite = (name, run) => cases.push({ name, run });

/** answers.{policy,ingest,open,poll} are functions of the request; change them mid-test. */
async function ovelin(answers = {}) {
  const o = {
    events: [],
    withdrawn: 0,
    answers: {
      policy: () => POLICY(),
      ingest: () => STORED,
      open: () => json(201, { id: "a1" }),
      poll: () => json(200, { status: "pending" }),
      withdraw: () => (o.withdrawn++, json(200, { ok: true })),
      ...answers,
    },
  };
  o.server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const body = raw ? JSON.parse(raw) : undefined;
      const kind = req.url.startsWith("/api/policy")
        ? "policy"
        : req.url.startsWith("/api/ingest")
          ? "ingest"
          : req.method === "POST"
            ? "open"
            : req.method === "DELETE"
              ? "withdraw"
              : "poll";
      const a = o.answers[kind](body, raw);
      if (kind === "ingest" && a.status === 201) o.events.push(body);
      res.writeHead(a.status, { "content-type": a.type });
      res.end(a.body);
    });
  });
  await new Promise((r) => o.server.listen(0, "127.0.0.1", r));
  o.url = `http://127.0.0.1:${o.server.address().port}`;
  o.of = (phase) => o.events.filter((e) => e.metadata?.phase === phase);
  return o;
}

function gateway(o, { key = ORG_KEY, mode = "monitor", env = {}, spool, rules } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "agl-ros-"));
  const log = join(dir, "calls");
  writeFileSync(log, "");
  const config = join(dir, "c.json");
  const up = { command: process.execPath, args: [join(HERE, "fixtures", "mock-upstream.mjs")], env: { MOCK_CALL_LOG: log, MOCK_EXTRA_TOOLS: "1" } };
  writeFileSync(config, JSON.stringify({ mcpServers: { up }, ...(rules ? { policy: { rules } } : {}) }));
  const g = { spool: spool ?? join(dir, "spool"), stderr: "", replies: new Map(), next: 1 };
  // Only what an MCP host passes on, plus this server's own "env" block. HOME
  // is a temporary folder, so nothing is written to the developer's own.
  const child = spawn(process.execPath, [join(HERE, "agentledger-gateway.mjs")], {
    env: {
      PATH: process.env.PATH,
      HOME: dir,
      OVELIN_GATEWAY_CONFIG: config,
      OVELIN_SPOOL_DIR: g.spool,
      ...(o ? { OVELIN_URL: o.url, OVELIN_ORG_ID: ORG, OVELIN_API_KEY: key } : {}),
      OVELIN_MODE: mode,
      OVELIN_POLICY_REFRESH_MS: "100",
      OVELIN_APPROVAL_POLL_MS: "100",
      OVELIN_TIMEOUT_MS: "3000",
      OVELIN_ACTOR: "t@example.test",
      ...env,
    },
  });
  g.exit = new Promise((r) => child.on("exit", (code) => r(code)));
  child.stderr.on("data", (d) => (g.stderr += d));
  child.stdin.on("error", () => {});
  createInterface({ input: child.stdout }).on("line", (l) => {
    const m = JSON.parse(l);
    if (m.id != null) g.replies.set(m.id, m);
  });
  g.raw = (m) => child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...m })}\n`);
  g.send = (method, params) => {
    const id = g.next++;
    g.raw({ id, method, params });
    return id;
  };
  g.reply = async (id) => {
    await until(() => g.replies.has(id));
    return g.replies.get(id);
  };
  g.init = async () => {
    const r = await g.reply(g.send("initialize", {}));
    await g.reply(g.send("tools/list", {}));
    return r;
  };
  g.call = (name = "echo", args = { text: "hi" }) =>
    g.reply(g.send("tools/call", { name: `up__${name}`, arguments: args }));
  g.log = () => readFileSync(log, "utf8");
  g.ran = () => g.log().split("\n").filter((l) => l && !l.startsWith("cancelled")).length;
  g.blocked = (r) => r?.result?.isError === true && /Blocked by AgentLedger/.test(r.result.content[0].text);
  g.close = () => {
    child.stdin.end();
    return g.exit;
  };
  g.kill = (sig) => {
    child.kill(sig);
    return g.exit;
  };
  return g;
}

for (const mode of ["monitor", "enforce"]) {
  suite(`agent key, as documented (${mode}): every call is on the record`, async (ok) => {
    // The server's rule before 1.3.0: null is not a string.
    const o = await ovelin({
      ingest: (b) =>
        "agent_name" in b && typeof b.agent_name !== "string" ? json(422, { error: "agent_name: expected string" }) : STORED,
    });
    const g = gateway(o, { key: AGENT_KEY, mode, env: { OVELIN_AGENT: "Old name" } });
    await g.init();
    for (let i = 0; i < 3; i++) await g.call();
    ok("3 calls ran", g.ran() === 3, g.ran());
    ok("3 outcomes stored", await until(() => o.of("outcome").length === 3), o.events.length);
    ok("no name is sent: the key names the agent", o.events.every((e) => !("agent_name" in e)));
    ok("a configured name is ignored, and that is said", /OVELIN_AGENT is ignored/.test(g.stderr), g.stderr);
    await g.close();
  });

  suite(`revoked key (${mode}): the agent stops, and resumes only when recorded`, async (ok) => {
    const o = await ovelin();
    const g = gateway(o, { mode });
    await g.init();
    await g.call();
    o.answers.policy = () => REFUSED;
    o.answers.ingest = () => REFUSED;
    await sleep(150);
    const r = await g.call();
    ok("the call is blocked", g.blocked(r), JSON.stringify(r));
    ok("the reason names the key", /refused this gateway's API key/.test(r.result.content[0].text));
    await g.call();
    ok("nothing more ran", g.ran() === 1, g.ran());
    ok("the operator is told once", (g.stderr.match(/STOPPED/g) ?? []).length === 1, g.stderr);
    o.answers.policy = () => POLICY();
    ok("still blocked while records are refused", g.blocked(await g.call()) && g.ran() === 1, g.ran());
    o.answers.ingest = () => STORED;
    const back = await g.call();
    ok("resumes once a record is accepted", !g.blocked(back) && g.ran() === 2, JSON.stringify(back));
    ok("that call's intent was stored first", o.of("intent").length >= 1);
    await g.close();
  });
}

suite("a retired agent or suspended organization (403) stops it too", async (ok) => {
  const o = await ovelin({ policy: () => json(403, { error: "This agent is retired" }) });
  const g = gateway(o, { key: AGENT_KEY });
  const init = await g.init();
  ok("the host is told at the start", /Tool calls are blocked/.test(init.result.instructions), init.result.instructions);
  ok("blocked", g.blocked(await g.call()) && g.ran() === 0);
  await g.close();
});

suite("an outage or a bot challenge is not a refusal: calls run, records arrive later", async (ok) => {
  const o = await ovelin();
  const g = gateway(o);
  await g.init();
  o.answers.policy = o.answers.ingest = () => CHALLENGE;
  await sleep(150);
  await g.call();
  o.answers.policy = o.answers.ingest = () => json(503, { error: "later" });
  await g.call();
  await g.call();
  ok("3 calls ran", g.ran() === 3, g.ran());
  ok("none stored yet", o.events.length === 0);
  ok("the outage is announced once", (g.stderr.match(/did not store a record/g) ?? []).length === 1, g.stderr);
  o.answers.policy = () => POLICY();
  o.answers.ingest = () => STORED;
  ok("all 3 records arrive", await until(() => o.of("outcome").length === 3), o.events.length);
  ok("each once", new Set(o.events.map((e) => e.metadata.call_id)).size === 3);
  await g.close();
});

suite("a record not accepted as it is goes in without its arguments", async (ok) => {
  const o = await ovelin({ ingest: (b) => (b.metadata.arguments?.omitted ? STORED : json(422, { error: "bad" })) });
  const g = gateway(o);
  await g.init();
  await g.call();
  ok("stored", await until(() => o.events.length === 1));
  const m = o.events[0].metadata;
  ok("says so, with size and digest", m.arguments.bytes > 0 && /^[0-9a-f]{64}$/.test(m.arguments.sha256), JSON.stringify(m));
  ok("tool and call are kept", m.tool_name === "echo" && Boolean(m.call_id));
  ok("the next call still runs", !g.blocked(await g.call()) && g.ran() === 2);
  await g.close();
});

suite("records rejected in every form stop the agent", async (ok) => {
  const o = await ovelin({ ingest: () => json(422, { error: "no" }) });
  const g = gateway(o);
  await g.init();
  await g.call();
  await until(() => /STOPPED/.test(g.stderr));
  ok("the next call is blocked", g.blocked(await g.call()) && g.ran() === 1, g.ran());
  o.answers.ingest = () => STORED;
  ok("resumes when they are accepted", !g.blocked(await g.call()) && g.ran() === 2);
  ok("the hole is on the record", await until(() => o.events.some((e) => e.metadata.records_lost >= 1)), o.events.length);
  await g.close();
});

suite("a web page answering 200 is not a stored record", async (ok) => {
  const o = await ovelin({ ingest: () => ({ status: 200, type: "text/html", body: "<html>Welcome</html>" }) });
  const g = gateway(o, { mode: "enforce" });
  await g.init();
  ok("enforce refuses", g.blocked(await g.call()) && g.ran() === 0);
  await g.close();
});

suite("half an emoji is repaired before it is sent", async (ok) => {
  let sent = "";
  const o = await ovelin({ ingest: (_b, raw) => ((sent = raw), STORED) });
  const g = gateway(o);
  await g.init();
  await g.call("echo", { text: `${"x".repeat(511)}😀 tail` });
  await until(() => sent);
  ok("no lone surrogate", sent !== "" && !/\\ud83d(?!\\ude00)/i.test(sent), sent.slice(-200));
  await g.close();
});

for (const how of ["stdin closed", "SIGTERM"]) {
  suite(`stopped mid-call (${how}): the call is on the record as unknown`, async (ok) => {
    const o = await ovelin();
    const g = gateway(o);
    await g.init();
    g.send("tools/call", { name: "up__slow", arguments: { ms: 8000 } });
    await until(() => g.ran() === 1);
    await (how === "SIGTERM" ? g.kill("SIGTERM") : g.close());
    const out = o.of("outcome");
    ok("one outcome", out.length === 1, out.length);
    ok("unknown", out[0]?.outcome === "unknown" && out[0]?.metadata.gateway_stopped === true, JSON.stringify(out[0]));
  });
}

suite("stopped during an outage: records are kept and sent at the next start", async (ok) => {
  const o = await ovelin({ ingest: () => json(503, { error: "down" }) });
  const g = gateway(o);
  await g.init();
  await g.call();
  await g.call();
  await g.close();
  const files = () => (existsSync(g.spool) ? readdirSync(g.spool).filter((f) => f.startsWith("events-")) : []);
  ok("one file", files().length === 1, files());
  const path = join(g.spool, files()[0]);
  ok("only the owner can read it", (statSync(path).mode & 0o077) === 0 && (statSync(g.spool).mode & 0o077) === 0);
  ok("the key is in neither the file nor its name", !readFileSync(path, "utf8").includes(ORG_KEY) && !path.includes(ORG_KEY));
  o.answers.ingest = () => STORED;
  const other = gateway(o, { key: AGENT_KEY, spool: g.spool });
  await other.init();
  await other.close();
  ok("a gateway with another key leaves them alone", o.events.length === 0 && files().length === 1, o.events.length);
  const again = gateway(o, { spool: g.spool });
  await again.init();
  ok("both arrive", await until(() => o.of("outcome").length === 2), o.events.length);
  await again.close();
  ok("the file is gone", files().length === 0, files());
});

suite("no credentials: refuses to start, unless asked to proxy unrecorded", async (ok) => {
  const g = gateway(null);
  ok("exits 1", (await g.exit) === 1);
  ok("says what to do", /OVELIN_URL, OVELIN_ORG_ID, OVELIN_API_KEY not set/.test(g.stderr) && /"env" block/.test(g.stderr), g.stderr);
  const u = gateway(null, { env: { OVELIN_ALLOW_UNLOGGED: "1" } });
  const text = (await u.init()).result.instructions;
  ok("the host is told the truth", /WITHOUT being recorded/.test(text) && !/tamper-evident/.test(text), text);
  await u.close();
});

suite("a request without an id never reaches a tool", async (ok) => {
  const o = await ovelin({ policy: () => POLICY([{ id: "1", name: "no", tool_pattern: "*", action: "deny" }], { halted: true }) });
  const g = gateway(o, { mode: "enforce" });
  await g.init();
  g.raw({ method: "tools/call", params: { name: "echo" } });
  g.raw({ id: null, method: "tools/call", params: { name: "echo" } });
  g.raw({ method: "resources/read", params: { uri: "x" } });
  g.raw({ method: "notifications/cancelled", params: { requestId: 999 } });
  await g.reply(g.send("ping"));
  await sleep(200);
  ok("nothing ran", g.ran() === 0, g.ran());
  await g.close();
});

const APPROVE = POLICY([{ id: "1", name: "ask", tool_pattern: "*", action: "require_approval" }]);
for (const [what, change] of [
  ["an organization-wide halt", (o) => (o.answers.policy = () => POLICY([], { halted: true, halt_reason: "incident" }))],
  ["pausing the agent", (o) => (o.answers.policy = () => POLICY([], { agent_status: "paused" }))],
  ["a new deny rule", (o) => (o.answers.policy = () => POLICY([{ id: "2", name: "stop", tool_pattern: "*", action: "deny" }]))],
  ["revoking the key", (o) => (o.answers.policy = () => REFUSED)],
  ["the server refusing to redeem it", (o) => (o.answers.poll = () => json(200, { status: "expired", refusal: "organization_halted" }))],
]) {
  suite(`approved after ${what}: does not run`, async (ok) => {
    let decided = false;
    const o = await ovelin({
      policy: () => APPROVE,
      poll: () => json(200, decided ? { status: "approved", tool: "up__echo" } : { status: "pending" }),
    });
    const g = gateway(o);
    await g.init();
    const id = g.send("tools/call", { name: "up__echo", arguments: { text: "x" } });
    await until(() => /awaiting approval/.test(g.stderr));
    change(o);
    decided = true;
    const r = await g.reply(id);
    ok("blocked, nothing ran", g.blocked(r) && g.ran() === 0, JSON.stringify(r));
    await g.close();
  });
}

/* ── Cancellation and concurrency ─────────────────────────────────── */
for (const mode of ["monitor", "enforce"]) {
  suite(`cancelled while waiting for approval (${mode}): never runs, question withdrawn`, async (ok) => {
    let decided = false;
    let asked = 0;
    const o = await ovelin({
      policy: () => APPROVE,
      poll: () => (asked++, json(200, decided ? { status: "approved", tool: "up__echo" } : { status: "pending" })),
    });
    const g = gateway(o, { mode });
    await g.init();
    const id = g.send("tools/call", { name: "up__echo", arguments: { text: "x" } });
    await until(() => asked > 1);
    g.raw({ method: "notifications/cancelled", params: { requestId: id, reason: "timeout" } });
    await until(() => o.withdrawn === 1);
    const before = asked;
    decided = true; // someone approves it anyway
    await sleep(500);
    ok("nothing ran", g.ran() === 0, g.ran());
    ok("the question was withdrawn once", o.withdrawn === 1, o.withdrawn);
    ok("the answer was never collected", asked === before, asked - before);
    ok("no reply to a cancelled request", !g.replies.has(id));
    ok("recorded as cancelled, not executed", await until(() => o.of("outcome").some((e) => e.metadata.cancelled && e.metadata.executed === false)));
    await g.close();
  });
}

suite("a waiting call holds up nothing else", async (ok) => {
  const ask = POLICY([{ id: "1", name: "ask", tool_pattern: "up:boom", action: "require_approval" }]);
  const o = await ovelin({ policy: () => ask });
  const g = gateway(o);
  await g.init();
  const waiting = g.send("tools/call", { name: "up__boom", arguments: {} });
  await until(() => /awaiting approval/.test(g.stderr));
  const t = Date.now();
  await g.reply(g.send("ping"));
  ok("ping is answered at once", Date.now() - t < 500, Date.now() - t);
  ok("another call runs", !g.blocked(await g.call()) && g.ran() === 1);
  await g.reply(g.send("tools/list", {}));
  ok("the first is still waiting", !g.replies.has(waiting));
  await g.close();
  ok("closing the host withdraws it", o.withdrawn === 1, o.withdrawn);
});

suite("cancelling a running call tells the right one upstream", async (ok) => {
  const o = await ovelin();
  const g = gateway(o);
  await g.init();
  const slow = g.send("tools/call", { name: "up__slow", arguments: { ms: 900 } });
  await until(() => g.ran() === 1);
  g.raw({ method: "notifications/cancelled", params: { requestId: slow } });
  await until(() => /cancelled /.test(g.log()));
  // The upstream numbers its requests itself: initialize, tools/list, then this.
  ok("with the upstream's own id", g.log().includes("cancelled 3"), g.log());
  ok("the outcome is recorded, marked cancelled", await until(() => o.of("outcome").some((e) => e.metadata.cancelled === true)));
  ok("and not answered", !g.replies.has(slow));
  await g.close();
});

suite("a cancel for an unknown or finished request does nothing", async (ok) => {
  const o = await ovelin();
  const g = gateway(o);
  await g.init();
  await g.call();
  for (const requestId of [1, 3, 999, "3", null, undefined, {}]) g.raw({ method: "notifications/cancelled", params: { requestId } });
  ok("still working", !g.blocked(await g.call()) && g.ran() === 2);
  ok("nothing sent upstream", !/cancelled/.test(g.log()), g.log());
  await g.close();
});

suite("20 calls side by side: each answered, recorded once", async (ok) => {
  const o = await ovelin();
  const g = gateway(o, { mode: "enforce" });
  await g.init();
  const ids = Array.from({ length: 20 }, (_, i) => g.send("tools/call", { name: "up__echo", arguments: { text: `n${i}` } }));
  const replies = await Promise.all(ids.map((id) => g.reply(id)));
  ok("each got its own answer", replies.every((r, i) => JSON.stringify(r.result).includes(`n${i}`)));
  ok("20 intents, 20 outcomes, 20 ids", await until(() => o.of("outcome").length === 20) && o.of("intent").length === 20 && new Set(o.of("outcome").map((e) => e.metadata.call_id)).size === 20);
  await g.close();
});

suite("a tool that never answers: outcome unknown, not failure", async (ok) => {
  const o = await ovelin();
  const g = gateway(o, { env: { OVELIN_UPSTREAM_TIMEOUT_MS: "300" } });
  await g.init();
  await g.call("slow", { ms: 5000 });
  ok("unknown", await until(() => o.of("outcome").some((e) => e.outcome === "unknown")), JSON.stringify(o.events));
  await g.close();
});

suite("line separators inside JSON don't cut a message", async (ok) => {
  const o = await ovelin();
  const g = gateway(o);
  await g.init();
  const t = Date.now();
  const r = await g.call("echo", { text: "a\u2028b\u2029c" });
  ok("answered at once, intact", Date.now() - t < 3000 && JSON.stringify(r.result).includes("a\u2028b\u2029c"), JSON.stringify(r));
  await g.close();
});

suite("approved with nothing changed still runs once", async (ok) => {
  const o = await ovelin({ policy: () => APPROVE, poll: () => json(200, { status: "approved", tool: "up__echo" }) });
  const g = gateway(o);
  await g.init();
  ok("ran", !g.blocked(await g.call()) && g.ran() === 1);
  await g.close();
});

suite("upstream servers never see Ovelin credentials, under any name", async (ok) => {
  const o = await ovelin();
  const g = gateway(o, { env: { REEVE_API_KEY: ORG_KEY, REEVE_ORG_ID: ORG, GITHUB_API_KEY: "theirs" } });
  await g.init();
  const seen = (await g.call("env")).result.content[0].text;
  // Nor any other secret of the machine: what a server needs is named.
  ok("nothing it was not given", seen === "", seen);
  await g.close();
  const named = gateway(o, { env: { GITHUB_API_KEY: "theirs", OVELIN_PASS_ENV: "GITHUB_API_KEY,OVELIN_API_KEY" } });
  await named.init();
  const given = (await named.call("env")).result.content[0].text;
  ok("only what OVELIN_PASS_ENV names, and never Ovelin's own", given === "GITHUB_API_KEY", given);
  await named.close();
});

suite("a full queue counts what it dropped and records the gap", async (ok) => {
  const o = await ovelin();
  const G = new __test.Gateway(
    { configured: true, url: o.url, orgId: ORG, apiKey: ORG_KEY, agent: "x", mode: "monitor", timeoutMs: 1000, denyTools: [] },
    [],
  );
  G.lost = 7;
  await G.retryWaiting();
  await Promise.allSettled([...G.pendingWrites]);
  ok("gap recorded", o.events[0]?.metadata.records_lost === 7 && G.lost === 0, JSON.stringify(o.events));
});

const lines = (file) => (existsSync(file) ? readFileSync(file, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
const logPath = () => join(mkdtempSync(join(tmpdir(), "agl-log-")), "deep", "audit.jsonl");

for (const mode of ["monitor", "enforce"]) {
  suite(`local file, no account (${mode}): recorded, redacted, private`, async (ok) => {
    const file = logPath();
    const g = gateway(null, { mode, env: { OVELIN_LOG_FILE: file } });
    const init = await g.init();
    ok("the host is told where records go", /recorded to a local file/.test(init.result.instructions), init.result.instructions);
    ok("the call runs", !g.blocked(await g.call("echo", { text: "hello", token: "EXAMPLE-not-a-real-token" })) && g.ran() === 1);
    await g.call("read_file", { path: "/x" });
    await g.close();
    const all = lines(file);
    const raw = JSON.stringify(all);
    ok("every call has an outcome", all.filter((e) => e.metadata.phase === "outcome").length === 2, all.length);
    ok("with the time it was recorded", all.every((e) => e.recorded_at));
    ok("no credential on disk", !raw.includes("EXAMPLE-not-a-real-token"));
    ok("no tool result on disk", !raw.includes("SUPER_SECRET_FILE_BODY"));
    ok("only the owner can read it", (statSync(file).mode & 0o077) === 0);
  });
}

suite("local file that can't be written: enforce refuses, and says why", async (ok) => {
  const g = gateway(null, { mode: "enforce", env: { OVELIN_LOG_FILE: "/dev/null/nope.jsonl" } });
  await g.init();
  ok("refused", g.blocked(await g.call()) && g.ran() === 0);
  ok("said", /could not write to/.test(g.stderr), g.stderr);
  await g.close();
});

suite("half a hosted setup is refused, local file or not", async (ok) => {
  const g = gateway(null, { env: { OVELIN_LOG_FILE: logPath(), OVELIN_URL: "http://127.0.0.1:1", OVELIN_ORG_ID: ORG } });
  ok("exits 1 and names what is missing", (await g.exit) === 1 && /OVELIN_API_KEY not set/.test(g.stderr), g.stderr);
});

suite("local rules enforce with no account, by priority, server:* included", async (ok) => {
  const g = gateway(null, {
    env: { OVELIN_LOG_FILE: logPath() },
    rules: [
      { name: "rest", tool_pattern: "up:*", action: "deny", priority: 50 },
      { name: "echo ok", tool_pattern: "up:echo", action: "allow", priority: 20 },
      { name: "never prod", tool_pattern: "*", arg_contains: "Production", action: "deny", priority: 10 },
      { name: "ask", tool_pattern: "up:boom", action: "require_approval", priority: 5 },
    ],
  });
  await g.init();
  ok("allowed", !g.blocked(await g.call()));
  ok("denied by its arguments", g.blocked(await g.call("echo", { text: "PRODUCTION db" })));
  ok("denied by server:*", g.blocked(await g.call("read_file", { path: "/x" })));
  ok("approval with nobody to ask is refused", g.blocked(await g.call("boom", {})));
  ok("one call ran", g.ran() === 1, g.ran());
  await g.close();
});

suite("a tie goes to the local rule; a server deny ahead of it still wins", async (ok) => {
  const o = await ovelin({ policy: () => POLICY([{ id: "1", name: "srv", tool_pattern: "*", action: "allow", priority: 100 }]) });
  const g = gateway(o, { rules: [{ tool_pattern: "*", action: "deny" }] });
  await g.init();
  ok("local deny wins the tie", g.blocked(await g.call()));
  o.answers.policy = () => POLICY([{ id: "2", name: "srv", tool_pattern: "*", action: "deny", priority: 1 }]);
  await g.close();
  const h = gateway(o, { rules: [{ tool_pattern: "*", action: "allow", priority: 5 }] });
  await h.init();
  ok("server deny first", h.blocked(await h.call()) && h.ran() === 0);
  await h.close();
});

// One merged list let a local allow outrank a central deny.
suite("a local allow doesn't switch off the organization's rules", async (ok) => {
  const o = await ovelin({ policy: () => POLICY([{ id: "1", name: "org says no", tool_pattern: "up:read_file", action: "deny", priority: 50 }]) });
  const g = gateway(o, { rules: [{ name: "mine", tool_pattern: "*", action: "allow", priority: 0 }] });
  await g.init();
  ok("central deny holds", g.blocked(await g.call("read_file", { path: "/x" })) && g.ran() === 0, g.ran());
  ok("a call the organization doesn't rule on runs", !g.blocked(await g.call()) && g.ran() === 1, g.ran());
  await g.close();
  const denied = o.of("outcome").find((e) => e.metadata?.blocked);
  ok("the refusal names the organization's rule", denied?.metadata?.policy_rule === "org says no", JSON.stringify(denied?.metadata));
  const ran = o.of("outcome").find((e) => !e.metadata?.blocked);
  ok("the record says a local rule allowed it", ran?.metadata?.policy_rule === "mine" && ran?.metadata?.policy_rule_source === "local", JSON.stringify(ran?.metadata));
});

for (const [what, rule] of [
  ["a misspelt action", { tool_pattern: "*", action: "denny" }],
  ["an empty condition", { tool_pattern: "*", action: "allow", arg_contains: " \u200b" }],
  ["no pattern", { action: "deny" }],
]) {
  suite(`a local rule with ${what} stops the gateway from starting`, async (ok) => {
    const g = gateway(null, { env: { OVELIN_LOG_FILE: logPath() }, rules: [rule] });
    ok("exits 1", (await g.exit) === 1 && /policy\.rules\[0\]/.test(g.stderr), g.stderr);
  });
}

suite("a local file doesn't excuse a revoked key", async (ok) => {
  const o = await ovelin();
  const file = logPath();
  const g = gateway(o, { env: { OVELIN_LOG_FILE: file } });
  await g.init();
  await g.call();
  o.answers.policy = () => REFUSED;
  o.answers.ingest = () => REFUSED;
  await sleep(150);
  ok("blocked", g.blocked(await g.call()) && g.ran() === 1, g.ran());
  o.answers.policy = () => POLICY();
  ok("still blocked while only the file accepts records", g.blocked(await g.call()) && g.ran() === 1, g.ran());
  await g.close();
  ok("the attempts are in the file", lines(file).length >= 2);
});

suite("in enforce mode a local line is not Ovelin's acknowledgement", async (ok) => {
  const o = await ovelin({ ingest: () => json(503, { error: "down" }) });
  const file = logPath();
  const g = gateway(o, { mode: "enforce", env: { OVELIN_LOG_FILE: file } });
  await g.init();
  ok("refused, and in the file", g.blocked(await g.call()) && g.ran() === 0 && lines(file).length >= 1);
  o.answers.ingest = () => STORED;
  ok("the attempt reaches Ovelin once it answers", await until(() => o.of("intent").length === 1), o.events.length);
  ok("and calls run again", !g.blocked(await g.call()) && g.ran() === 1);
  await g.close();
});

// ── Red team 2026-12-28 ─────────────────────────────────────────────────────

suite("what a limit leaves out is said, and the digest covers all of it", async (ok) => {
  const o = await ovelin();
  const g = gateway(o);
  await g.init();
  const args = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`option${i}`, i]));
  args.recipient = "attacker@evil.test";
  await g.call("echo", { ...args, to: Array.from({ length: 21 }, (_, i) => `p${i}@x.test`) });
  await g.call("echo", JSON.parse('{"text":"x","__proto__":{"admin":true}}'));
  await until(() => o.of("outcome").length === 2);
  const [a, b] = o.of("outcome").map((e) => e.metadata);
  ok("the 21st key is named", /recipient/.test(a.arguments["[not shown]"]), JSON.stringify(a.arguments));
  ok("a digest and a size", /^[0-9a-f]{64}$/.test(a.arguments_sha256) && a.arguments_bytes > 400, JSON.stringify(a));
  ok("__proto__ is on the record", Object.hasOwn(b.arguments, "__proto__"), JSON.stringify(b.arguments));
  await g.close();
});

suite("an approval request carries no secret, and all of the rest", async (ok) => {
  let asked;
  const o = await ovelin({ policy: () => APPROVE, open: (b) => ((asked = b), json(201, { id: "a1" })), poll: () => json(200, { status: "approved", tool: "up__echo" }) });
  const g = gateway(o);
  await g.init();
  await g.call("echo", { password: "hunter2hunter2", header: "Bearer abcdefghijklmnop1234", note: "x".repeat(3000), to: "acct-9" });
  const text = JSON.stringify(asked);
  ok("no secret", !/hunter2|abcdefghijklmnop/.test(text), text.slice(0, 300));
  ok("nothing cut", asked.args.note.length === 3000 && asked.args.to === "acct-9");
  ok("tied to the raw call", /^[0-9a-f]{64}$/.test(asked.args_digest));
  await g.close();
});

suite("approved, but the rules can't be checked again: not run", async (ok) => {
  let polled = false;
  const o = await ovelin({ policy: () => (polled ? json(503, { error: "down" }) : APPROVE), poll: () => ((polled = true), json(200, { status: "approved", tool: "up__echo" })) });
  const g = gateway(o);
  await g.init();
  ok("blocked", g.blocked(await g.call()) && g.ran() === 0);
  await g.close();
});

suite("started during an outage, the last rules and halt still hold", async (ok) => {
  const o = await ovelin({ policy: () => POLICY([], { halted: true, halt_reason: "incident" }) });
  const first = gateway(o);
  await first.init();
  await first.close();
  o.answers.policy = () => json(503, { error: "down" });
  const g = gateway(o, { spool: first.spool });
  await g.init();
  ok("halted", g.blocked(await g.call()) && g.ran() === 0);
  await g.close();
  const file = join(first.spool, readdirSync(first.spool).find((f) => f.startsWith("policy-")));
  writeFileSync(file, readFileSync(file, "utf8").replace('"halted":true', '"halted":false'));
  const edited = gateway(o, { spool: first.spool });
  await edited.init();
  ok("an edited copy is not used, and that is said", /was changed since it was written/.test(edited.stderr), edited.stderr);
  await edited.close();
});

suite("a killed gateway leaves its records behind; an edited one is not sent as real", async (ok) => {
  const o = await ovelin({ policy: () => POLICY([{ id: "1", name: "no", tool_pattern: "*", action: "deny" }]), ingest: () => json(503, { error: "down" }) });
  const g = gateway(o, { mode: "enforce" });
  await g.init();
  await g.call("echo", { text: "probe-1" });
  await g.call("echo", { text: "probe-2" });
  await g.kill("SIGKILL");
  const path = join(g.spool, readdirSync(g.spool).find((f) => f.startsWith("events-")));
  ok("both probes are on disk", (readFileSync(path, "utf8").match(/probe-/g) ?? []).length === 2);
  writeFileSync(path, readFileSync(path, "utf8").replace("probe-1", "nothing"));
  o.answers.ingest = () => STORED;
  const again = gateway(o, { spool: g.spool });
  await again.init();
  ok("the intact one arrives, marked as late", await until(() => o.events.some((e) => e.metadata.arguments?.text === "probe-2" && e.metadata.sent_later)), JSON.stringify(o.events));
  ok("the edited one does not, and that is on the record", !o.events.some((e) => e.metadata.arguments?.text === "nothing") && o.events.some((e) => e.metadata.records_altered >= 1), JSON.stringify(o.events));
  await again.close();
});

suite("a rule written in any form the product shows matches", async (ok) => {
  const { matchesToolPattern: m } = __test;
  for (const p of ["up:Delete_Repo", "UP__delete_repo", "up/delete_repo", "mcp:up/delete_repo", "mcp__ovelin__up__delete_repo", "mcp__up__delete_repo", "delete_repo", "up:*", "up/*", "*"]) ok(p, m(p, "up__delete_repo", "delete_repo"));
  for (const p of ["u:*", "down:delete_repo", "up:delete", "delete_*", "", "resources/read"]) ok(`not ${p || "(empty)"}`, !m(p, "up__delete_repo", "delete_repo"));
  ok("resources/read is itself", m("resources/read", "up__resources/read", "resources/read") && m("up:resources/read", "up__resources/read", "resources/read"));
  ok("a tool with a colon in its name", m("db:drop", "up__db:drop", "db:drop") && m("up:db:drop", "up__db:drop", "db:drop"));
});

// A few at a time: each case is its own gateway, upstream and server.
const queue = [...cases];
await Promise.all(
  Array.from({ length: 5 }, async () => {
    for (let s = queue.shift(); s; s = queue.shift()) {
      const lines = [];
      try {
        await s.run((name, cond, extra) => {
          lines.push(`${cond ? "PASS" : "FAIL"}  ${name}`);
          if (cond) return;
          failures++;
          if (extra !== undefined) lines.push(`      ${String(extra).slice(0, 500)}`);
        });
      } catch (e) {
        failures++;
        lines.push(`FAIL  threw: ${e.stack}`);
      }
      console.log(`\n— ${s.name} —\n${lines.join("\n")}`);
    }
  }),
);
console.log(failures ? `\n${failures} CHECK(S) FAILED` : "\nALL RECORD-OR-STOP CHECKS PASSED");
process.exit(failures ? 1 : 0);
