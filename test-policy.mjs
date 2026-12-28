#!/usr/bin/env node
/**
 * Offline tests for the policy engine and approval gate.
 *
 *   node integrations/mcp-gateway/test-policy.mjs
 *
 * The assertions that matter here are the fail-closed ones. An approval gate
 * that lets a call through when AgentLedger is unreachable, when the request
 * cannot be opened, or when nobody answers in time is worse than no gate at
 * all — because it would be trusted.
 */

import { __test } from "./agentledger-gateway.mjs";

const { matchesToolPattern, Gateway } = __test;

let failures = 0;
const check = (name, cond, extra) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${name}`);
  if (!cond) {
    failures++;
    if (extra !== undefined) console.log(`      ${String(extra).slice(0, 400)}`);
  }
};
const section = (t) => console.log(`\n— ${t} —`);

// ── Pattern matching ────────────────────────────────────────────────────────
section("tool pattern matching");

check("exact namespaced name matches", matchesToolPattern("github:create_issue", "github:create_issue", "create_issue"));
check("upstream's own name matches", matchesToolPattern("create_issue", "github:create_issue", "create_issue"));
check("server wildcard matches", matchesToolPattern("github:*", "github:create_issue", "create_issue"));
check("server wildcard does not cross servers", !matchesToolPattern("github:*", "gitlab:create_issue", "create_issue"));
check("* matches everything", matchesToolPattern("*", "anything:at_all", "at_all"));
check("empty pattern matches nothing", !matchesToolPattern("", "github:create_issue", "create_issue"));
check("unrelated name does not match", !matchesToolPattern("delete_file", "github:create_issue", "create_issue"));

// A prefix rule must not match a server whose name merely starts the same way:
// "git:*" should not capture "github:...".
check(
  "prefix rule respects the server boundary",
  !matchesToolPattern("git:*", "github:create_issue", "create_issue"),
);

// ── Real gateway names ──────────────────────────────────────────────────────
// The gateway names tools "<server>__<tool>" (NS_SEP). Rules are documented as
// "server:tool". Until 1.1.0 the two never met, so every "server:" rule was a
// silent no-op — and the checks above passed because they used names the
// gateway never produces. These use the names it does produce.
section("tool pattern matching — names the gateway actually produces");
{
  const ns = `github${__test.NS_SEP}create_issue`;
  check("NS_SEP is what tools are named with", __test.NS_SEP === "__");
  check("server:* matches server__tool", matchesToolPattern("github:*", ns, "create_issue"));
  check("server:tool matches server__tool", matchesToolPattern("github:create_issue", ns, "create_issue"));
  check("server__tool (as the host shows it) matches", matchesToolPattern("github__create_issue", ns, "create_issue"));
  check("server__* matches", matchesToolPattern("github__*", ns, "create_issue"));
  check("bare tool name still matches", matchesToolPattern("create_issue", ns, "create_issue"));
  check("server:* does not cross servers", !matchesToolPattern("github:*", "gitlab__create_issue", "create_issue"));
  check("git:* does not capture github__…", !matchesToolPattern("git:*", ns, "create_issue"));
  check("server:other_tool does not match", !matchesToolPattern("github:delete_repo", ns, "create_issue"));
  check("whitespace-only pattern matches nothing", !matchesToolPattern("   ", ns, "create_issue"));
  check("server:resources/read matches the gated read", matchesToolPattern("fs:resources/read", "fs__resources/read", "resources/read"));
  check("server:* covers its resource reads", matchesToolPattern("fs:*", "fs__resources/read", "resources/read"));
}

// ── Policy evaluation ───────────────────────────────────────────────────────
section("policy evaluation");

function gatewayWith(rules, cfgExtra = {}, controls = {}) {
  const g = new Gateway(
    {
      mode: "monitor",
      configured: false,
      denyTools: [],
      blockSecrets: false,
      policyRefreshMs: 60_000,
      approvalTimeoutMs: 1_000,
      approvalPollMs: 50,
      ...cfgExtra,
    },
    [],
  );
  g.policy = {
    rules,
    controls: { halted: false, halt_reason: null, agent_status: null, ...controls },
    fetchedAt: Date.now(),
    everLoaded: true,
  };
  return g;
}

{
  const g = gatewayWith([
    { id: "1", name: "Gate writes", tool_pattern: "github:*", action: "require_approval", priority: 10 },
  ]);
  const v = await g.evaluatePolicy("github:create_issue", "create_issue", {});
  check("matching rule requires approval", v.action === "require_approval", JSON.stringify(v));
}

{
  const g = gatewayWith([
    { id: "1", name: "Allow reads", tool_pattern: "github:read_file", action: "allow", priority: 10 },
    { id: "2", name: "Gate the rest", tool_pattern: "github:*", action: "deny", priority: 20 },
  ]);
  const allowed = await g.evaluatePolicy("github:read_file", "read_file", {});
  const denied = await g.evaluatePolicy("github:delete_repo", "delete_repo", {});
  check("first match wins — narrow allow beats broad deny", allowed.action === "allow");
  check("later broad deny still applies to others", denied.action === "deny");
}

{
  const g = gatewayWith([
    { id: "1", name: "Prod only", tool_pattern: "*", arg_contains: "production", action: "require_approval", priority: 10 },
  ]);
  const hit = await g.evaluatePolicy("db:query", "query", { target: "PRODUCTION-cluster" });
  const miss = await g.evaluatePolicy("db:query", "query", { target: "staging" });
  check("arg condition matches case-insensitively", hit.action === "require_approval");
  check("arg condition excludes non-matching calls", miss.action === "allow");
}

{
  const g = gatewayWith([{ id: "1", name: "Anything", tool_pattern: "*", action: "allow", priority: 1 }], {
    denyTools: ["dangerous_tool"],
  });
  const v = await g.evaluatePolicy("local:dangerous_tool", "dangerous_tool", {});
  check("machine-local deny cannot be relaxed by a server rule", v.action === "deny", JSON.stringify(v));
}

{
  const g = gatewayWith([], { blockSecrets: true });
  const v = await g.evaluatePolicy("http:post", "post", {
    header: `Authorization: Bearer ${"sk"}_live_51H8xKzABCDEFGHIJKLMNOPQRSTUV`,
  });
  check("secret blocking still applies with no rules", v.action === "deny", JSON.stringify(v));
}

{
  const g = gatewayWith([]);
  const v = await g.evaluatePolicy("anything:at_all", "at_all", {});
  check("no matching rule allows", v.action === "allow");
}

// ── Controls outrank policy ─────────────────────────────────────────────────
section("agent controls");

{
  // An explicit allow rule must not survive an org-wide halt: the halt is a
  // decision a human just took, and policy is not permitted to reopen it.
  const g = gatewayWith(
    [{ id: "1", name: "Allow all", tool_pattern: "*", action: "allow", priority: 1 }],
    {},
    { halted: true, halt_reason: "incident 4417" },
  );
  const v = await g.evaluatePolicy("github:read_file", "read_file", {});
  check("org halt overrides an explicit allow rule", v.action === "deny", JSON.stringify(v));
  check("halt reason reaches the agent", /incident 4417/.test(v.reason ?? ""));
}

{
  const g = gatewayWith(
    [{ id: "1", name: "Allow all", tool_pattern: "*", action: "allow", priority: 1 }],
    {},
    { agent_status: "paused" },
  );
  const v = await g.evaluatePolicy("github:read_file", "read_file", {});
  check("paused agent is refused", v.action === "deny");
  check("refusal names the paused state", /paused/.test(v.reason ?? ""));
}

{
  const g = gatewayWith([], {}, { agent_status: "retired" });
  const v = await g.evaluatePolicy("x:y", "y", {});
  check("retired agent is refused", v.action === "deny");
}

{
  const g = gatewayWith([], {}, { agent_status: "active" });
  const v = await g.evaluatePolicy("x:y", "y", {});
  check("active agent is unaffected", v.action === "allow");
}

{
  // An agent the inventory has never seen is a governance finding (shadow AI),
  // surfaced by the security module — not a reason to break someone's tooling.
  const g = gatewayWith([], {}, { agent_status: null });
  const v = await g.evaluatePolicy("x:y", "y", {});
  check("unregistered agent is not blocked by controls", v.action === "allow");
}

section("policy evaluation — real names");
{
  const g = gatewayWith([
    { id: "1", name: "No deletes", tool_pattern: "github:delete_repo", action: "deny", priority: 10 },
    { id: "2", name: "Gate github", tool_pattern: "github:*", action: "require_approval", priority: 20 },
  ]);
  const del = await g.evaluatePolicy("github__delete_repo", "delete_repo", {});
  const other = await g.evaluatePolicy("github__create_issue", "create_issue", {});
  const elsewhere = await g.evaluatePolicy("gitlab__create_issue", "create_issue", {});
  check("documented deny rule blocks the real tool name", del.action === "deny", JSON.stringify(del));
  check("documented server wildcard gates the real tool name", other.action === "require_approval", JSON.stringify(other));
  check("other servers are unaffected", elsewhere.action === "allow");
}

// ── Enforce mode fails closed without a policy ─────────────────────────────
section("enforce mode without a loaded policy");
{
  // Configured, enforce mode, but the policy feed has never answered.
  const g = gatewayWith([], {
    mode: "enforce",
    configured: true,
    url: "http://127.0.0.1:1/",
    orgId: "org",
    apiKey: "k",
    timeoutMs: 200,
  });
  g.policy = { rules: [], controls: { halted: false, halt_reason: null, agent_status: null }, fetchedAt: 0, everLoaded: false, version: null };
  const v = await g.evaluatePolicy("github__create_issue", "create_issue", {});
  check("enforce mode refuses until policy has loaded", v.action === "deny", JSON.stringify(v));
  check("refusal says why", /policy could not be loaded/i.test(v.reason ?? ""));
}
{
  // Same, but monitor mode: best-effort by definition — allow.
  const g = gatewayWith([], { mode: "monitor", configured: true, url: "http://127.0.0.1:1/", orgId: "org", apiKey: "k", timeoutMs: 200 });
  g.policy = { rules: [], controls: { halted: false, halt_reason: null, agent_status: null }, fetchedAt: 0, everLoaded: false, version: null };
  const v = await g.evaluatePolicy("github__create_issue", "create_issue", {});
  check("monitor mode keeps running without a policy", v.action === "allow");
}
{
  // Enforce mode after a successful load keeps the last known-good rules
  // through an outage: a deny must not disappear because the feed went away.
  const g = gatewayWith([{ id: "1", name: "No deletes", tool_pattern: "github:delete_repo", action: "deny", priority: 1 }], {
    mode: "enforce",
    configured: true,
    url: "http://127.0.0.1:1/",
    orgId: "org",
    apiKey: "k",
    timeoutMs: 200,
    policyRefreshMs: 0, // force a (failing) refresh on every call
  });
  const v = await g.evaluatePolicy("github__delete_repo", "delete_repo", {});
  check("last known-good deny survives a feed outage", v.action === "deny", JSON.stringify(v));
}

// ── Enforce mode stops trusting a stale policy ────────────────────────
section("enforce mode with a stale policy");
{
  const MIN = 60_000;
  const stale = (mode, fetchedAgo, maxAge) => {
    const g = gatewayWith([{ id: "1", name: "Allow all", tool_pattern: "*", action: "allow", priority: 1 }], {
      mode,
      configured: true,
      url: "http://127.0.0.1:1/",
      orgId: "org",
      apiKey: "k",
      timeoutMs: 200,
      policyRefreshMs: 0, // every call tries (and fails) to refresh
      ...(maxAge === undefined ? {} : { policyMaxAgeMs: maxAge }),
    });
    g.policy.fetchedAt = Date.now() - fetchedAgo;
    return g;
  };
  const a = await stale("enforce", 11 * MIN).evaluatePolicy("github__create_issue", "create_issue", {});
  check("enforce mode refuses once the policy is older than the default 10 min", a.action === "deny", JSON.stringify(a));
  check("the refusal says the policy is too old", /last loaded 11 min ago/.test(a.reason ?? ""), a.reason);
  const b = await stale("enforce", 9 * MIN).evaluatePolicy("github__create_issue", "create_issue", {});
  check("a policy within the limit still applies through an outage", b.action === "allow", JSON.stringify(b));
  const c = await stale("enforce", 3 * MIN, 2 * MIN).evaluatePolicy("github__create_issue", "create_issue", {});
  check("the limit is configurable", c.action === "deny", JSON.stringify(c));
  const d = await stale("enforce", 24 * 60 * MIN, 0).evaluatePolicy("github__create_issue", "create_issue", {});
  check("0 turns the limit off", d.action === "allow", JSON.stringify(d));
  const e = await stale("monitor", 24 * 60 * MIN).evaluatePolicy("github__create_issue", "create_issue", {});
  check("monitor mode keeps the last rules, best-effort", e.action === "allow", JSON.stringify(e));
  // The local deny list is absolute and needs no policy: still a deny, with its own reason.
  const g = stale("enforce", 11 * MIN);
  g.cfg.denyTools = ["github__delete_repo"];
  const f = await g.evaluatePolicy("github__delete_repo", "delete_repo", {});
  check("a local deny still says it is a local deny", f.action === "deny" && /deny list/.test(f.reason ?? ""), JSON.stringify(f));
  // Once a refresh succeeds the gateway recovers on its own.
  const h = stale("enforce", 11 * MIN);
  h.refreshPolicy = async function () { this.policy = { ...this.policy, fetchedAt: Date.now(), everLoaded: true }; };
  const r = await h.evaluatePolicy("github__create_issue", "create_issue", {});
  check("a successful refresh lifts the refusal", r.action === "allow", JSON.stringify(r));

  const { policyMaxAge } = __test;
  check("unset max age is the default", policyMaxAge(undefined) === 10 * MIN && policyMaxAge("") === 10 * MIN);
  check("max age 0 means no limit", policyMaxAge("0") === 0);
  check("a garbage or negative max age falls back to the default, not to no limit", policyMaxAge("abc") === 10 * MIN && policyMaxAge("-5") === 10 * MIN);
  check("an explicit max age is used", policyMaxAge("30000") === 30_000);
}

// ── Policy version on events ───────────────────────────────────────────────
section("audit events name the policy");
{
  const g = gatewayWith([]);
  g.policy.version = "sha256:abc123";
  const e = g.ev({ upstream: "github", tool: "create_issue", args: {}, phase: "outcome", status: "success", callId: "c", detail: {} });
  check("events carry policy_version", e.metadata.policy_version === "sha256:abc123", JSON.stringify(e.metadata));
  const none = __test.buildEvent({ mode: "monitor", agent: "a" }, { upstream: "u", tool: "t", args: {}, phase: "outcome", status: "success", callId: "c" });
  check("no policy loaded is recorded as null, not omitted", none.metadata.policy_version === null);
}

// ── Approval gate fails closed ──────────────────────────────────────────────
section("approval gate fails closed");

{
  const g = gatewayWith([]);
  // cfg.configured is false — the gateway cannot reach AgentLedger at all.
  const d = await g.awaitApproval({
    namespacedTool: "github:delete_repo",
    originalTool: "delete_repo",
    upstream: "github",
    args: {},
    callId: "00000000-0000-0000-0000-000000000001",
  });
  check("unconfigured gateway refuses rather than allows", d.approved === false);
  check("refusal explains itself", /requires human approval/i.test(d.reason ?? ""));
}

{
  // Endpoint that refuses to open an approval request.
  // 127.0.0.1:1 — a local address nothing listens on, so the request fails
  // the way a network partition would.
  const g = gatewayWith([], {
    configured: true,
    url: "http://127.0.0.1:1/",
    orgId: "org",
    apiKey: "k",
    timeoutMs: 200,
  });
  const d = await g.awaitApproval({
    namespacedTool: "github:delete_repo",
    originalTool: "delete_repo",
    upstream: "github",
    args: {},
    callId: "00000000-0000-0000-0000-000000000002",
  });
  check("unreachable AgentLedger refuses the call", d.approved === false);
  check("does not claim a reviewer denied it", !/reviewer/i.test(d.reason ?? ""));
}


// ── arg_contains on raw values ───────────────────────────────────────
section("arg_contains matches what the tool receives, not its JSON escaping");
for (const [label, needle, args] of [
  ["backslashes (Windows path)", "C:\\Windows\\System32", { path: "C:\\Windows\\System32\\drivers\\etc\\hosts" }],
  ["double quotes (SQL identifier)", 'DROP TABLE "users"', { sql: 'DROP TABLE "users";' }],
  ["newline (multi-line command)", "rm -rf /\nexit", { cmd: "rm -rf /\nexit" }],
  ["tab", "kubectl\tdelete", { cmd: "kubectl\tdelete ns prod" }],
  ["nested array value", "prod-db", { targets: [{ host: "PROD-DB.internal" }] }],
  ["JSON-shaped needle still matches", '"env":"prod"', { env: "prod" }],
]) {
  const g = gatewayWith([{ id: "r", name: "block it", tool_pattern: "shell:*", arg_contains: needle, action: "deny", priority: 1, enabled: true }], { mode: "enforce" });
  const v = await g.evaluatePolicy("shell__run", "run", args);
  check(`deny rule with ${label} fires`, v.action === "deny", v);
}
{
  const g = gatewayWith([{ id: "r", name: "block it", tool_pattern: "shell:*", arg_contains: "C:\\Windows", action: "deny", priority: 1, enabled: true }], { mode: "enforce" });
  const v = await g.evaluatePolicy("shell__run", "run", { path: "D:\\data" });
  check("a rule whose text is absent still does not fire", v.action === "allow", v);
}

// ── Local rules tighten, never loosen ─────────────────────────────────
// The governed machine holds the config file, and the Claude Code guard reads
// it again on every call. One merged first-match list let a local `allow` with
// a low priority number switch off the organization's deny and approval rules.
section("a local rule never relaxes the organization's rules");
{
  const central = (action, priority = 50, extra = {}) => ({ id: "c", name: "central", tool_pattern: "*", arg_contains: null, action, priority, ...extra });
  const local = (action, priority = 0, extra = {}) => ({ name: "local", tool_pattern: "*", arg_contains: null, action, priority, ...extra });
  const decide = (centralRules, localRules, args = {}) =>
    gatewayWith(centralRules, { localRules }).evaluatePolicy("github__delete_repo", "delete_repo", args);

  let v = await decide([central("deny")], [local("allow")]);
  check("central deny, local allow ahead of it: denied", v.action === "deny" && v.rule?.name === "central", JSON.stringify(v));
  v = await decide([central("require_approval")], [local("allow")]);
  check("central approval, local allow ahead of it: still asks", v.action === "require_approval" && v.rule?.name === "central", JSON.stringify(v));
  v = await decide([central("deny")], [local("require_approval")]);
  check("central deny, local approval ahead of it: denied", v.action === "deny", JSON.stringify(v));

  v = await decide([central("allow", 0)], [local("deny", 200)]);
  check("a local deny tightens, whatever its priority", v.action === "deny" && v.rule?.name === "local", JSON.stringify(v));
  v = await decide([central("allow", 0)], [local("require_approval", 200)]);
  check("a local approval rule tightens, whatever its priority", v.action === "require_approval" && v.rule?.name === "local", JSON.stringify(v));
  v = await decide([central("require_approval", 0)], [local("deny", 200)]);
  check("local deny over central approval", v.action === "deny" && v.rule?.name === "local", JSON.stringify(v));

  v = await decide([], [local("allow")]);
  check("with no central rule a local allow decides, and says it was local", v.action === "allow" && v.rule?.name === "local" && v.source === "local", JSON.stringify(v));
  v = await decide([central("deny", 50, { arg_contains: "production" })], [local("allow")], { target: "staging" });
  check("a central rule that doesn't match the call changes nothing", v.action === "allow" && v.source === "local", JSON.stringify(v));
  v = await decide([central("allow", 50)], []);
  check("a central allow is not called local", v.action === "allow" && v.source !== "local", JSON.stringify(v));

  // Each list is still first-match by priority within itself.
  v = await decide([central("allow", 10, { name: "narrow", tool_pattern: "github:delete_repo" }), central("deny", 20)], []);
  check("central: a narrow allow ahead of a broad deny still allows", v.action === "allow" && v.rule?.name === "narrow", JSON.stringify(v));
  v = await decide([], [local("allow", 10, { name: "narrow", tool_pattern: "github:delete_repo" }), local("deny", 20)]);
  check("local: a narrow allow ahead of a broad deny still allows", v.action === "allow" && v.rule?.name === "narrow", JSON.stringify(v));
  v = await decide([], [local("deny", 20), local("allow", 10, { name: "narrow", tool_pattern: "github:delete_repo" })]);
  check("local rules are read by priority, not file order", v.action === "allow" && v.rule?.name === "narrow", JSON.stringify(v));

  // Halt outranks both, as before.
  const halted = gatewayWith([], { localRules: [local("allow")] }, { halted: true });
  check("a local allow does not reopen a halt", (await halted.evaluatePolicy("github__delete_repo", "delete_repo", {})).action === "deny");
}

console.log(
  failures === 0
    ? "\nALL POLICY CHECKS PASSED"
    : `\n${failures} POLICY CHECK(S) FAILED`,
);
process.exit(failures === 0 ? 0 : 1);
