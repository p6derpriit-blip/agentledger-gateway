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

// ── Policy evaluation ───────────────────────────────────────────────────────
section("policy evaluation");

function gatewayWith(rules, cfgExtra = {}, controls = {}) {
  const g = new Gateway(
    {
      mode: "monitor",
      configured: false,
      remote: false,
      hasSink: false,
      logFile: null,
      localRules: [],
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
    // Deliberately not shaped like any real provider's key: the detector fires
    // on the "Authorization:" header form, and a realistic-looking fake would
    // only trip secret scanners on whoever clones this repo.
    header: "Authorization: Bearer EXAMPLE-not-a-real-token-000000",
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

// ── Standalone operation (no hosted backend) ────────────────────────────────
section("standalone: local rules");

{
  // The point of the local ruleset: enforcement with no account at all.
  const g = gatewayWith([], {
    localRules: [
      { name: "No deletes", tool_pattern: "*", arg_contains: "delete", action: "deny", priority: 10 },
    ],
  });
  const hit = await g.evaluatePolicy("fs:write", "write", { path: "/tmp/delete-me" });
  const miss = await g.evaluatePolicy("fs:write", "write", { path: "/tmp/keep" });
  check("a local rule denies with no backend configured", hit.action === "deny", JSON.stringify(hit));
  check("a local rule leaves other calls alone", miss.action === "allow");
}

{
  // Priority ordering has to hold across both sources, or a hosted rule could
  // silently outrank a stricter local one.
  const g = gatewayWith(
    [{ id: "r", name: "Server allows", tool_pattern: "*", action: "allow", priority: 50 }],
    {
      localRules: [
        { name: "Local denies", tool_pattern: "*", action: "deny", priority: 10 },
      ],
    },
  );
  const v = await g.evaluatePolicy("x:y", "y", {});
  check("lower priority wins across local and remote rules", v.action === "deny", JSON.stringify(v));
}

{
  // A tie must go to the machine's own config: a stale or misconfigured server
  // should not win a coin toss against the rule in front of the operator.
  const g = gatewayWith(
    [{ id: "r", name: "Server allows", tool_pattern: "*", action: "allow", priority: 100 }],
    {
      localRules: [
        { name: "Local denies", tool_pattern: "*", action: "deny", priority: 100 },
      ],
    },
  );
  const v = await g.evaluatePolicy("x:y", "y", {});
  check("a priority tie goes to the local rule", v.action === "deny", JSON.stringify(v));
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

console.log(
  failures === 0
    ? "\nALL POLICY CHECKS PASSED"
    : `\n${failures} POLICY CHECK(S) FAILED`,
);
process.exit(failures === 0 ? 0 : 1);
