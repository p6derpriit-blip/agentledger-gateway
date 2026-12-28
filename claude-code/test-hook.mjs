#!/usr/bin/env node
/**
 * Offline tests for the Claude Code audit hook. No network, no database.
 *
 *   node integrations/claude-code/test-hook.mjs
 *
 * These assert the security properties the hook claims: secrets never leave the
 * machine, tool results are never transmitted, plaintext endpoints are refused,
 * and the hook always fails open.
 */

import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { __test } from "./agentledger-hook.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const HOOK = join(HERE, "agentledger-hook.mjs");

let failures = 0;
const check = (name, cond) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${name}`);
  if (!cond) failures++;
};

const { scrub, redactString, classify, describeInput, describeOutcome, safeUrl, validateEndpoint } =
  __test;

// ── Secret redaction ────────────────────────────────────────────────────────
console.log("\n— redaction —");
{
  const cases = [
    ["sk-abcdefghij0123456789klmno", "openai key"],
    ["AKIAIOSFODNN7EXAMPLE", "aws key"],
    ["ghp_abcdefghijklmnopqrstuvwxyz0123", "github token"],
    ["xoxb-1234567890-abcdefghij", "slack token"],
    ["re_abcdefghijklmnopqrstuvwx", "resend key"],
    ["agl_live_abcdef0123456789abcdef", "agentledger key"],
    [
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
      "jwt",
    ],
    ["postgres://admin:hunter2secret@db.example.com", "url credentials"],
  ];
  for (const [secret, label] of cases) {
    const out = redactString(`prefix ${secret} suffix`);
    check(`${label} redacted`, !out.includes(secret) && out.includes("REDACTED"));
  }

  check(
    "private key block redacted",
    !redactString("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----").includes(
      "MIIabc",
    ),
  );
  check(
    "env-var assignment redacted",
    !redactString("export MY_SECRET_TOKEN=supersecretvalue").includes("supersecretvalue"),
  );
  check(
    "ordinary text untouched",
    redactString("just a normal command: ls -la src/") === "just a normal command: ls -la src/",
  );

  // Regression: the live e2e caught these leaking through an earlier pattern
  // that required a prefix before TOKEN/SECRET, so bare `token=` slipped by.
  check(
    "bare token= assignment redacted",
    !redactString("curl https://api.example.com/user?token=leakme").includes("leakme"),
  );
  check(
    "url query api_key redacted",
    !redactString("GET /v1?api_key=abc123def&page=2").includes("abc123def"),
  );
  check(
    "bare password= redacted",
    !redactString("psql --password=hunter2 -h db").includes("hunter2"),
  );
  check(
    "word containing 'key' not over-matched",
    redactString("monkey=banana") === "monkey=banana",
  );
}

// ── Key-name based redaction ────────────────────────────────────────────────
console.log("\n— credential fields —");
{
  const out = scrub("input", {
    api_key: "not-a-recognizable-shape",
    password: "hunter2",
    authorization: "Bearer abc",
    file_path: "/src/index.ts",
    retries: 3,
  });
  check("api_key value removed", out.api_key === "[REDACTED:credential-field]");
  check("password value removed", out.password === "[REDACTED:credential-field]");
  check("authorization value removed", out.authorization === "[REDACTED:credential-field]");
  check("benign field kept", out.file_path === "/src/index.ts");
  check("benign number kept", out.retries === 3);
}

// ── Tool results are NEVER transmitted ──────────────────────────────────────
console.log("\n— results never transmitted —");
{
  const fileContents = "SUPER SENSITIVE FILE BODY that must never be sent";
  const r1 = describeOutcome({ content: fileContents });
  check("file content not in outcome", !JSON.stringify(r1).includes("SUPER SENSITIVE"));
  check("only byte count reported", r1.meta.result_bytes === fileContents.length);

  const r2 = describeOutcome({ stdout: "root:x:0:0:root:/root:/bin/bash", success: false });
  check("stdout not in outcome", !JSON.stringify(r2).includes("root:x:0:0"));
  check("failure detected", r2.outcome === "failure");

  const read = describeInput("Read", { file_path: "/etc/passwd" });
  check("Read maps to path only", read.file === "/etc/passwd" && !("content" in read));

  const write = describeInput("Write", {
    file_path: "/tmp/out.txt",
    content: "secret body text",
  });
  check("Write sends size, not content", write.bytes_written === 16 && !JSON.stringify(write).includes("secret body"));
}

// ── Bash commands are scrubbed ──────────────────────────────────────────────
console.log("\n— bash + url —");
{
  const b = describeInput("Bash", {
    command: 'curl -H "Authorization: Bearer ghp_abcdefghijklmnopqrstuvwxyz0123" https://api.example.com',
  });
  check("token in command redacted", !JSON.stringify(b).includes("ghp_abcdefghijklmnop"));
  check("command shape preserved", String(b.command).includes("curl"));

  check(
    "url query string stripped",
    safeUrl("https://api.example.com/v1/data?token=supersecret") ===
      "https://api.example.com/v1/data",
  );
  check("unparseable url handled", safeUrl("not a url") === "[unparseable-url]");
}

// ── Classification drives server-side detection ─────────────────────────────
console.log("\n— sensitivity classification —");
{
  check(
    ".env flagged as internal_documents",
    classify("Read", { file_path: "/app/.env" }).includes("internal_documents"),
  );
  check(
    "customer data flagged as PII",
    classify("Read", { file_path: "/data/customer_records.csv" }).includes("customer_pii"),
  );
  check(
    "WebFetch flagged as external_apis",
    classify("WebFetch", { url: "https://x.com" }).includes("external_apis"),
  );
  check(
    "ordinary source file is none",
    classify("Read", { file_path: "/src/button.tsx" })[0] === "none",
  );
  const types = classify("Read", { file_path: "/data/patient_billing.csv" });
  check("multi-classification works", types.includes("health_data") && types.includes("financial_data"));
}

// ── Transport safety ────────────────────────────────────────────────────────
console.log("\n— transport —");
{
  let threw = false;
  try {
    validateEndpoint("http://evil.example.com");
  } catch {
    threw = true;
  }
  check("plaintext http to remote host refused", threw);

  let ok = true;
  try {
    validateEndpoint("http://localhost:3012");
  } catch {
    ok = false;
  }
  check("http to localhost allowed for dev", ok);

  let httpsOk = true;
  try {
    validateEndpoint("https://ovelin.dev");
  } catch {
    httpsOk = false;
  }
  check("https accepted", httpsOk);
}

// ── Fail-open behaviour (spawns the real script) ────────────────────────────
console.log("\n— fail-open —");

function runHook(stdin, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [HOOK], {
      env: { ...process.env, AGENTLEDGER_DEBUG: "0", ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.on("close", (code) => resolve({ code, out, err }));
    child.stdin.end(stdin);
  });
}

{
  const unconfigured = await runHook(JSON.stringify({ tool_name: "Read" }), {
    AGENTLEDGER_URL: "",
    AGENTLEDGER_ORG_ID: "",
    AGENTLEDGER_API_KEY: "",
  });
  check("exits 0 when unconfigured", unconfigured.code === 0);
  check("prints nothing to stdout", unconfigured.out === "");

  const garbage = await runHook("this is not json{{{", {
    AGENTLEDGER_URL: "https://example.com",
    AGENTLEDGER_ORG_ID: "x",
    AGENTLEDGER_API_KEY: "y",
  });
  check("exits 0 on malformed stdin", garbage.code === 0);

  const badEndpoint = await runHook(JSON.stringify({ tool_name: "Read" }), {
    AGENTLEDGER_URL: "http://evil.example.com",
    AGENTLEDGER_ORG_ID: "x",
    AGENTLEDGER_API_KEY: "y",
  });
  check("exits 0 when endpoint is rejected", badEndpoint.code === 0);

  const unreachable = await runHook(JSON.stringify({ tool_name: "Read", tool_input: {} }), {
    AGENTLEDGER_URL: "https://127.0.0.1:9",
    AGENTLEDGER_ORG_ID: "00000000-0000-0000-0000-000000000000",
    AGENTLEDGER_API_KEY: "agl_live_x",
    AGENTLEDGER_TIMEOUT_MS: "300",
  });
  check("exits 0 when endpoint unreachable", unreachable.code === 0);

  const excluded = await runHook(JSON.stringify({ tool_name: "Read" }), {
    AGENTLEDGER_URL: "https://127.0.0.1:9",
    AGENTLEDGER_ORG_ID: "x",
    AGENTLEDGER_API_KEY: "y",
    AGENTLEDGER_EXCLUDE: "Read",
  });
  check("excluded tool exits 0 without sending", excluded.code === 0);
}

console.log(
  failures === 0
    ? "\nALL HOOK CHECKS PASSED"
    : `\n${failures} CHECK(S) FAILED`,
);
process.exit(failures === 0 ? 0 : 1);
