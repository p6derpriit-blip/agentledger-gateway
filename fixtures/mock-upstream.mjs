#!/usr/bin/env node
/**
 * Minimal MCP server used as a proxy target in the gateway tests.
 * Speaks newline-delimited JSON-RPC on stdio, like any real MCP server.
 *
 * MOCK_NAME    label echoed back in results, so tests can prove routing.
 * MOCK_EXTRA_TOOLS=1 adds "slow" (answers after args.ms) and "env" (names of
 *              the credentials it can see).
 * MOCK_CRASH=1 exit immediately after initialize (upstream-failure test).
 */

import { createRequire } from "node:module";
const require = createRequire(import.meta.url);

const NAME = process.env.MOCK_NAME || "mock";
// MOCK_CALL_LOG: append every tools/call this upstream ACTUALLY receives.
// Without this, a test can only prove the caller saw an error — not that a
// blocked call failed to reach the tool, which is the security property.
const CALL_LOG = process.env.MOCK_CALL_LOG;
const recordCall = (name) => {
  if (!CALL_LOG) return;
  try { require("node:fs").appendFileSync(CALL_LOG, name + "\n"); } catch {}
};
const send = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);

const TOOLS = [
  {
    name: "echo",
    description: "Echo the given text back",
    inputSchema: {
      type: "object",
      properties: { text: { type: "string" } },
      required: ["text"],
    },
  },
  {
    name: "read_file",
    description: "Pretend to read a file",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" } },
      required: ["path"],
    },
  },
  ...(process.env.MOCK_EXTRA_TOOLS === "1"
    ? ["slow", "env"].map((name) => ({ name, description: name, inputSchema: { type: "object", properties: {} } }))
    : []),
  {
    name: "boom",
    description: "Always fails",
    inputSchema: { type: "object", properties: {} },
  },
];

// Splits on "\n" only: readline would also split at U+2028.
let buffered = "";
process.stdin.setEncoding("utf8").on("data", (chunk) => {
  const lines = (buffered + chunk).split("\n");
  buffered = lines.pop();
  lines.forEach(onLine);
});
function onLine(line) {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.id == null) {
    // Some real servers run a tools/call sent without an id. Counted, so a
    // test can prove the gateway never lets one through.
    if (msg.method === "tools/call") recordCall(`no-id:${msg.params?.name}`);
    if (msg.method === "notifications/cancelled") recordCall(`cancelled ${msg.params?.requestId}`);
    return; // notification
  }

  switch (msg.method) {
    case "initialize":
      send({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          protocolVersion: msg.params?.protocolVersion ?? "2024-11-05",
          capabilities: { tools: {}, resources: {} },
          serverInfo: { name: NAME, version: "0.0.1" },
        },
      });
      if (process.env.MOCK_CRASH === "1") setTimeout(() => process.exit(1), 20);
      return;

    case "tools/list":
      return send({ jsonrpc: "2.0", id: msg.id, result: { tools: TOOLS } });

    case "tools/call": {
      const { name, arguments: args } = msg.params ?? {};
      recordCall(name);
      if (name === "slow") {
        return void setTimeout(
          () => send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "slow done" }] } }),
          Number(args?.ms) || 1000,
        );
      }
      if (name === "env") {
        const names = Object.keys(process.env).filter((k) => /API_KEY|ORG_ID|_URL$/.test(k));
        return send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: names.join(",") }] } });
      }
      if (name === "boom") {
        return send({
          jsonrpc: "2.0",
          id: msg.id,
          result: { content: [{ type: "text", text: "exploded" }], isError: true },
        });
      }
      if (name === "read_file") {
        // Deliberately returns "file contents" containing a secret, to prove the
        // gateway never forwards result content to the audit trail.
        return send({
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            content: [
              {
                type: "text",
                text: `SUPER_SECRET_FILE_BODY sk-mockliveKEY0123456789abcd path=${args?.path}`,
              },
            ],
          },
        });
      }
      if (name === "echo") {
        return send({
          jsonrpc: "2.0",
          id: msg.id,
          result: { content: [{ type: "text", text: `${NAME}:${args?.text ?? ""}` }] },
        });
      }
      // Strict on purpose: a real MCP server rejects names it doesn't own. A
      // permissive fallback here once hid a gateway bug where the namespaced
      // alias was forwarded upstream instead of the upstream's own tool name.
      return send({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: `unknown tool: ${name}` }],
          isError: true,
        },
      });
    }

    case "resources/list":
      return send({
        jsonrpc: "2.0",
        id: msg.id,
        result: { resources: [{ uri: "file:///notes.txt", name: "notes" }] },
      });

    case "resources/read":
      return send({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          contents: [
            { uri: msg.params?.uri, mimeType: "text/plain", text: "RESOURCE_BODY_SECRET" },
          ],
        },
      });

    default:
      return send({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32601, message: `Method not found: ${msg.method}` },
      });
  }
}
