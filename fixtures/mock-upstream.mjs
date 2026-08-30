#!/usr/bin/env node
/**
 * Minimal MCP server used as a proxy target in the gateway tests.
 * Speaks newline-delimited JSON-RPC on stdio, like any real MCP server.
 *
 * MOCK_NAME    label echoed back in results, so tests can prove routing.
 * MOCK_CRASH=1 exit immediately after initialize (upstream-failure test).
 */

import { createInterface } from "node:readline";

const NAME = process.env.MOCK_NAME || "mock";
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
  {
    name: "boom",
    description: "Always fails",
    inputSchema: { type: "object", properties: {} },
  },
];

createInterface({ input: process.stdin }).on("line", (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.id == null) return; // notification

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
});
