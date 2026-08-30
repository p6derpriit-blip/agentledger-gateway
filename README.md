# AgentLedger Gateway

A logging and policy proxy for the **Model Context Protocol**. Your AI host
connects to the gateway; the gateway connects to your real MCP servers. Every
tool call passes through it — recorded, and optionally refused.

```
  host                gateway                     upstream MCP servers
┌────────┐   MCP    ┌───────────────────┐  MCP   ┌────────────────────┐
│ Claude │ ───────▶ │  log · policy      │ ─────▶ │ filesystem, github │
│ Cursor │ ◀─────── │  ↓ audit trail     │ ◀───── │ postgres, custom…  │
└────────┘          └───────────────────┘        └────────────────────┘
```

Zero dependencies. One file you can read in an afternoon. No account required.

## Why a proxy and not an MCP tool

An MCP server can expose a `log_action` tool — but a tool is something the model
*chooses* to call. "The AI recorded what it felt like recording" is not evidence.

The gateway sits in the **transport path**. The model cannot route around it,
because it is the only thing the host is connected to. That difference is the
entire design rationale.

| | Coverage | Model can skip it |
|---|---|---|
| `log_action` MCP tool | Voluntary | **Yes** |
| **This gateway** | **Complete** | **No** |

## Quick start

**1. Describe your upstream servers.** Copy `gateway.config.example.json` to
`gateway.config.json` and paste in the `mcpServers` entries your host already
uses — the shape is identical, so it is a copy and paste.

**2. Point your host at the gateway instead.**

```json
{
  "mcpServers": {
    "agentledger": {
      "command": "node",
      "args": ["/absolute/path/to/agentledger-gateway/agentledger-gateway.mjs"],
      "env": {
        "AGENTLEDGER_GATEWAY_CONFIG": "/absolute/path/to/gateway.config.json",
        "AGENTLEDGER_LOG_FILE": "/absolute/path/to/agent-audit.jsonl"
      }
    }
  }
}
```

(Clone this repo anywhere and point at the file. There is nothing to build and
nothing to install.)

That is the whole setup. Restart your host and every tool call lands in
`agent-audit.jsonl`, one JSON object per line:

```json
{"source":"mcp_gateway","action":"mcp:github/create_issue","outcome":"success","actor":"you@example.com","timestamp":"…","metadata":{"upstream_server":"github","tool_name":"create_issue","duration_ms":412}}
```

## What it never records

Tool **results** and resource **bodies** never reach any sink. Only the fact of
the call, its arguments and metadata. Arguments are scanned before storage and
anything that looks like a credential is masked.

This is asserted negatively in the tests — a known secret and a known result
string must be *absent* from the output — because it is the property most likely
to regress without anyone noticing.

## Policy

Rules live in the same config file. They are evaluated in ascending `priority`
and **the first match wins**, so a narrow `allow` can sit in front of a broad
`deny` without needing negation.

```json
{
  "policy": {
    "rules": [
      { "name": "Never touch production", "tool_pattern": "*",
        "arg_contains": "production", "action": "deny", "priority": 10 },
      { "name": "Reading GitHub is fine", "tool_pattern": "github:get_file_contents",
        "action": "allow", "priority": 20 }
    ]
  }
}
```

`tool_pattern` accepts an exact tool name, a `server:*` prefix, or `*`.
`arg_contains` is an optional case-insensitive substring of the serialized
arguments. A blocked call is still recorded — the attempt is evidence too.

## Modes

```bash
AGENTLEDGER_MODE=monitor   # log best-effort, never block a call (default)
AGENTLEDGER_MODE=enforce   # no unlogged actions: if it cannot be recorded, it is refused
```

`enforce` writes the intent *before* the call runs and refuses if that write
fails. It costs an extra event per call and adds the write to call latency.

## Blocking credentials

```bash
AGENTLEDGER_BLOCK_SECRETS=1
```

Refuses any tool call whose arguments contain what looks like a live credential,
before it reaches the upstream server. Catches API keys, private keys, tokens
and card numbers by shape.

```bash
AGENTLEDGER_DENY_TOOLS=delete_repository,drop_database
```

A machine-local deny list. It is absolute: no rule from anywhere can relax it.

## Optional: a hosted backend

Point the gateway at [AgentLedger](https://agentledger-steel.vercel.app) and the
same events go to a tamper-evident, org-wide audit trail instead of a local file
— with centrally managed rules, an org-wide kill switch, and **approval gates**,
where a call is paused mid-flight until a human approves it in the browser or
from Slack.

```bash
export AGENTLEDGER_URL="https://your-instance"
export AGENTLEDGER_ORG_ID="…"
export AGENTLEDGER_API_KEY="agl_live_…"
```

Both sinks can run at once. Approval gates need the hosted backend, because
there is nowhere local for a person to answer.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `AGENTLEDGER_GATEWAY_CONFIG` | — | **Required.** Path to your JSON config. |
| `AGENTLEDGER_LOG_FILE` | — | Local JSONL audit file. |
| `AGENTLEDGER_MODE` | `monitor` | `monitor` or `enforce`. |
| `AGENTLEDGER_BLOCK_SECRETS` | off | `1` refuses calls carrying credentials. |
| `AGENTLEDGER_DENY_TOOLS` | — | Comma-separated absolute deny list. |
| `AGENTLEDGER_AGENT` | `MCP Gateway` | Name reported for this agent. |
| `AGENTLEDGER_ACTOR` | detected | Who is driving; falls back to user@host. |
| `AGENTLEDGER_DEBUG` | off | `1` for verbose stderr. |
| `AGENTLEDGER_UPSTREAM_TIMEOUT_MS` | `30000` | Per-call upstream timeout. |
| `AGENTLEDGER_URL` / `_ORG_ID` / `_API_KEY` | — | Hosted backend. |
| `AGENTLEDGER_POLICY_REFRESH_MS` | `15000` | Rule cache; also the kill-switch delay. |
| `AGENTLEDGER_APPROVAL_TIMEOUT_MS` | `120000` | How long a paused call waits. |

## Tests

```bash
npm test
```

No install step — there are no dependencies, which is deliberate for something
that sees every tool call your agents make.

The suite spawns the real gateway against a real mock upstream and drives it
over stdio exactly as a host would. The assertions that matter are the negative
ones: results must not leak, credentials must not be stored, and every failure
path must refuse rather than pass a call through.

## License

MIT
