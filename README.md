# Ovelin Gateway

A logging and policy proxy for the **Model Context Protocol**. Your AI host
connects to the gateway; the gateway connects to your real MCP servers. Every
tool call to those servers passes through it: recorded, and refused if your
rules say so.

```
  host                gateway                     upstream MCP servers
┌────────┐   MCP    ┌───────────────────┐  MCP   ┌────────────────────┐
│ Claude │ ───────▶ │  policy · record   │ ─────▶ │ filesystem, github │
│ Cursor │ ◀─────── │                    │ ◀───── │ postgres, custom…  │
└────────┘          └───────────────────┘        └────────────────────┘
```

No dependencies. No account required. (The repository keeps its original name,
`agentledger-gateway`.)

> **Upgrading from 1.0.0?** Do, and read the [changelog](CHANGELOG.md) first:
> a few defaults changed.

## Why a proxy and not an MCP tool

An MCP server can expose a `log_action` tool, but a tool is something the model
*chooses* to call. The gateway sits in the transport path, so calls the host
makes to the servers behind it always pass through it.

It covers those servers only. A host's built-in tools, such as a shell or file
editor, and servers you leave connected directly, don't pass through it. For
Claude Code, the hooks in [`claude-code/`](claude-code/README.md) cover those too.

**An agent with a shell can get around it.** It can start a tool server itself,
or call the service behind it, with any credential your user can read. Rules here
stop the call, not every other way to the same result. Where that matters, run
the gateway and its credentials as another user or on another machine.

## Quick start

Needs Node.js 20 or later.

**1. Describe your servers.** Copy `gateway.config.example.json` to
`gateway.config.json` and paste in the `mcpServers` entries your host uses now.

**2. Point your host at the gateway instead.** Replace those entries with one:

```json
{
  "mcpServers": {
    "ovelin": {
      "command": "node",
      "args": ["/absolute/path/to/agentledger-gateway/agentledger-gateway.mjs"],
      "env": {
        "OVELIN_GATEWAY_CONFIG": "/absolute/path/to/gateway.config.json",
        "OVELIN_LOG_FILE": "/absolute/path/to/agent-audit.jsonl"
      }
    }
  }
}
```

Keep the settings in this `env` block. Most hosts start servers with a clean
environment, so variables from your shell profile don't arrive.

**3. Restart the host.** Tools appear as `filesystem__read_file`. Call one, and
a line lands in `agent-audit.jsonl`:

```json
{"source":"mcp_gateway","agent_name":"MCP Gateway","action":"mcp:github/create_issue","outcome":"success","actor":"you@example.com","timestamp":"…","metadata":{"upstream_server":"github","tool_name":"create_issue","phase":"outcome","duration_ms":412},"recorded_at":"…"}
```

## Policy

Rules live in the same config file. They are read in ascending `priority` and
**the first match wins**, so a narrow `allow` can sit in front of a broad `deny`.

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

- `tool_pattern`: an exact name, `server:*`, or `*`. Any form a host shows works:
  `github:x`, `github__x`, `github/x`, in any letter case.
- `arg_contains`: optional text to look for in the arguments, on a rule that
  denies or asks. A best-effort match, not a boundary: arguments can be encoded,
  split or reworded.
- A call no rule matches is allowed.
- With an Ovelin account, the organization's rules are read the same way, as a
  second list, and the stricter answer wins (deny, then approval, then allow).
  A rule in this file can add a restriction; it can't lift one set in Ovelin.
- A blocked call is still recorded.

## Modes

| | `monitor` (default) | `enforce` |
|---|---|---|
| Deny and approval rules | Applied | Applied |
| Records can't be written right now | Calls run; records for Ovelin wait and are sent again | Calls are refused |
| Ovelin refuses the key | Calls are refused | Calls are refused |
| Nowhere to record | Doesn't start | Doesn't start |

`enforce` records the intent *before* the call runs, so it writes two events per
call and adds that write to the call's latency.

## Blocking credentials and tools

`OVELIN_BLOCK_SECRETS=1` refuses a call whose arguments contain what looks like
a live credential. `OVELIN_DENY_TOOLS=github:delete_repo,drop_table` is a
machine-local deny list that no rule can relax.

## What it never records

Tool **results** and resource **bodies**. Arguments are recorded, with
recognised credential formats masked first. Other personal data in arguments is
recorded as it is.

## Optional: Ovelin

Connect it to [Ovelin](https://ovelin.dev) and the same events go to a shared,
tamper-evident trail, with central rules, an organization-wide halt, and
**approvals**: a call waits until a person answers. Add to the `env` block. The
file then holds your key, so keep it out of git (a project's `.mcp.json` is
often committed):

```json
"OVELIN_URL": "https://ovelin.dev",
"OVELIN_ORG_ID": "your-organization-id",
"OVELIN_API_KEY": "agl_agent_…"
```

You can use both at once; in `enforce` mode only Ovelin's answer then counts as
recorded. Records that can't be sent are kept in `~/.ovelin/spool`, readable by
you only, and sent later. An agent running as you can delete them.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `OVELIN_GATEWAY_CONFIG` | required | Path to your JSON config |
| `OVELIN_LOG_FILE` | none | Local record, one JSON object per line |
| `OVELIN_MODE` | `monitor` | `monitor` or `enforce` |
| `OVELIN_URL`, `OVELIN_ORG_ID`, `OVELIN_API_KEY` | none | Ovelin; set all three |
| `OVELIN_API_KEY_FILE` | none | Read the key from this file instead |
| `OVELIN_PASS_ENV` | none | Extra environment variables tool servers may see, comma-separated |
| `OVELIN_AGENT` | `MCP Gateway` | This agent's name; ignored with an agent key |
| `OVELIN_ACTOR` | user@host | Who is driving |
| `OVELIN_BLOCK_SECRETS` | off | Refuse calls carrying credentials |
| `OVELIN_DENY_TOOLS` | none | Comma-separated deny list |
| `OVELIN_ALLOW_UNLOGGED` | off | Proxy without any record |
| `OVELIN_UPSTREAM_TIMEOUT_MS` | `300000` | Longest a tool call may take |
| `OVELIN_POLICY_REFRESH_MS` | `15000` | How long central rules are cached, at most 60000; also the delay of a halt |
| `OVELIN_POLICY_MAX_AGE_MS` | `600000` | `enforce`: oldest central policy to trust |
| `OVELIN_APPROVAL_TIMEOUT_MS` | `120000` | How long a call waits for approval |
| `OVELIN_SPOOL_DIR` | `~/.ovelin/spool` | Where unsent records are kept |
| `OVELIN_DEBUG` | off | `1` for more on stderr |

The older `AGENTLEDGER_*` names work too.

## Tests

```bash
npm test
```

There is nothing to install. The suites start the real gateway against a mock
server and count what actually ran.

## License

MIT
