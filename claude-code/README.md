# Ovelin for Claude Code

Claude Code has tools of its own (shell, file edits, web fetches) that never pass
through the [MCP gateway](../). Two hooks cover them:

| | When | What it does | If something goes wrong |
|---|---|---|---|
| **Guard** `ovelin-guard.mjs` | Before each call | Applies your Ovelin rules, approvals, the halt, and a paused or revoked agent | `enforce`: the call is refused. `monitor`: an outage lets it run. A call over 10 MB is refused in both, since it can't be checked |
| **Audit hook** `agentledger-hook.mjs` | After each call | Records what ran and how it ended | Never blocks; the record is lost |

Hooks run in the host, outside the model's control: the model can't choose to
skip them. Whoever can edit Claude Code's settings or these files can remove
them, **and an agent with a shell is someone who can**. The guard refuses edits to
its own files and settings, but a shell command can always be written to hide what
it does. Wherever the agent isn't fully trusted, install the hooks in **managed
settings** and keep this folder where the agent's user can't write. Without that,
they record and restrain a cooperative agent.

The guard only ever says no. When a call is allowed, Claude Code's own
permission prompts still apply, and an Ovelin approval doesn't replace them.

## Install

**1. Get your credentials** — Ovelin → Settings → API keys. Create a key for
this one agent (`agl_agent_…`).

**2. Make them available to Claude Code**: in the `env` block of
`~/.claude/settings.json`, or exported in the shell you start it from. Never in
a settings file that is committed to git.

```bash
export OVELIN_URL="https://ovelin.dev"
export OVELIN_ORG_ID="your-org-uuid"
export OVELIN_API_KEY="agl_agent_..."
export OVELIN_MODE="monitor"   # or enforce: nothing runs that can't be recorded
```

**3. Register the hooks** in `.claude/settings.json` (this project) or
`~/.claude/settings.json` (everywhere), see `settings.example.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [
        { "type": "command", "command": "node /absolute/path/to/claude-code/ovelin-guard.mjs", "timeout": 300, "onFailure": "block" } ] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [
        { "type": "command", "command": "node /absolute/path/to/claude-code/agentledger-hook.mjs", "timeout": 5 } ] }
    ],
    "PostToolUseFailure": [
      { "matcher": "*", "hooks": [
        { "type": "command", "command": "node /absolute/path/to/claude-code/agentledger-hook.mjs", "timeout": 5 } ] }
    ]
  }
}
```

`"onFailure": "block"` matters: without it, a guard that can't start (a missing
file, a crash, no `node`) lets the call run unchecked.

Leave out `PreToolUse` to record without blocking. Keep its timeout above your
approval timeout (120 s by default) plus 45 s: a hook Claude Code has to stop
does not block the call.

**Writing rules.** Built-in tools are `claude_code:Bash`, `claude_code:Write` and
so on; the bare name works too, and `claude_code:*` covers them all. A tool of an
MCP server Claude Code connects to directly is `server:tool`. For tools that
arrive through the gateway (a server named `ovelin`), deny rules and the halt are
checked here too; asking a person and recording are left to the gateway. A rule on
`Write` does not cover `Edit`, or a shell command that writes. Text
conditions match the real arguments, but a shell command can be written in many
ways: treat them as a safety net, not a wall.

The guard asks Ovelin before every call, which adds one request to each. Records
it couldn't send are kept in `~/.ovelin/spool` and sent by a later call, once
Ovelin answers again.

**4. Register the agent** (optional but recommended) — create an agent named
`Claude Code` in Ovelin → Agents so events attach to it and get a risk
rating. Otherwise they're logged as unregistered "shadow AI", which raises an
alert by design.

**5. Verify** — run any command in Claude Code, then check the Audit Log. To
debug, set `AGENTLEDGER_DEBUG=1` and watch stderr.

## What gets sent — and what never does

The hook transmits **metadata only**. This is the part worth reading closely.

| Sent | Never sent |
|---|---|
| Tool name (`tool:Bash`, `tool:Read`) | **File contents** — read or written |
| File *paths* | **Command output** / stdout |
| Shell command text (scrubbed; the start and the end when it is long, with a digest of all of it) | **Search results** |
| URL origin + path (query stripped) | **Transcript / conversation content** |
| Success or failure | URL query strings |
| Result **size** in bytes | Anything matching a credential pattern |
| Sensitivity classification | Environment variables |
| Actor (you) + session correlation id | The transcript file path |

**When a rule asks for approval**, the reviewer has to see what they approve, so
that one request also carries what would be written (up to 6,000 characters, with
recognised credentials masked). The trail doesn't.

The result *size* is sent deliberately: volume is what makes exfiltration
detectable ("this agent read 400 MB of customer data in an hour") without
retaining the data itself.

## Security design

This script sends data off your machine, so it is built defensively.

1. **Metadata only.** Tool results are structurally never read for content — the
   mapper extracts counts and status through a per-tool allowlist. Unknown tools
   fall back to a fully scrubbed input, with any content field reduced to its size, so coverage doesn't silently regress when
   Claude Code adds tools.
2. **Client-side redaction.** Credentials are stripped *before* anything leaves
   the machine — by key name (`api_key`, `password`, `authorization`, …) and by
   value shape (OpenAI/AWS/Google/GitHub/Slack keys, JWTs, private key blocks,
   URL credentials, `token=` assignments). The server redacts again
   independently; the hook never relies on that.
3. **HTTPS enforced.** Plaintext `http://` to a non-local host is refused
   outright, and so is sending while `NODE_TLS_REJECT_UNAUTHORIZED=0` is set.
4. **Header auth.** The API key travels in `Authorization: Bearer`, never in a
   URL, so it can't land in an access log. Redirects are refused
   (`redirect: "error"`) so the key is never replayed to another host.
5. **The audit hook is fail-open.** Every error path exits 0 silently. A broken
   audit hook must never break your session — and it never writes to stdout,
   which is part of the hook protocol.
6. **Bounded.** Caps on stdin (10 MB; past that only the tool and the size are
   recorded), per-field strings (512 characters), array items,
   object depth, and total payload (200 KB), plus a 2s timeout.
7. **No secrets in committed config.** Credentials come from the environment
   only.

### Options

| Variable | Effect |
|---|---|
| `AGENTLEDGER_EXCLUDE` | Comma-separated tools to skip entirely, e.g. `Read,Glob` |
| `AGENTLEDGER_REDACT_PATHS=1` | Send basenames only — full paths can carry usernames or client names |
| `AGENTLEDGER_AGENT` | Agent name to attribute to (default `Claude Code`) |
| `AGENTLEDGER_ACTOR` | Override the detected human identity |
| `AGENTLEDGER_TIMEOUT_MS` | Request timeout (default 2000) |
| `AGENTLEDGER_DEBUG=1` | Diagnostics to stderr |

### Privacy note for EU / GDPR

The hook records an **actor** (your email or OS username) and the paths your AI
touched — that is personal data under GDPR, and it is the point: attribution is
what makes the trail useful. Before rolling this out to a team, tell them it's
running, and use `AGENTLEDGER_REDACT_PATHS=1` if directory names would reveal
client identities. Deleting the organization in Ovelin erases all of it.

## Threat model — what this does and doesn't defend against

**Defends against:** an AI agent quietly touching sensitive files; unattributed
AI activity; secrets accidentally transiting into your audit store; an auditor
asking "what has your AI actually done?"; after-the-fact tampering (every record
is HMAC-sealed and append-only server-side).

**Does not defend against:** a developer who removes the hook from their own
settings (it's local config — for enforced coverage you need a managed policy or
files the agent can't write); an agent that uses its shell to get around the hooks; a compromised machine, where the attacker controls the
hook anyway; anything Claude Code does outside the tool-call path.

The honest framing: this records the tool calls Claude Code makes on machines
where it is installed and left in place. It is not tamper-proof coverage of a
machine the agent controls.

## Testing

```bash
node integrations/claude-code/test-hook.mjs
```

44 offline checks — redaction, result-suppression, transport safety, fail-open.
Redaction rules live in `integrations/shared/` and are shared with the MCP
gateway, so a fix lands in one place.
No network or database required.

For the full pipeline against a running dev server and real Supabase:

```bash
DEV_URL=http://localhost:3012 node --env-file=.env.local --experimental-strip-types scripts/e2e-claude-hook.ts
```

Spawns the real hook binary with realistic payloads and asserts that file
contents, command output, and tokens never reach the database — while the audit
value (paths, classification, actor, outcome, hash) does.
