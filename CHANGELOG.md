# Changelog

## 1.4.0

**Recommended for everyone.** Security fixes from an adversarial review.

### Changed: please read before upgrading

- **Tool servers no longer get your whole environment.** They get what a program
  needs to run (`PATH`, `HOME`, locale, proxy and certificate settings…) and
  their own `env` block. If a server relied on another variable, add it to its
  `env` block or name it in `OVELIN_PASS_ENV`.
- **In `enforce` mode with Ovelin set up, only Ovelin's answer counts as
  recorded.** A local log file no longer stands in for it during an outage.
- **Rules match however you write the name**: `github:delete_repo`,
  `github/delete_repo`, `mcp__ovelin__github__delete_repo`, any letter case.
  Rules that never matched may start to: check them after upgrading.
- **An `allow` rule with `arg_contains` is no longer followed.** The agent writes
  the arguments, so it could add the text to any call.
- A pattern that can't match, such as `github:delete_*`, stops the gateway from
  starting instead of being ignored.
- Server names can't contain `__` or end in `_`.
- `OVELIN_POLICY_REFRESH_MS` is at most 60 seconds; `enforce` mode no longer
  accepts `OVELIN_POLICY_MAX_AGE_MS=0` or a log file like `/dev/null`.

### Added

- Approval requests are redacted before they leave the machine, and complete:
  nothing is cut from what the reviewer sees.
- Records say what a limit left out, keep the start and the end of long text, and
  carry a digest and the size of all the arguments.
- Waiting records are written to disk at once, so a killed process leaves them
  behind. Each is signed: a changed one is not sent, and that is recorded.
- A gateway started during an outage uses the last rules and halt it had.
- An approved call does not run if the rules can't be checked again first.
- A tool server that changes its tools' descriptions is recorded.
- `OVELIN_API_KEY_FILE`: read the key from a file instead of the environment.
- Claude Code guard: the agent can't edit the guard, its settings or the gateway
  config; reviewers see what would be written; `onFailure: "block"` in the example
  settings makes a guard that can't start stop the call.

### Fixed

- One slow tool server no longer holds up the others.
- `monitor` mode no longer waits 2 seconds per call while Ovelin hangs.
- A `BEGIN PRIVATE KEY` marker no longer hides the text after it.

## 1.3.0

**Recommended for everyone. Upgrade from any earlier version.** This release
contains security and reliability fixes for how the gateway enforces rules and
records calls.

### Changed: please read before upgrading

- **The gateway no longer starts with nowhere to record.** Set
  `OVELIN_LOG_FILE`, or the three hosted settings. To proxy without any record
  on purpose, set `OVELIN_ALLOW_UNLOGGED=1`.
- **Put settings in the `env` block of your MCP host's config.** Most hosts do
  not pass on variables exported in a shell profile.
- **When Ovelin refuses the gateway's key, calls stop**, in `monitor` mode too.
  An outage still doesn't stop them.
- **`server:*` and `server:tool` rules now match.** Rules written that way
  before may start to take effect: check them after upgrading.
- **A rule in the config file can't lift a rule set in Ovelin.** The two sets
  are read separately and the stricter answer wins. A record says when a call
  ran on a local `allow`.
- With an agent key, `OVELIN_AGENT` is ignored: the key names the agent.
- Tool calls sent without a request id are dropped.

### Added

- **Claude Code's built-in tools** (shell, edits, web) can follow the same rules:
  see [`claude-code/`](claude-code/README.md).
- Calls run side by side: one waiting for approval no longer holds up the rest.
- A cancelled call never starts, even if someone approves it later, and its
  question is taken back. If it is already running, the tool server is told.
- Records that can't be delivered wait, are sent again, and survive a restart.
- A call cut off by a shutdown is recorded with outcome `unknown`.
- Rules are checked again after an approval, before the call runs.
- `resources/read` and `prompts/get` follow the same rules as tool calls.
- In `enforce` mode, calls are refused when the hosted policy could not be
  loaded, or is older than `OVELIN_POLICY_MAX_AGE_MS` (10 minutes).
- `OVELIN_*` names for every setting. `AGENTLEDGER_*` still works.

### Fixed

- A line separator character inside a message no longer makes a call hang.
- A call whose tool never answered is recorded as `unknown`, not as a failure.
- `arg_contains` finds text with quotes, backslashes, extra spaces or
  look-alike characters.
- More credential formats are masked, and masking stays fast on large input.
- The local log file is readable by its owner only.
- A misspelt rule or an unusable condition stops the gateway at startup.

## 1.0.0

First public release.
