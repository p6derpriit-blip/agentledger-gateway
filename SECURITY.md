# Security

This proxy sits in the path of the tool calls your agents make, so a few
properties are treated as load-bearing. They are covered by tests; if you find
one that does not hold, that is a security bug.

**Recorded, or stopped.** In `enforce` mode a call runs only after its intent is
on the record. In `monitor` mode an outage never blocks a call: records wait and
are sent again. In both modes, calls stop when Ovelin refuses the gateway's key
or won't accept its records.

**What is never recorded.** Tool *results* and resource *bodies* are not written
anywhere: only the fact of the call, its arguments and metadata. Arguments are
scanned and recognised credential formats are masked first. No scanner knows
every format, so don't treat this as a reason to pass secrets to tools.

**Approvals fail closed.** No answer, no connection, or a halt or new deny rule
issued while waiting all mean the call is refused.

**Transport.** Records go over HTTPS to any non-local host, the key travels in a
header, redirects are refused, and every request has a timeout.

**Local rules can tighten Ovelin's rules and never loosen them.** The config
file's rules and the organization's are each read by priority, and the stricter
answer wins: deny over approval over allow. A local `allow` doesn't lift a rule
set in Ovelin, and a record says when a call ran on a local `allow`. The
machine's deny list can't be relaxed by a server at all.

## Limits

- It governs what passes through it. An agent host's built-in tools, or a server
  the host connects to directly, are outside its reach.
- An agent with a shell can reach the same servers and services another way, with
  any credential its user can read. It can also read this gateway's key and send
  records of its own; Ovelin shows which key wrote each record.
- A halt or a new rule reaches a gateway with its next policy request (15 seconds
  by default). While Ovelin can't be reached, `monitor` keeps the last ones and
  goes on; `enforce` stops when they are 10 minutes old. A call already running is
  not interrupted.
- After a key is revoked, calls already allowed within those 15 seconds can run in
  `monitor` mode, and their records are refused.
- A record waiting to be sent, and a local log file, can be deleted by whoever can
  write to the machine. A changed waiting record is detected; a deleted one is not.

## Supported versions

The latest release only.

## Reporting

Please report privately, not in a public issue, through the form at
<https://ovelin.dev/contact?topic=security>.
