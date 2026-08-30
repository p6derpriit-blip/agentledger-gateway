# Security

This proxy sits in the path of every tool call your agents make, so a few
properties are treated as load-bearing rather than nice to have. They are
covered by tests; if you find one that does not hold, that is a security bug.

**What is never recorded.** Tool *results* and resource *bodies* are not written
to any sink — only the fact of the call, its arguments, and metadata. Arguments
are scanned and credentials masked before anything is stored. The tests assert
this negatively (a known secret and a known result string must be absent from
the output), because it is the property most likely to regress quietly.

**Failing closed.** In `enforce` mode a call is refused if it cannot be
recorded. An approval gate refuses when the backend is unreachable, when the
request cannot be opened, and when nobody answers in time. A control that opens
under failure is worse than none, because it gets believed.

**Transport.** Audit events go over HTTPS to any non-local host, the API key
travels in a header rather than a URL, redirects are refused so a key is never
replayed elsewhere, and every request is bounded by a timeout.

**Local rules win ties.** A rule in your own config file takes precedence over
one fetched from a server at equal priority, and the machine-local deny list
cannot be relaxed by a remote rule at all.

## Reporting

Please report vulnerabilities privately rather than opening a public issue.
Open a GitHub security advisory on this repository, or email the address in the
repository profile. A first response should come within a few days.
