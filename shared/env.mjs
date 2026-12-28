/**
 * Ovelin was named Reeve, and before that AgentLedger. Integrations read
 * AGENTLEDGER_* variables; this lets OVELIN_* and REEVE_* work too. Precedence
 * is OVELIN_* over REEVE_* over AGENTLEDGER_*. Imported first, for its side
 * effect, by every entry point — before anything reads env.
 */
for (const prefix of ["REEVE_", "OVELIN_"]) {
  for (const [k, v] of Object.entries(process.env)) {
    if (k.startsWith(prefix) && v !== undefined) {
      process.env[`AGENTLEDGER_${k.slice(prefix.length)}`] = v;
    }
  }
}
