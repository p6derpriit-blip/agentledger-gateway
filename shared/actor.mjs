import { hostname, userInfo } from "node:os";

/**
 * Who is at this machine, the same for the gateway, the guard and the hook: one
 * call used to carry two different actors. It is
 * what this machine says about itself, not a verified identity.
 */
export function detectActor(env = process.env) {
  const named = env.AGENTLEDGER_ACTOR || env.GIT_AUTHOR_EMAIL || env.EMAIL;
  if (named) return String(named).slice(0, 200);
  try {
    return `${userInfo().username}@${hostname()}`.slice(0, 200);
  } catch {
    return null;
  }
}
