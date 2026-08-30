/**
 * Shared ingest transport for AgentLedger client-side integrations.
 *
 * Security properties enforced here so no integration can get them wrong:
 *  - HTTPS required for any non-local host (this payload describes what your AI
 *    touched; it does not go over plaintext).
 *  - The API key travels in an Authorization header, never in a URL, so it
 *    cannot land in an access log.
 *  - Redirects are refused, so the key is never replayed to another host.
 *  - Every request is bounded by an AbortController timeout.
 */

/**
 * Validate and normalize the ingest base URL.
 * @throws if the endpoint is unusable or would send audit data in the clear.
 */
export function validateEndpoint(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error(`AGENTLEDGER_URL is not a valid URL: ${rawUrl}`);
  }
  const isLocal =
    url.hostname === "localhost" ||
    url.hostname === "127.0.0.1" ||
    url.hostname === "::1";
  if (url.protocol !== "https:" && !isLocal) {
    throw new Error(
      `Refusing to send audit events over ${url.protocol}// to a non-local host. Use https://`,
    );
  }
  return url;
}

/**
 * POST one normalized event to /api/ingest/<orgId>.
 *
 * @returns {Promise<{ok: boolean, status: number, body?: string}>}
 * Never throws for network/HTTP failure — callers decide whether a failed audit
 * write should block the action (enforce mode) or not (monitor mode).
 */
export async function sendEvent({
  endpoint,
  orgId,
  apiKey,
  event,
  timeoutMs = 2000,
  userAgent = "agentledger-integration/1.0",
  maxBodyBytes = 200_000,
}) {
  const body = JSON.stringify(event);
  if (body.length > maxBodyBytes) {
    return { ok: false, status: 0, body: "event too large after scrubbing" };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${endpoint.origin}/api/ingest/${orgId}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
        "User-Agent": userAgent,
      },
      body,
      signal: controller.signal,
      redirect: "error",
    });
    let text;
    if (!res.ok) text = await res.text().catch(() => undefined);
    return { ok: res.ok, status: res.status, body: text };
  } catch (err) {
    return { ok: false, status: 0, body: err?.message ?? String(err) };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Authenticated JSON request to an AgentLedger API route.
 *
 * Same guarantees as sendEvent — HTTPS enforced upstream by validateEndpoint,
 * key in a header rather than the URL, redirects refused so the key is never
 * replayed to another host, and a hard timeout on every call.
 *
 * @returns {Promise<{ok: boolean, status: number, data?: any, error?: string}>}
 * Never throws: the gateway decides what a failed policy or approval call means
 * (and for approvals the answer is always "refuse", never "assume allowed").
 */
export async function apiRequest({
  endpoint,
  path,
  method = "GET",
  apiKey,
  body,
  timeoutMs = 5000,
  userAgent,
}) {
  const url = new URL(path, endpoint);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method,
      redirect: "manual",
      signal: controller.signal,
      headers: {
        authorization: `Bearer ${apiKey}`,
        accept: "application/json",
        ...(body ? { "content-type": "application/json" } : {}),
        ...(userAgent ? { "user-agent": userAgent } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    const text = await res.text().catch(() => "");
    let data;
    try {
      data = text ? JSON.parse(text) : undefined;
    } catch {
      data = undefined;
    }
    return res.ok
      ? { ok: true, status: res.status, data }
      : { ok: false, status: res.status, error: data?.error ?? text.slice(0, 200) };
  } catch (err) {
    return { ok: false, status: 0, error: String(err?.message ?? err) };
  } finally {
    clearTimeout(timer);
  }
}
