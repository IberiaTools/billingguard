import crypto from "node:crypto";

export type ChaosProvider = "stripe" | "polar" | "paddle" | "lemonsqueezy";

export interface ChaosStepResult {
  step: string;
  eventId: string;
  expected: string;
  httpStatus: number;
  passed: boolean;
  detail: string;
}

export interface ChaosReplayReport {
  provider: ChaosProvider;
  targetUrl: string;
  dryRun: boolean;
  passed: boolean;
  steps: ChaosStepResult[];
}

export function assertAllowedTarget(targetUrl: string, allowStaging = false): URL {
  const u = new URL(targetUrl);
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(`Unsupported protocol: ${u.protocol}`);
  }
  const host = u.hostname.toLowerCase();
  const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (!isLocal && !allowStaging) {
    throw new Error(
      `SSRF guard blocked non-localhost target (${host}). Pass --allow-staging only for authorized staging URLs.`
    );
  }
  return u;
}

export function signPayload(
  provider: ChaosProvider,
  rawBody: string,
  secret: string,
  timestampSec: number,
  eventId: string
): Record<string, string> {
  if (provider === "stripe") {
    const mac = crypto.createHmac("sha256", secret).update(`${timestampSec}.${rawBody}`).digest("hex");
    return { "stripe-signature": `t=${timestampSec},v1=${mac}` };
  }
  if (provider === "polar") {
    const msg = `${eventId}.${timestampSec}.${rawBody}`;
    const key = secret.startsWith("whsec_") ? Buffer.from(secret.slice(6), "base64") : Buffer.from(secret, "utf8");
    const mac = crypto.createHmac("sha256", key).update(msg).digest("base64");
    return {
      "webhook-id": eventId,
      "webhook-timestamp": String(timestampSec),
      "webhook-signature": `v1,${mac}`,
    };
  }
  if (provider === "paddle") {
    const mac = crypto.createHmac("sha256", secret).update(`${timestampSec}:${rawBody}`).digest("hex");
    return { "paddle-signature": `ts=${timestampSec};h1=${mac}` };
  }
  const mac = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  return { "x-signature": mac };
}

function makeEventBody(provider: ChaosProvider, type: string, eventId: string, createdSec: number): string {
  if (provider === "stripe") {
    return JSON.stringify({ id: eventId, object: "event", type, created: createdSec, data: { object: { id: "cs_test_bg", customer: "cus_test_bg" } } });
  }
  if (provider === "polar") {
    return JSON.stringify({ id: eventId, type, timestamp: new Date(createdSec * 1000).toISOString(), data: { id: "ord_test_bg" } });
  }
  if (provider === "paddle") {
    return JSON.stringify({ event_id: eventId, event_type: type, occurred_at: new Date(createdSec * 1000).toISOString(), data: { id: "txn_test_bg" } });
  }
  return JSON.stringify({ meta: { event_name: type, event_id: eventId }, data: { id: "ord_test_bg" } });
}

export async function runChaosReplay(options: {
  provider: ChaosProvider;
  targetUrl: string;
  secret: string;
  allowStaging?: boolean;
  dryRun?: boolean;
  timeoutMs?: number;
}): Promise<ChaosReplayReport> {
  const { provider, targetUrl, secret, allowStaging = false, dryRun = false } = options;
  assertAllowedTarget(targetUrl, allowStaging);
  const timeoutMs = Math.min(Math.max(500, options.timeoutMs ?? 15000), 15000);
  const nowSec = Math.floor(Date.now() / 1000);

  const eventMap: Record<ChaosProvider, { grant: string; revoke: string }> = {
    stripe: { grant: "checkout.session.completed", revoke: "charge.refunded" },
    polar: { grant: "order.paid", revoke: "subscription.revoked" },
    paddle: { grant: "transaction.completed", revoke: "adjustment.created" },
    lemonsqueezy: { grant: "order_created", revoke: "subscription_cancelled" },
  };
  const ev = eventMap[provider];
  const grantId = `evt_bg_grant_${nowSec}`;
  const revokeId = `evt_bg_revoke_${nowSec}`;
  const staleId = `evt_bg_stale_${nowSec}`;

  const plan = [
    { step: "valid_grant", eventId: grantId, type: ev.grant, ts: nowSec, tamper: false, expected: "2xx", check: (s: number) => s >= 200 && s < 300 },
    { step: "duplicate_replay", eventId: grantId, type: ev.grant, ts: nowSec, tamper: false, expected: "2xx (idempotent)", check: (s: number) => s >= 200 && s < 300 },
    { step: "tampered_signature", eventId: `evt_bg_bad_${nowSec}`, type: ev.grant, ts: nowSec, tamper: true, expected: "400/401/403", check: (s: number) => s === 400 || s === 401 || s === 403 },
    { step: "revocation_event", eventId: revokeId, type: ev.revoke, ts: nowSec + 1, tamper: false, expected: "2xx", check: (s: number) => s >= 200 && s < 300 },
    { step: "stale_out_of_order", eventId: staleId, type: ev.grant, ts: nowSec - 3600, tamper: false, expected: "non-5xx", check: (s: number) => s >= 200 && s < 500 },
  ];

  const steps: ChaosStepResult[] = [];
  for (const item of plan) {
    const body = makeEventBody(provider, item.type, item.eventId, item.ts);
    const sigHeaders = signPayload(provider, body, item.tamper ? `${secret}_TAMPERED` : secret, item.ts, item.eventId);

    if (dryRun) {
      steps.push({
        step: item.step,
        eventId: item.eventId,
        expected: item.expected,
        httpStatus: 0,
        passed: true,
        detail: `Dry-run signed header keys: ${Object.keys(sigHeaders).join(", ")}`,
      });
      continue;
    }

    const res = await fetch(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...sigHeaders },
      body,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const ok = item.check(res.status);
    steps.push({
      step: item.step,
      eventId: item.eventId,
      expected: item.expected,
      httpStatus: res.status,
      passed: ok,
      detail: ok ? `OK (HTTP ${res.status})` : `FAIL: expected ${item.expected}, got HTTP ${res.status}`,
    });
  }

  return {
    provider,
    targetUrl,
    dryRun,
    passed: steps.every((s) => s.passed),
    steps,
  };
}
