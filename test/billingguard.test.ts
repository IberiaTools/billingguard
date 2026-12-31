import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { analyzeFile, analyzeWorkspace } from "../src/analyzer.ts";
import { buildCoverageMatrix, renderHtmlReport, renderMarkdownReport } from "../src/matrix.ts";
import { buildSarifReport } from "../src/sarif.ts";
import { validatePolarLicense } from "../src/polar_license.ts";
import { assertAllowedTarget, runChaosReplay, signPayload } from "../src/chaos.ts";
import { handleMcpRequest } from "../src/mcp.ts";

function rulesFor(filePath: string, code: string): string[] {
  return analyzeFile(filePath, code).findings.map((f) => f.ruleId);
}

test("BG001: express.json() before Stripe webhook triggers error", () => {
  const code = `
    import express from "express";
    const app = express();
    app.use(express.json());
    app.post("/api/stripe/webhook", (req, res) => {
      const sig = req.headers["stripe-signature"];
      const event = stripe.webhooks.constructEvent(req.body, sig, secret);
      res.json({ ok: true, id: event.id });
    });
  `;
  assert.ok(rulesFor("src/webhooks/stripe.ts", code).includes("BG001"));
});

test("BG001: Next.js request.json() before verification triggers error", () => {
  const code = `
    export async function POST(request: Request) {
      const body = await request.json();
      const event = stripe.webhooks.constructEvent(body, request.headers.get("stripe-signature"), secret);
      return Response.json({ id: event.id });
    }
  `;
  assert.ok(rulesFor("app/api/webhook/route.ts", code).includes("BG001"));
});

test("BG001: Clean raw-body Express webhook does NOT trigger BG001", () => {
  const code = `
    app.post("/api/webhook", express.raw({ type: "application/json" }), async (req, res) => {
      const event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"], secret);
      await db.insert("processed_events", { id: event.id }).onConflictDoNothing();
      if (event.type === "checkout.session.completed") return grant(event.created);
      if (event.type === "charge.refunded" && event.data.object.refunded) return revoke(event.created);
      res.sendStatus(200);
    });
  `;
  const rules = rulesFor("src/webhook.ts", code);
  assert.ok(!rules.includes("BG001"));
  assert.equal(rules.length, 0);
});

test("BG002: Missing signature verification triggers error", () => {
  const code = `
    export async function POST(req: Request) {
      const raw = await req.text();
      const event = JSON.parse(raw);
      return Response.json({ received: event.id });
    }
  `;
  assert.ok(rulesFor("app/api/webhooks/stripe/route.ts", code).includes("BG002"));
});

test("BG002: Polar validateEvent satisfies verification check", () => {
  const code = `
    import { validateEvent } from "@polar-sh/sdk/webhooks";
    export async function POST(req: Request) {
      const raw = await req.text();
      const event = validateEvent(raw, Object.fromEntries(req.headers), secret);
      await recordProcessedEvent(event.id);
      if (event.type === "order.paid") grantAccess(event.created_at);
      if (event.type === "subscription.revoked") revokeAccess(event.created_at);
      return new Response("ok");
    }
  `;
  assert.ok(!rulesFor("app/api/webhooks/polar/route.ts", code).includes("BG002"));
});

test("BG003: Standard === signature comparison triggers timing-attack error", () => {
  const code = `
    export async function POST(req: Request) {
      const raw = await req.text();
      const computedSig = hmac(raw);
      if (computedSig === headerSig) return Response.json({ id: event.id });
      return new Response("bad", { status: 401 });
    }
  `;
  assert.ok(rulesFor("src/webhooks/lemonsqueezy.ts", code).includes("BG003"));
});

test("BG003: crypto.timingSafeEqual passes clean", () => {
  const code = `
    export async function POST(req: Request) {
      const raw = await req.text();
      const ok = crypto.timingSafeEqual(Buffer.from(computedSig), Buffer.from(headerSig));
      if (!ok) return new Response("bad", { status: 401 });
      await processedEvents.add(eventId);
      return new Response("ok");
    }
  `;
  assert.ok(!rulesFor("src/webhooks/lemonsqueezy.ts", code).includes("BG003"));
});

test("BG004: Missing event.id / idempotency triggers error", () => {
  const code = `
    export async function POST(req: Request) {
      const raw = await req.text();
      const ev = stripe.webhooks.constructEvent(raw, sig, secret);
      if (ev.type === "checkout.session.completed") upgradeUser();
      if (ev.type === "charge.refunded") downgradeUser();
      return new Response("ok");
    }
  `;
  assert.ok(rulesFor("src/webhook.ts", code).includes("BG004"));
});

test("BG004: ON CONFLICT / processed_events clears idempotency", () => {
  const code = `
    export async function POST(req: Request) {
      const raw = await req.text();
      const ev = stripe.webhooks.constructEvent(raw, sig, secret);
      await db.query("INSERT INTO webhook_events (id) VALUES ($1) ON CONFLICT DO NOTHING", [ev.id]);
      if (ev.type === "checkout.session.completed") upgradeUser(ev.created);
      if (ev.type === "customer.subscription.deleted") downgradeUser(ev.created);
      return new Response("ok");
    }
  `;
  assert.ok(!rulesFor("src/webhook.ts", code).includes("BG004"));
});

test("BG005: Stripe grant without refund/dispute/cancel triggers error", () => {
  const code = `
    export async function POST(req: Request) {
      const raw = await req.text();
      const ev = stripe.webhooks.constructEvent(raw, sig, secret);
      if (ev.type === "checkout.session.completed") await grant(ev.id);
      return new Response("ok");
    }
  `;
  assert.ok(rulesFor("src/webhooks/stripe.ts", code).includes("BG005"));
});

test("BG005: Paddle grant + adjustment.created revocation clears BG005", () => {
  const code = `
    export async function POST(req: Request) {
      const raw = await req.text();
      const ev = paddle.webhooks.unmarshal(raw, secret, sig);
      await saveIdempotency(ev.eventId);
      if (ev.eventType === "transaction.completed") grantPro(ev.created_at);
      if (ev.eventType === "adjustment.created") revokePro(ev.created_at);
      return new Response("ok");
    }
  `;
  assert.ok(!rulesFor("src/webhooks/paddle.ts", code).includes("BG005"));
});

test("BG006: Out-of-order state update without timestamp guard triggers warning", () => {
  const code = `
    export async function POST(req: Request) {
      const raw = await req.text();
      const ev = stripe.webhooks.constructEvent(raw, sig, secret);
      if (ev.type === "checkout.session.completed") await db.query("UPDATE users SET plan = 'pro' WHERE id = $1", [ev.id]);
      if (ev.type === "charge.refunded") await db.query("UPDATE users SET plan = 'free' WHERE id = $1", [ev.id]);
      return new Response("ok");
    }
  `;
  const findings = analyzeFile("src/webhooks/stripe.ts", code).findings;
  const f = findings.find((x) => x.ruleId === "BG006");
  assert.ok(f && f.severity === "warning");
});

test("BG007: Trusting ?session_id= redirect without server verification triggers error", () => {
  const code = `
    const url = new URL(window.location.href);
    const sid = url.searchParams.get("session_id");
    if (sid) setIsPro(true);
  `;
  assert.ok(rulesFor("src/pages/success.tsx", code).includes("BG007"));
});

test("BG007: Server-verified checkout session passes clean", () => {
  const code = `
    const sid = searchParams.get("session_id");
    const session = await stripe.checkout.sessions.retrieve(sid);
    if (session.payment_status === "paid") return true;
  `;
  assert.ok(!rulesFor("src/pages/success.tsx", code).includes("BG007"));
});

test("BG008: Hardcoded Stripe live secret triggers error", () => {
  const fakeKey = "sk_" + "live_" + "1234567890abcdef";
  assert.ok(rulesFor("src/billing.ts", `const k = "${fakeKey}";`).includes("BG008"));
});

test("BG008: Client-exposed NEXT_PUBLIC_STRIPE_SECRET triggers error in .env.local", () => {
  assert.ok(rulesFor(".env.local", "NEXT_PUBLIC_STRIPE_SECRET=abc\n").includes("BG008"));
});

test("BG008: Safe publishable key in .env.local passes clean", () => {
  assert.equal(rulesFor(".env.local", "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_123\n").length, 0);
});

test("Workspace audit + Coverage Matrix + Markdown & HTML reports", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bg-test-"));
  try {
    fs.writeFileSync(
      path.join(tmp, "stripe-webhook.ts"),
      `export async function POST(req: Request) { const ev = await req.json(); if (ev.type === "checkout.session.completed") grant(); return new Response("ok"); }`,
      "utf8"
    );
    const audit = analyzeWorkspace(tmp);
    assert.equal(audit.scannedFiles, 1);
    assert.ok(audit.errors >= 3);
    const matrix = buildCoverageMatrix(audit);
    assert.equal(matrix.length, 1);
    assert.equal(matrix[0].revocationCovered, false);
    const md = renderMarkdownReport(audit);
    const html = renderHtmlReport(audit);
    assert.ok(md.includes("Disclaimer:"));
    assert.ok(html.includes("Entitlement Coverage Matrix"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("SARIF 2.1.0 report structure is valid", () => {
  const audit = analyzeWorkspace(fs.mkdtempSync(path.join(os.tmpdir(), "bg-sarif-")));
  const sarif = buildSarifReport(audit) as { version: string; runs: Array<{ tool: { driver: { rules: unknown[] } } }> };
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 8);
  fs.rmSync(audit.rootDir, { recursive: true, force: true });
});

test("SSRF guard blocks external target without --allow-staging", () => {
  assert.throws(() => assertAllowedTarget("https://example.com/webhook", false), /SSRF guard blocked/);
  assert.doesNotThrow(() => assertAllowedTarget("https://staging.example.com/webhook", true));
  assert.doesNotThrow(() => assertAllowedTarget("http://127.0.0.1:4000/webhook", false));
});

test("Chaos Replay dry-run signs all 4 providers cleanly", async () => {
  for (const provider of ["stripe", "polar", "paddle", "lemonsqueezy"] as const) {
    const rep = await runChaosReplay({
      provider,
      targetUrl: "http://127.0.0.1:3000/webhook",
      secret: "test_secret_123",
      dryRun: true,
    });
    assert.equal(rep.passed, true);
    assert.equal(rep.steps.length, 5);
  }
});

test("Chaos Replay live localhost: catches vulnerable server accepting tampered signature", async (t) => {
  const srv = http.createServer((_req, res) => {
    res.writeHead(200);
    res.end("ok");
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  t.after(() => srv.close());
  const addr = srv.address() as { port: number };
  const rep = await runChaosReplay({
    provider: "stripe",
    targetUrl: `http://127.0.0.1:${addr.port}/webhook`,
    secret: "local_test_secret",
  });
  assert.equal(rep.passed, false);
  const badStep = rep.steps.find((s) => s.step === "tampered_signature");
  assert.equal(badStep?.passed, false);
});

test("Chaos Replay live localhost: hardened HMAC + idempotent server passes 5/5", async (t) => {
  const secret = "local_hardened_secret";
  const seen = new Set<string>();
  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const sigHdr = String(req.headers["stripe-signature"] ?? "");
      const m = /t=(\d+),v1=([a-f0-9]+)/.exec(sigHdr);
      if (!m) {
        res.writeHead(400);
        res.end("missing sig");
        return;
      }
      const expected = crypto.createHmac("sha256", secret).update(`${m[1]}.${raw}`).digest("hex");
      const a = Buffer.from(m[2], "hex");
      const b = Buffer.from(expected, "hex");
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.writeHead(401);
        res.end("invalid sig");
        return;
      }
      const ev = JSON.parse(raw) as { id: string };
      seen.add(ev.id);
      res.writeHead(200);
      res.end("ok");
    });
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  t.after(() => srv.close());
  const addr = srv.address() as { port: number };
  const rep = await runChaosReplay({
    provider: "stripe",
    targetUrl: `http://127.0.0.1:${addr.port}/webhook`,
    secret,
  });
  assert.equal(rep.passed, true);
  assert.equal(rep.steps.filter((s) => s.passed).length, 5);
  assert.equal(seen.size, 3);
});

test("signPayload emits StandardWebhooks format for Polar.sh", () => {
  const hdrs = signPayload("polar", '{"ok":true}', "whsec_" + Buffer.from("secretkey").toString("base64"), 1700000000, "evt_1");
  assert.equal(hdrs["webhook-id"], "evt_1");
  assert.ok(hdrs["webhook-signature"].startsWith("v1,"));
});

test("Polar.sh license: granted solo & team, expired, revoked", async () => {
  const now = Date.parse("2026-12-30T18:00:00Z");
  const soloRes = await validatePolarLicense("key_solo", "org_1", {
    nowMs: now,
    soloBenefitId: "ben_solo",
    teamBenefitId: "ben_team",
    fetchFn: async () => new Response(JSON.stringify({ status: "granted", benefit_id: "ben_solo" }), { status: 200 }),
  });
  assert.equal(soloRes.valid, true);
  assert.equal(soloRes.tier, "solo");

  const teamRes = await validatePolarLicense("key_team", "org_1", {
    nowMs: now,
    teamBenefitId: "ben_team",
    fetchFn: async () => new Response(JSON.stringify({ status: "granted", benefit_id: "ben_team" }), { status: 200 }),
  });
  assert.equal(teamRes.valid, true);
  assert.equal(teamRes.tier, "team");

  const expRes = await validatePolarLicense("key_exp", "org_1", {
    nowMs: now,
    fetchFn: async () => new Response(JSON.stringify({ status: "granted", expires_at: "2026-12-29T00:00:00Z" }), { status: 200 }),
  });
  assert.equal(expRes.valid, false);
  assert.equal(expRes.status, "expired");

  const revRes = await validatePolarLicense("key_rev", "org_1", {
    nowMs: now,
    fetchFn: async () => new Response(JSON.stringify({ status: "revoked" }), { status: 200 }),
  });
  assert.equal(revRes.valid, false);
  assert.equal(revRes.status, "revoked");
});

test("Polar.sh license: offline 24h cache fallback succeeds inside grace, fails past 24h", async () => {
  const now = Date.parse("2026-12-30T18:00:00Z");
  const cached = { valid: true, tier: "solo" as const, status: "granted", source: "live" as const, checkedAtMs: now - 3600_000, message: "ok" };
  const ok = await validatePolarLicense("key_1", "org_1", {
    nowMs: now,
    cachedStatus: cached,
    fetchFn: async () => { throw new Error("offline"); },
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.source, "cache");

  const stale = { ...cached, checkedAtMs: now - 26 * 3600_000 };
  const fail = await validatePolarLicense("key_1", "org_1", {
    nowMs: now,
    cachedStatus: stale,
    fetchFn: async () => { throw new Error("offline"); },
  });
  assert.equal(fail.valid, false);
});

test("stdio MCP: initialize, tools/list, and tools/call work cleanly", () => {
  const init = handleMcpRequest({ id: 1, method: "initialize" }) as { result: { serverInfo: { name: string } } };
  assert.equal(init.result.serverInfo.name, "billingguard-mcp");

  const list = handleMcpRequest({ id: 2, method: "tools/list" }) as { result: { tools: Array<{ name: string }> } };
  assert.equal(list.result.tools.length, 2);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bg-mcp-"));
  try {
    const call = handleMcpRequest({ id: 3, method: "tools/call", params: { name: "audit_billing_flow", arguments: { directory: tmp } } }) as { result: { content: Array<{ text: string }> } };
    assert.ok(call.result.content[0].text.includes("scannedFiles"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Commented-out code does not trigger false positives", () => {
  const code = `// sk_live_1234567890abcdef\n/* const x = req.json(); */\n`;
  assert.equal(rulesFor("src/notes.ts", code).length, 0);
});

test("BG009: catches charge.dispute.created reading .customer directly", () => {
  const vuln = `
    export async function POST(request: Request) {
      const raw = await request.text();
      const event = stripe.webhooks.constructEvent(raw, request.headers.get("stripe-signature"), process.env.STRIPE_WEBHOOK_SECRET);
      if (processedEvents.has(event.id)) return new Response("ok");
      if (event.type === "charge.dispute.created") {
        const dispute = event.data.object;
        const customerId = dispute.customer;
        await revokeAccess(customerId, event.created);
      }
      return new Response("ok");
    }
  `;
  assert.ok(rulesFor("src/app/api/webhook/route.ts", vuln).includes("BG009"));

  const fixed = `
    export async function POST(request: Request) {
      const raw = await request.text();
      const event = stripe.webhooks.constructEvent(raw, request.headers.get("stripe-signature"), process.env.STRIPE_WEBHOOK_SECRET);
      if (processedEvents.has(event.id)) return new Response("ok");
      if (event.type === "charge.dispute.created") {
        const dispute = event.data.object;
        const charge = await stripe.charges.retrieve(dispute.charge);
        await revokeAccess(charge.customer, event.created);
      }
      return new Response("ok");
    }
  `;
  assert.ok(!rulesFor("src/app/api/webhook/route.ts", fixed).includes("BG009"));
});

test("BG010: catches charge.refunded revoking without full-refund guard", () => {
  const vuln = `
    export async function POST(request: Request) {
      const raw = await request.text();
      const event = stripe.webhooks.constructEvent(raw, request.headers.get("stripe-signature"), process.env.STRIPE_WEBHOOK_SECRET);
      if (processedEvents.has(event.id)) return new Response("ok");
      if (event.type === "charge.refunded") {
        const charge = event.data.object;
        await revokeAccess(charge.customer, event.created);
      }
      return new Response("ok");
    }
  `;
  assert.ok(rulesFor("src/app/api/webhook/route.ts", vuln).includes("BG010"));

  const fixed = `
    export async function POST(request: Request) {
      const raw = await request.text();
      const event = stripe.webhooks.constructEvent(raw, request.headers.get("stripe-signature"), process.env.STRIPE_WEBHOOK_SECRET);
      if (processedEvents.has(event.id)) return new Response("ok");
      if (event.type === "charge.refunded") {
        const charge = event.data.object;
        if (charge.refunded) {
          await revokeAccess(charge.customer, event.created);
        }
      }
      return new Response("ok");
    }
  `;
  assert.ok(!rulesFor("src/app/api/webhook/route.ts", fixed).includes("BG010"));
});
