import fs from "node:fs";
import path from "node:path";

export type BillingProvider = "stripe" | "polar" | "paddle" | "lemonsqueezy" | "generic";
export type Severity = "error" | "warning" | "info";

export interface BillingFinding {
  ruleId: string;
  severity: Severity;
  provider: BillingProvider;
  file: string;
  line: number;
  message: string;
  fix: string;
}

export interface WorkspaceAuditResult {
  rootDir: string;
  scannedFiles: number;
  providersDetected: BillingProvider[];
  webhookFiles: string[];
  findings: BillingFinding[];
  errors: number;
  warnings: number;
  infos: number;
  entitlementEvents: Record<string, { positive: string[]; negative: string[]; files: string[] }>;
}

const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "out", ".next", "coverage", ".cache"]);

const PROVIDER_PATTERNS: Array<{ provider: BillingProvider; re: RegExp }> = [
  { provider: "stripe", re: /\bstripe\b|stripe-signature|constructEvent|checkout\.session\.completed/i },
  { provider: "polar", re: /\bpolar\.sh\b|@polar-sh|polar-signature|validateEvent|order\.paid|subscription\.revoked/i },
  { provider: "paddle", re: /\bpaddle\b|paddle-signature|webhooks\.unmarshal|transaction\.completed/i },
  { provider: "lemonsqueezy", re: /lemonsqueezy|x-signature.*lemon|order_created|subscription_cancelled/i },
];

const GRANT_RE =
  /(checkout\.session\.completed|invoice\.paid|invoice\.payment_succeeded|customer\.subscription\.created|order\.created|order\.paid|subscription\.active|subscription\.created|transaction\.completed|transaction\.paid|order_created|subscription_created|subscription_payment_success)/gi;

const REVOKE_RE =
  /(charge\.refunded|charge\.dispute\.created|customer\.subscription\.deleted|customer\.subscription\.paused|invoice\.payment_failed|order\.refunded|subscription\.revoked|subscription\.canceled|subscription\.cancelled|subscription\.past_due|transaction\.canceled|adjustment\.created|order_refunded|subscription_cancelled|subscription_expired|subscription_past_due)/gi;

const SECRET_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: "Stripe live secret key (sk_live_)", re: /\bsk_live_[A-Za-z0-9]{10,}/ },
  { label: "Stripe restricted live key (rk_live_)", re: /\brk_live_[A-Za-z0-9]{10,}/ },
  { label: "Stripe webhook secret (whsec_)", re: /\bwhsec_[A-Za-z0-9]{16,}/ },
  { label: "Polar live access token (polar_oat_)", re: /\bpolar_oat_[A-Za-z0-9_]{12,}/ },
  { label: "Paddle live API key (pdl_live_)", re: /\bpdl_live_[A-Za-z0-9_]{12,}/ },
  {
    label: "Client-exposed billing secret env var",
    re: /\b(NEXT_PUBLIC|VITE|PUBLIC|EXPO_PUBLIC|REACT_APP)_[A-Z0-9_]*(STRIPE_SECRET|WEBHOOK_SECRET|POLAR_ACCESS_TOKEN|PADDLE_API_KEY|LEMON_SQUEEZY_API_KEY|WHSEC)\b/,
  },
];

function findLine(content: string, index: number): number {
  if (index <= 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function stripComments(content: string): string {
  // Replace comments with spaces preserving newlines and offsets
  return content
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "))
    .replace(/(^|[^:])\/\/[^\n]*/g, (_m, p1) => p1 + " ".repeat(_m.length - p1.length));
}

function detectProviders(content: string): BillingProvider[] {
  const found: BillingProvider[] = [];
  for (const p of PROVIDER_PATTERNS) {
    if (p.re.test(content)) found.push(p.provider);
  }
  return found;
}

function isWebhookFile(filePath: string, clean: string): boolean {
  const lowerPath = filePath.replace(/\\/g, "/").toLowerCase();
  if (/webhook/i.test(lowerPath)) return true;
  return (
    /(stripe-signature|paddle-signature|webhook-signature|x-signature|constructEvent|validateEvent|webhooks\.unmarshal)/i.test(
      clean
    ) && /(POST|app\.post|router\.post|export\s+async\s+function\s+POST|req\.|request\.)/i.test(clean)
  );
}

export function analyzeFile(filePath: string, content: string): {
  findings: BillingFinding[];
  providers: BillingProvider[];
  isWebhook: boolean;
  positiveEvents: string[];
  negativeEvents: string[];
} {
  const findings: BillingFinding[] = [];
  const normPath = filePath.replace(/\\/g, "/");
  const baseName = path.basename(normPath);
  const isEnv = baseName === ".env" || baseName.startsWith(".env.");
  const clean = isEnv ? content : stripComments(content);
  const providers = detectProviders(clean);
  const primaryProvider: BillingProvider = providers[0] ?? "generic";

  // BG008: Hardcoded or client-exposed billing secrets (.env* and source files)
  for (const sec of SECRET_PATTERNS) {
    const m = sec.re.exec(clean);
    if (m) {
      findings.push({
        ruleId: "BG008",
        severity: "error",
        provider: primaryProvider,
        file: normPath,
        line: findLine(content, m.index),
        message: `${sec.label} found in ${baseName}.`,
        fix: "Move live billing secrets strictly to server-only env vars (never NEXT_PUBLIC_/VITE_ or source control) and rotate exposed keys.",
      });
    }
  }

  if (isEnv) {
    return { findings, providers, isWebhook: false, positiveEvents: [], negativeEvents: [] };
  }

  // BG007: Unverified client-side checkout success / tier trust
  const successTrustRe =
    /(\/success\?session_id=|searchParams\.get\(\s*["'](session_id|paid|status|payment_status|plan|tier)["']\s*\)|window\.location\.search.*(paid|session_id|pro))/i;
  const serverVerifyRe = /(checkout\.sessions\.retrieve|orders\.get|subscriptions\.get|license|fetch\(\s*["']\/api\/)/i;
  const mSuccess = successTrustRe.exec(clean);
  if (mSuccess && !serverVerifyRe.test(clean)) {
    findings.push({
      ruleId: "BG007",
      severity: "error",
      provider: primaryProvider,
      file: normPath,
      line: findLine(content, mSuccess.index),
      message: "Checkout redirect URL or query param appears trusted without server-side payment verification.",
      fix: "Never grant entitlements from ?session_id= or ?status=paid in the browser; verify payment state server-side via signed webhooks.",
    });
  }

  const positiveMatches = Array.from(clean.matchAll(GRANT_RE)).map((m) => m[0].toLowerCase());
  const negativeMatches = Array.from(clean.matchAll(REVOKE_RE)).map((m) => m[0].toLowerCase());
  const positiveEvents = Array.from(new Set(positiveMatches));
  const negativeEvents = Array.from(new Set(negativeMatches));

  const webhook = isWebhookFile(normPath, clean);
  if (!webhook) {
    return { findings, providers, isWebhook: false, positiveEvents, negativeEvents };
  }

  // BG001: Raw-body middleware conflict breaking signature verification
  const jsonParseBeforeSig =
    /(express\.json\s*\(|bodyParser\.json\s*\()[\s\S]{0,600}(webhook|constructEvent|validateEvent|webhooks\.unmarshal)/i.exec(
      clean
    );
  const reqJsonInWebhook = /\b(?:await\s+)?(?:req|request)\.json\s*\(\s*\)/i.exec(clean);
  if (jsonParseBeforeSig && !/express\.raw\s*\(|rawBody|req\.text\s*\(/i.test(clean)) {
    findings.push({
      ruleId: "BG001",
      severity: "error",
      provider: primaryProvider,
      file: normPath,
      line: findLine(content, jsonParseBeforeSig.index),
      message: "JSON body parser runs before webhook handler, breaking raw-body signature verification.",
      fix: "Mount express.raw({ type: 'application/json' }) exclusively on the webhook route before express.json().",
    });
  } else if (reqJsonInWebhook) {
    findings.push({
      ruleId: "BG001",
      severity: "error",
      provider: primaryProvider,
      file: normPath,
      line: findLine(content, reqJsonInWebhook.index),
      message: "req.json()/request.json() parses body before HMAC signature verification.",
      fix: "Read the raw payload with await request.text() (or raw Buffer) and verify the webhook signature before JSON.parse().",
    });
  }

  // BG002: Missing webhook signature verification
  const hasSigVerify =
    /(constructEvent|validateEvent|webhooks\.unmarshal|timingSafeEqual|verifyWebhookSignature|verifySignature)/i.test(
      clean
    );
  if (!hasSigVerify) {
    findings.push({
      ruleId: "BG002",
      severity: "error",
      provider: primaryProvider,
      file: normPath,
      line: 1,
      message: "Webhook handler does not verify provider cryptographic signature.",
      fix: "Use the provider SDK verifier (Stripe constructEvent, Polar validateEvent, Paddle webhooks.unmarshal) or crypto.timingSafeEqual on HMAC-SHA256.",
    });
  }

  // BG003: Non-constant-time signature comparison (timing attack risk)
  const naiveCompareRe =
    /\b(sig|signature|hmac|digest|expectedSig|computedSig|webhookSig)\w*\s*(===|!==|==|!=)\s*\w+|\w+\s*(===|!==|==|!=)\s*\b(sig|signature|hmac|digest|expectedSig|computedSig|webhookSig)\w*/i;
  const mNaive = naiveCompareRe.exec(clean);
  if (mNaive && !/timingSafeEqual/i.test(clean)) {
    findings.push({
      ruleId: "BG003",
      severity: "error",
      provider: primaryProvider,
      file: normPath,
      line: findLine(content, mNaive.index),
      message: "Webhook signature compared with standard equality (=== / !==) instead of constant-time comparison.",
      fix: "Convert both digests to equal-length Buffers and compare with crypto.timingSafeEqual(a, b).",
    });
  }

  // BG004: Missing idempotency / event.id deduplication
  const hasIdempotency =
    /(idempoten|processed_events|processedEvents|webhook_events|webhookEvents|event\.id|event_id|webhook-id|webhookId|eventId|dedup|ON\s+CONFLICT|unique\s+constraint|insertIgnore)/i.test(
      clean
    );
  if (!hasIdempotency) {
    findings.push({
      ruleId: "BG004",
      severity: "error",
      provider: primaryProvider,
      file: normPath,
      line: 1,
      message: "Webhook handler lacks atomic event.id / webhook-id idempotency deduplication.",
      fix: "Record processed event IDs with a UNIQUE DB constraint (INSERT ... ON CONFLICT DO NOTHING) inside the same transaction before granting access.",
    });
  }

  // BG005: Grants entitlement without handling refund/dispute/cancellation revocation
  if (positiveEvents.length > 0 && negativeEvents.length === 0) {
    findings.push({
      ruleId: "BG005",
      severity: "error",
      provider: primaryProvider,
      file: normPath,
      line: 1,
      message: `Grants entitlements (${positiveEvents.slice(0, 3).join(", ")}) without handling refunds, disputes, or cancellations.`,
      fix: "Handle negative lifecycle events (charge.refunded, charge.dispute.created, subscription.deleted, subscription.revoked) to revoke access automatically.",
    });
  }

  // BG006: Out-of-order webhook overwrite risk
  const mutatesState = /(UPDATE\s+|upsert|subscriptionStatus|plan\s*=|tier\s*=|entitlement|isPro|status\s*:)/i.test(clean);
  const hasOrderGuard =
    /(event\.created|last_event_created|lastEventTimestamp|webhook-timestamp|eventTimestamp|updated_at\s*<|created_at\s*>|stateMachine|allowedTransitions|terminalState|canceled\s*&&)/i.test(
      clean
    );
  if (mutatesState && !hasOrderGuard) {
    findings.push({
      ruleId: "BG006",
      severity: "warning",
      provider: primaryProvider,
      file: normPath,
      line: 1,
      message: "Subscription/entitlement mutation lacks timestamp or terminal-state guard against out-of-order webhooks.",
      fix: "Persist last_event_created / provider timestamp and ignore stale events older than the stored state.",
    });
  }

  // BG009: Stripe charge.dispute.created reading .customer directly (Dispute objects lack .customer)
  const disputeBlock = /charge\.dispute\.created[\s\S]{0,420}/i.exec(clean);
  if (disputeBlock) {
    const snippet = disputeBlock[0];
    const readsDirectCustomer = /\.customer\b/.test(snippet);
    const resolvesCharge = /(charges\.retrieve|dispute\.charge|payment_intent)/i.test(snippet);
    if (readsDirectCustomer && !resolvesCharge) {
      findings.push({
        ruleId: "BG009",
        severity: "error",
        provider: "stripe",
        file: normPath,
        line: findLine(content, disputeBlock.index),
        message: "charge.dispute.created reads .customer directly, but Stripe Dispute objects have no customer field (resolves to undefined).",
        fix: "Load the Charge via stripe.charges.retrieve(dispute.charge) (or payment_intent) before looking up customerId to revoke access.",
      });
    }
  }

  // BG010: Stripe charge.refunded revoking access without checking full-refund flag
  const refundBlock = /charge\.refunded[\s\S]{0,420}/i.exec(clean);
  if (refundBlock) {
    const snippet = refundBlock[0].slice("charge.refunded".length);
    const checksFullRefund = /(\.refunded\b|amount_refunded\s*>=|amount_refunded\s*===\s*.*\.amount)/i.test(snippet);
    const mutatesOrRevokes = /(revoke|cancel|delete|UPDATE\s+|isPro|tier\s*=|plan\s*=|status\s*[:=])/i.test(snippet);
    if (mutatesOrRevokes && !checksFullRefund) {
      findings.push({
        ruleId: "BG010",
        severity: "warning",
        provider: "stripe",
        file: normPath,
        line: findLine(content, refundBlock.index),
        message: "charge.refunded revokes access without checking charge.refunded === true (also fires for partial refunds).",
        fix: "Check if (charge.refunded) (or charge.amount_refunded >= charge.amount) before revoking a customer's entitlement.",
      });
    }
  }

  return { findings, providers, isWebhook: true, positiveEvents, negativeEvents };
}

function walkFiles(dir: string, out: string[] = []): string[] {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkFiles(path.join(dir, entry.name), out);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (CODE_EXTS.has(ext) || entry.name === ".env" || entry.name.startsWith(".env.")) {
        out.push(path.join(dir, entry.name));
      }
    }
  }
  return out;
}

export function analyzeWorkspace(rootDir: string): WorkspaceAuditResult {
  const absRoot = path.resolve(rootDir);
  const files = walkFiles(absRoot);
  const providerSet = new Set<BillingProvider>();
  const webhookFiles: string[] = [];
  const findings: BillingFinding[] = [];
  const entitlementEvents: WorkspaceAuditResult["entitlementEvents"] = {};

  for (const f of files) {
    const rel = path.relative(absRoot, f).replace(/\\/g, "/");
    const content = fs.readFileSync(f, "utf8");
    const res = analyzeFile(rel, content);
    for (const p of res.providers) providerSet.add(p);
    if (res.isWebhook) webhookFiles.push(rel);
    findings.push(...res.findings);

    if (res.positiveEvents.length > 0 || res.negativeEvents.length > 0) {
      const provKey = res.providers[0] ?? "generic";
      if (!entitlementEvents[provKey]) {
        entitlementEvents[provKey] = { positive: [], negative: [], files: [] };
      }
      const bucket = entitlementEvents[provKey];
      for (const e of res.positiveEvents) {
        if (!bucket.positive.includes(e)) bucket.positive.push(e);
      }
      for (const e of res.negativeEvents) {
        if (!bucket.negative.includes(e)) bucket.negative.push(e);
      }
      if (!bucket.files.includes(rel)) bucket.files.push(rel);
    }
  }

  return {
    rootDir: absRoot,
    scannedFiles: files.length,
    providersDetected: Array.from(providerSet),
    webhookFiles,
    findings,
    errors: findings.filter((f) => f.severity === "error").length,
    warnings: findings.filter((f) => f.severity === "warning").length,
    infos: findings.filter((f) => f.severity === "info").length,
    entitlementEvents,
  };
}
