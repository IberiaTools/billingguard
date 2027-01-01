#!/usr/bin/env node
// Sticky GitHub PR comment reporter for BillingGuard (Node.js built-ins only).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const PR_COMMENT_MARKER = "<!-- billingguard-pr-report -->";
const MAX_FINDING_ROWS = 15;
const FOOTER_LINE =
  "*Deterministic local audit (no source code uploaded) · [Interactive Playground](https://iberiatools-hub.iberiatools.workers.dev/billingguard-webhook-audit) · [Pro/Team Chaos Replay & SARIF](https://clientbrief-wp.iberiatools.workers.dev/go/bg-pro?ref=pr-comment)*";

function escapeCell(value) {
  return String(value ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .trim();
}

export function computeAuditScore(errors, warnings) {
  return Math.max(0, 100 - errors * 15 - warnings * 5);
}

/**
 * Build a compact, non-spammy GitHub PR comment from a BillingGuard WorkspaceAuditResult.
 */
export function buildPrCommentMarkdown(auditResult) {
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  const errors = Number.isFinite(auditResult?.errors)
    ? auditResult.errors
    : findings.filter((f) => f.severity === "error").length;
  const warnings = Number.isFinite(auditResult?.warnings)
    ? auditResult.warnings
    : findings.filter((f) => f.severity === "warning").length;
  const scannedFiles = Number.isFinite(auditResult?.scannedFiles) ? auditResult.scannedFiles : 0;
  const webhookFiles = Array.isArray(auditResult?.webhookFiles) ? auditResult.webhookFiles : [];
  const providersDetected = Array.isArray(auditResult?.providersDetected) ? auditResult.providersDetected : [];
  const entitlementEvents =
    auditResult?.entitlementEvents && typeof auditResult.entitlementEvents === "object"
      ? auditResult.entitlementEvents
      : {};

  const score = computeAuditScore(errors, warnings);
  const badge = errors === 0 ? "✅ PASS" : "❌ FAIL";
  const providersLabel = providersDetected.length > 0 ? providersDetected.join(", ") : "none";

  const lines = [
    PR_COMMENT_MARKER,
    `### BillingGuard Webhook Security Gate — ${badge} (Score: ${score}/100)`,
    "",
    `**Scanned:** ${scannedFiles} file(s) · **Webhooks:** ${webhookFiles.length} · **Providers:** ${providersLabel} · **Errors:** ${errors} · **Warnings:** ${warnings}`,
    "",
  ];

  if (findings.length === 0) {
    lines.push("No static billing or webhook findings detected (`BG001`–`BG010`).", "");
  } else {
    lines.push("| Rule | Severity | Location | Issue & Fix |", "| :--- | :---: | :--- | :--- |");
    const visible = findings.slice(0, MAX_FINDING_ROWS);
    for (const f of visible) {
      const rule = escapeCell(f.ruleId || "BG000");
      const sev = escapeCell(String(f.severity || "info").toUpperCase());
      const loc = `${escapeCell(f.file || "unknown")}:${Math.max(1, Number(f.line) || 1)}`;
      const issue = escapeCell(f.message);
      const fix = escapeCell(f.fix);
      const detail = fix ? `${issue}<br>*Fix:* ${fix}` : issue;
      lines.push(`| \`${rule}\` | ${sev} | \`${loc}\` | ${detail} |`);
    }
    if (findings.length > MAX_FINDING_ROWS) {
      lines.push("", `*...and ${findings.length - MAX_FINDING_ROWS} more*`);
    }
    lines.push("");
  }

  // Compact Entitlement Coverage Matrix per detected provider
  const matrixProviders = Array.from(new Set([...Object.keys(entitlementEvents), ...providersDetected]));
  lines.push("#### Entitlement Coverage Matrix", "", "| Provider | Grant Events | Revocation Events | Status |", "| :--- | :--- | :--- | :---: |");
  if (matrixProviders.length === 0) {
    lines.push("| none | — | — | N/A |");
  } else {
    for (const provider of matrixProviders) {
      const info = entitlementEvents[provider];
      if (!info) {
        lines.push(`| ${escapeCell(provider)} | — | — | N/A |`);
        continue;
      }
      const pos = Array.isArray(info.positive) ? info.positive : [];
      const neg = Array.isArray(info.negative) ? info.negative : [];
      const covered = pos.length === 0 || neg.length > 0;
      const grantText = pos.length > 0 ? pos.map(escapeCell).join(", ") : "—";
      const revokeText = neg.length > 0 ? neg.map(escapeCell).join(", ") : "MISSING";
      lines.push(`| ${escapeCell(provider)} | ${grantText} | ${revokeText} | ${covered ? "PASS" : "GAP"} |`);
    }
  }

  lines.push("", FOOTER_LINE, "");
  return lines.join("\n");
}

function parsePrNumber(eventPayload) {
  const num = eventPayload?.pull_request?.number ?? eventPayload?.number;
  return Number.isInteger(num) && num > 0 ? num : null;
}

async function ghRequest(fetchFn, url, token, method = "GET", body = undefined) {
  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "User-Agent": "BillingGuard-Action/0.1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  return fetchFn(url, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
  });
}

/**
 * Find any existing sticky BillingGuard PR comment and PATCH it in place, or POST a new one.
 * Always resolves cleanly without throwing on 403/skip so CI is never broken.
 */
export async function upsertPrComment(markdown, opts = {}) {
  const env = opts.env ?? process.env;
  const fetchFn = opts.fetchFn ?? globalThis.fetch;
  const log = opts.log ?? ((msg) => process.stdout.write(msg + "\n"));
  const warn = opts.warn ?? ((msg) => process.stderr.write(msg + "\n"));

  const token = env.GITHUB_TOKEN || "";
  const repository = env.GITHUB_REPOSITORY || "";
  const eventPath = env.GITHUB_EVENT_PATH || "";
  const eventName = env.GITHUB_EVENT_NAME || "";

  if (eventName && eventName !== "pull_request") {
    log(`[BillingGuard] Skipping PR comment (event_name=${eventName} is not pull_request).`);
    return { action: "skipped", reason: "not_pull_request" };
  }
  if (!token || !repository || !eventPath) {
    log("[BillingGuard] Skipping PR comment (missing GITHUB_TOKEN, GITHUB_REPOSITORY, or GITHUB_EVENT_PATH).");
    return { action: "skipped", reason: "missing_env" };
  }

  let eventPayload;
  try {
    eventPayload = JSON.parse(fs.readFileSync(eventPath, "utf8"));
  } catch (err) {
    warn(`[BillingGuard] Skipping PR comment (unable to read GITHUB_EVENT_PATH: ${err instanceof Error ? err.message : String(err)}).`);
    return { action: "skipped", reason: "invalid_event_payload" };
  }

  if (!eventPayload?.pull_request) {
    log("[BillingGuard] Skipping PR comment (event payload is not a pull_request event).");
    return { action: "skipped", reason: "not_pull_request" };
  }

  const prNumber = parsePrNumber(eventPayload);
  if (!prNumber) {
    log("[BillingGuard] Skipping PR comment (missing pull_request.number in event payload).");
    return { action: "skipped", reason: "missing_pr_number" };
  }

  const apiBase = (env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, "");
  const listUrl = `${apiBase}/repos/${repository}/issues/${prNumber}/comments?per_page=100`;

  const listRes = await ghRequest(fetchFn, listUrl, token, "GET");
  if (listRes.status === 403) {
    warn("[BillingGuard] Warning: GitHub API returned 403 listing PR comments (add 'permissions: pull-requests: write' to enable sticky PR comments).");
    return { action: "forbidden", status: 403 };
  }
  if (!listRes.ok) {
    warn(`[BillingGuard] Warning: failed to list PR comments (HTTP ${listRes.status}); skipping comment.`);
    return { action: "error", status: listRes.status };
  }

  const comments = await listRes.json();
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c?.body === "string" && c.body.includes(PR_COMMENT_MARKER))
    : undefined;

  if (existing && existing.id) {
    const patchUrl = `${apiBase}/repos/${repository}/issues/comments/${existing.id}`;
    const patchRes = await ghRequest(fetchFn, patchUrl, token, "PATCH", { body: markdown });
    if (patchRes.status === 403) {
      warn("[BillingGuard] Warning: GitHub API returned 403 updating PR comment (missing 'pull-requests: write' permission).");
      return { action: "forbidden", status: 403 };
    }
    if (!patchRes.ok) {
      warn(`[BillingGuard] Warning: failed to update PR comment (HTTP ${patchRes.status}).`);
      return { action: "error", status: patchRes.status };
    }
    log(`[BillingGuard] Updated sticky PR comment #${existing.id} on PR #${prNumber}.`);
    return { action: "updated", commentId: existing.id };
  }

  const postUrl = `${apiBase}/repos/${repository}/issues/${prNumber}/comments`;
  const postRes = await ghRequest(fetchFn, postUrl, token, "POST", { body: markdown });
  if (postRes.status === 403) {
    warn("[BillingGuard] Warning: GitHub API returned 403 creating PR comment (add 'permissions: pull-requests: write' to enable sticky PR comments).");
    return { action: "forbidden", status: 403 };
  }
  if (!postRes.ok) {
    warn(`[BillingGuard] Warning: failed to post PR comment (HTTP ${postRes.status}).`);
    return { action: "error", status: postRes.status };
  }
  const created = await postRes.json().catch(() => ({}));
  log(`[BillingGuard] Posted sticky PR comment on PR #${prNumber}.`);
  return { action: "created", commentId: created?.id ?? null };
}

async function runCli() {
  const reportPath = process.argv[2];
  if (!reportPath) {
    process.stdout.write("[BillingGuard] Skipping PR comment (usage: post_pr_comment.mjs <report.json>).\n");
    return;
  }
  let auditResult;
  try {
    auditResult = JSON.parse(fs.readFileSync(reportPath, "utf8"));
  } catch (err) {
    process.stderr.write(
      `[BillingGuard] Skipping PR comment (unable to parse ${reportPath}: ${err instanceof Error ? err.message : String(err)}).\n`
    );
    return;
  }
  const markdown = buildPrCommentMarkdown(auditResult);
  try {
    await upsertPrComment(markdown);
  } catch (err) {
    process.stderr.write(
      `[BillingGuard] Warning: PR comment request failed (${err instanceof Error ? err.message : String(err)}); continuing.\n`
    );
  }
}

const isDirectRun = (() => {
  if (!process.argv[1]) return false;
  try {
    const invoked = fs.realpathSync(process.argv[1]);
    const self = fs.realpathSync(fileURLToPath(import.meta.url));
    return process.platform === "win32" ? invoked.toLowerCase() === self.toLowerCase() : invoked === self;
  } catch {
    return false;
  }
})();

if (isDirectRun) {
  runCli().catch((err) => {
    process.stderr.write(`[BillingGuard] Warning: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 0;
  });
}
