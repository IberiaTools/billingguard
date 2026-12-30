"use strict";
                                                          

                            
                   
                           
                           
                             
                  
 

function buildCoverageMatrix(audit                      )              {
  return Object.entries(audit.entitlementEvents).map(([provider, info]) => ({
    provider,
    positiveEvents: info.positive,
    negativeEvents: info.negative,
    revocationCovered: info.positive.length === 0 || info.negative.length > 0,
    files: info.files,
  }));
}

function renderMarkdownReport(audit                      )         {
  const matrix = buildCoverageMatrix(audit);
  const lines           = [
    "# BillingGuard — Pre-Ship Billing & Webhook Audit Report",
    "",
    "> **Disclaimer:** Automated static code pre-check only. Does not process live payments, store keys, or replace PCI/security audits or legal advice.",
    "",
    `- **Scanned Files:** ${audit.scannedFiles}`,
    `- **Webhook Handlers Detected:** ${audit.webhookFiles.length}`,
    `- **Providers Detected:** ${audit.providersDetected.join(", ") || "none"}`,
    `- **Findings:** ${audit.errors} errors, ${audit.warnings} warnings, ${audit.infos} info`,
    "",
    "## Entitlement Coverage Matrix",
    "",
    "| Provider | Grant Events | Revocation Events | Status | Files |",
    "| :--- | :--- | :--- | :---: | :--- |",
  ];

  if (matrix.length === 0) {
    lines.push("| none | — | — | N/A | — |");
  } else {
    for (const row of matrix) {
      lines.push(
        `| ${row.provider} | ${row.positiveEvents.join(", ") || "—"} | ${row.negativeEvents.join(", ") || "MISSING"} | ${row.revocationCovered ? "PASS" : "GAP"} | ${row.files.join(", ")} |`
      );
    }
  }

  lines.push("", "## Findings", "");
  if (audit.findings.length === 0) {
    lines.push("No static billing/webhook findings detected.");
  } else {
    for (const f of audit.findings) {
      lines.push(`- **[${f.severity.toUpperCase()}] ${f.ruleId}** (\`${f.file}:${f.line}\`) — ${f.message}  `);
      lines.push(`  *Fix:* ${f.fix}`);
    }
  }

  return lines.join("\n") + "\n";
}

function escHtml(s        )         {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function renderHtmlReport(audit                      )         {
  const matrix = buildCoverageMatrix(audit);
  const matrixRows = matrix.length
    ? matrix
        .map(
          (r) =>
            `<tr><td>${escHtml(r.provider)}</td><td>${escHtml(r.positiveEvents.join(", ") || "—")}</td><td>${escHtml(r.negativeEvents.join(", ") || "MISSING")}</td><td>${r.revocationCovered ? "PASS" : "GAP"}</td><td>${escHtml(r.files.join(", "))}</td></tr>`
        )
        .join("")
    : `<tr><td colspan="5">No billing lifecycle events detected.</td></tr>`;

  const findingRows = audit.findings.length
    ? audit.findings
        .map(
          (f) =>
            `<tr><td><strong>${escHtml(f.ruleId)}</strong></td><td>${escHtml(f.severity.toUpperCase())}</td><td><code>${escHtml(f.file)}:${f.line}</code></td><td>${escHtml(f.message)}<br><small>${escHtml(f.fix)}</small></td></tr>`
        )
        .join("")
    : `<tr><td colspan="4">0 findings detected.</td></tr>`;

  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>BillingGuard Pre-Ship Report</title><style>body{font-family:system-ui,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#111}table{width:100%;border-collapse:collapse;margin:14px 0}th,td{border:1px solid #d1d5db;padding:8px;text-align:left;vertical-align:top}th{background:#f3f4f6}.disc{background:#fffbeb;border-left:4px solid #d97706;padding:10px 14px;margin:14px 0}</style></head><body><h1>BillingGuard — Pre-Ship Billing &amp; Webhook Audit Report</h1><div class="disc"><strong>Disclaimer:</strong> Static code pre-check only. Does not process live payments or replace PCI/security audits or legal advice.</div><p><strong>Scanned Files:</strong> ${audit.scannedFiles} | <strong>Providers:</strong> ${escHtml(audit.providersDetected.join(", ") || "none")} | <strong>Errors:</strong> ${audit.errors} | <strong>Warnings:</strong> ${audit.warnings}</p><h2>Entitlement Coverage Matrix</h2><table><thead><tr><th>Provider</th><th>Grant Events</th><th>Revocation Events</th><th>Status</th><th>Files</th></tr></thead><tbody>${matrixRows}</tbody></table><h2>Static Findings</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Location</th><th>Detail &amp; Fix</th></tr></thead><tbody>${findingRows}</tbody></table></body></html>`;
}

exports.buildCoverageMatrix = buildCoverageMatrix;
exports.renderMarkdownReport = renderMarkdownReport;
exports.renderHtmlReport = renderHtmlReport;
