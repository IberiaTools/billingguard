"use strict";
const _imp_fs = require("node:fs"); const fs = _imp_fs.default ?? _imp_fs;
const _imp_path = require("node:path"); const path = _imp_path.default ?? _imp_path;
const { analyzeWorkspace } = require("./analyzer.js");
const { buildCoverageMatrix, renderHtmlReport, renderMarkdownReport } = require("./matrix.js");
const { buildSarifReport } = require("./sarif.js");
const { DEFAULT_POLAR_ORG_ID, validatePolarLicense } = require("./polar_license.js");
const { runChaosReplay } = require("./chaos.js");
const { startStdioMcpServer } = require("./mcp.js");
function getFlag(args          , flag        )                     {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function hasFlag(args          , flag        )          {
  return args.includes(flag);
}

async function main()                {
  const args = process.argv.slice(2);
  const cmd = args[0] ?? "scan";

  if (cmd === "mcp") {
    startStdioMcpServer();
    return;
  }

  if (cmd === "scan") {
    const dir = args[1] && !args[1].startsWith("--") ? args[1] : ".";
    const audit = analyzeWorkspace(dir);
    if (hasFlag(args, "--json")) {
      process.stdout.write(JSON.stringify(audit, null, 2) + "\n");
    } else {
      process.stdout.write(renderMarkdownReport(audit));
      if (audit.errors > 0 || audit.warnings > 0) {
        process.stdout.write(
          "\nPro/Team (HMAC Chaos Replay + SARIF PR gates): https://clientbrief-wp.iberiatools.workers.dev/go/bg-pro?ref=cli\n"
        );
      }
    }
    if (hasFlag(args, "--fail-on-error") && audit.errors > 0) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === "sarif") {
    const dir = args[1] && !args[1].startsWith("--") ? args[1] : ".";
    const out = getFlag(args, "--out") ?? "billingguard.sarif.json";
    const audit = analyzeWorkspace(dir);
    const sarif = buildSarifReport(audit);
    fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
    fs.writeFileSync(out, JSON.stringify(sarif, null, 2), "utf8");
    process.stdout.write(`Wrote SARIF 2.1.0 report to ${out} (${audit.findings.length} results)\n`);
    return;
  }

  if (cmd === "matrix") {
    const dir = args[1] && !args[1].startsWith("--") ? args[1] : ".";
    const audit = analyzeWorkspace(dir);
    process.stdout.write(JSON.stringify(buildCoverageMatrix(audit), null, 2) + "\n");
    return;
  }

  if (cmd === "report") {
    const dir = args[1] && !args[1].startsWith("--") ? args[1] : ".";
    const out = getFlag(args, "--out") ?? "billingguard-report.html";
    const preview = hasFlag(args, "--preview");
    if (!preview) {
      const pKey = getFlag(args, "--polar-key");
      const pOrg = getFlag(args, "--polar-org") || (pKey ? DEFAULT_POLAR_ORG_ID : undefined);
      const lic = await validatePolarLicense(pKey, pOrg);
      if (!lic.valid) {
        process.stderr.write(`Pro license required for full report (pass --preview for dry-run): ${lic.message}\n`);
        process.exitCode = 2;
        return;
      }
    }
    const audit = analyzeWorkspace(dir);
    const html = out.endsWith(".md") ? renderMarkdownReport(audit) : renderHtmlReport(audit);
    fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
    fs.writeFileSync(out, html, "utf8");
    process.stdout.write(`Wrote BillingGuard report to ${out}\n`);
    return;
  }

  if (cmd === "chaos") {
    const provider = (getFlag(args, "--provider") ?? "stripe")                 ;
    const targetUrl = getFlag(args, "--target") ?? "http://127.0.0.1:3000/api/webhook";
    const secret = getFlag(args, "--secret") ?? "test_webhook_secret";
    const dryRun = hasFlag(args, "--dry-run");
    const allowStaging = hasFlag(args, "--allow-staging");

    if (!dryRun) {
      const pKey = getFlag(args, "--polar-key");
      const pOrg = getFlag(args, "--polar-org") || (pKey ? DEFAULT_POLAR_ORG_ID : undefined);
      const lic = await validatePolarLicense(pKey, pOrg);
      if (!lic.valid) {
        process.stderr.write(`Pro license required for live Chaos Replay (use --dry-run free preview): ${lic.message}\n`);
        process.exitCode = 2;
        return;
      }
    }

    const report = await runChaosReplay({ provider, targetUrl, secret, dryRun, allowStaging });
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    if (!report.passed) process.exitCode = 1;
    return;
  }

  process.stderr.write(
    "Usage: billingguard <scan|sarif|matrix|report|chaos|mcp> [dir] [--json] [--fail-on-error] [--out file] [--dry-run]\n"
  );
  process.exitCode = 2;
}

main().catch((err) => {
  process.stderr.write((err instanceof Error ? err.message : String(err)) + "\n");
  process.exit(1);
});
