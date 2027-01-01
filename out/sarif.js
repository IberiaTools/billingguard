"use strict";
                                                          

function buildSarifReport(audit                      )                          {
  const ruleMeta                         = {
    BG001: "Raw-body middleware conflict before webhook verification",
    BG002: "Missing cryptographic webhook signature verification",
    BG003: "Non-constant-time webhook signature comparison",
    BG004: "Missing atomic event.id idempotency deduplication",
    BG005: "Entitlement grant missing refund/dispute/cancel revocation",
    BG006: "Out-of-order webhook overwrite risk",
    BG007: "Unverified client-side checkout success/tier trust",
    BG008: "Hardcoded or client-exposed live billing secret",
    BG009: "Stripe charge.dispute.created missing dispute.charge lookup",
    BG010: "Stripe charge.refunded revoking without full-refund guard",
  };

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "BillingGuard",
            version: "0.1.0",
            informationUri: "https://github.com/IberiaTools/billingguard",
            rules: Object.entries(ruleMeta).map(([id, shortDesc]) => ({
              id,
              shortDescription: { text: shortDesc },
            })),
          },
        },
        results: audit.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "error" ? "error" : f.severity === "warning" ? "warning" : "note",
          message: { text: `${f.message} Fix: ${f.fix}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line) },
              },
            },
          ],
        })),
      },
    ],
  };
}

exports.buildSarifReport = buildSarifReport;
