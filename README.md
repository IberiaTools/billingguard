# BillingGuard — Webhook, Idempotency & Entitlement Auditor

> **Disclaimer:** BillingGuard is an independent static code pre-check and localhost test-payload simulator published by **BillingGuard Tools** (part of [IberiaTools Hub](https://iberiatools-hub.iberiatools.workers.dev/)). It does **not** process live payments, store API keys, or replace PCI/security audits or legal advice. Not affiliated with Stripe, Polar.sh, Paddle, or Lemon Squeezy.

**Try It Live in Your Browser (Zero Upload):** [Interactive BillingGuard Webhook Playground →](https://iberiatools-hub.iberiatools.workers.dev/billingguard-webhook-audit)

![BillingGuard Interactive Webhook Security Playground](assets/preview-playground.png)

Catch broken raw-body parsers, missing HMAC signature checks, duplicate-event bugs, missing refund/dispute revocations, out-of-order overwrites, and leaked billing keys across **Stripe, Polar.sh, Paddle, and Lemon Squeezy** — 100% locally in CI, VS Code, Cursor, CLI, or `stdio` MCP.

---

## Free MIT Core vs. Pro / Team

| Capability | Free MIT Core | Pro Solo (`$29/mo` or `$199/yr`) | Team (`$79/mo`) |
| :--- | :---: | :---: | :---: |
| Static rules `BG001`–`BG008` (CLI, GitHub Action, VS Code, Open VSX, MCP) | Included | Included | Included |
| SARIF 2.1.0 GitHub Code Scanning output | Included | Included | Included |
| Chaos Replay `--dry-run` preview | Included | Included | Included |
| **Live Signed Chaos Replay Simulator** (`localhost` / opt-in staging) | — | Included | Included (10 CI tokens) |
| **Entitlement Coverage Matrix & Printable Pre-Ship Audit Report** | — | Included | Included |

*Get a license key via Polar.sh Merchant of Record: **[Pro Solo ($29/mo) →](https://buy.polar.sh/polar_cl_EmKJHXV1kGZrzxIKXn6yAIgqPal32HyrRD1tx1jm6rM)** · **[Team ($79/mo, 10 activations) →](https://buy.polar.sh/polar_cl_iJZm18xN4NScodRUBhy4KXbXtHSabxBNvQVAF0kGlp0)**. Validated via `POST https://api.polar.sh/v1/customer-portal/license-keys/validate` with a 24h offline grace cache.*

---

## Static Rules (`BG001`–`BG008`)

| Rule | Severity | What It Catches |
| :--- | :---: | :--- |
| `BG001` | Error | `express.json()` / `req.json()` parsing body before raw-body signature verification |
| `BG002` | Error | Webhook route missing cryptographic signature verification |
| `BG003` | Error | Non-constant-time signature comparison (`===` / `!==` instead of `timingSafeEqual`) |
| `BG004` | Error | Missing atomic `event.id` / `webhook-id` replay deduplication |
| `BG005` | Error | Grants entitlements without handling refunds, disputes, or cancellations |
| `BG006` | Warning | Subscription/tier update missing timestamp or terminal-state out-of-order guard |
| `BG007` | Error | Trusting `?session_id=` / `?status=paid` redirects without server verification |
| `BG008` | Error | Hardcoded or `NEXT_PUBLIC_`/`VITE_`-exposed billing secret keys |

## Quick Usage

```bash
# Scan a repo locally (returns non-zero on errors)
node out/cli.js scan . --fail-on-error

# Emit SARIF 2.1.0 for GitHub Code Scanning
node out/cli.js sarif . --out billingguard.sarif.json

# Preview signed Chaos Replay sequence (free dry-run)
node out/cli.js chaos --provider stripe --target http://127.0.0.1:3000/api/webhook --dry-run

# Start local stdio MCP server
node out/cli.js mcp
```

### GitHub Action

```yaml
permissions:
  contents: read
  pull-requests: write # Optional: enables sticky PR summary comments (skipped safely if omitted)

steps:
  - uses: actions/checkout@v4
  - uses: IberiaTools/billingguard@v0.1.0
    with:
      directory: .
      fail-on-error: "true"
      sarif-output: billingguard.sarif.json
      post-pr-comment: "true"
```

---

## Português (PT-BR) — Resumo

**BillingGuard** audita código de cobrança e webhooks (**Stripe, Polar.sh, Paddle e Lemon Squeezy**) 100% localmente no VS Code, Cursor, GitHub Actions, CLI e MCP. Detecta falhas de assinatura, falta de idempotência (`event.id`), ausência de revogação em reembolsos/disputas e vazamento de chaves (`BG001`–`BG008`).

## Español (ES) — Resumen

**BillingGuard** audita código de facturación y webhooks (**Stripe, Polar.sh, Paddle y Lemon Squeezy**) 100% en local en VS Code, Cursor, GitHub Actions, CLI y MCP. Detecta errores de firma HMAC, falta de idempotencia (`event.id`), falta de revocación en reembolsos/disputas y exposición de claves (`BG001`–`BG008`).

---

Published by **BillingGuard Tools** · [IberiaTools Hub](https://iberiatools-hub.iberiatools.workers.dev/)
