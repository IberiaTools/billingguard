# Privacy Policy — BillingGuard

**Publisher:** BillingGuard Tools
**Effective Date:** 2026-12-30

- **100% Local Analysis:** Static rules (`BG001`–`BG008`), Coverage Matrix, SARIF export, and Chaos Replay run entirely on your machine or CI runner. Zero source-code uploads, zero telemetry, zero cookies.
- **No Live Payment Keys Stored:** BillingGuard never processes live payments or sends secrets externally. Chaos Replay blocks non-localhost targets by default unless `--allow-staging` is explicitly supplied.
- **Optional Pro License Check:** Outbound HTTPS occurs only when verifying a Polar.sh Pro/Team license key via `POST https://api.polar.sh/v1/customer-portal/license-keys/validate` (`<=15s` timeout, 24h local grace cache).
- **Disclaimers:** Independent static pre-check and localhost test simulator only — not PCI compliance certification, legal advice, or endorsed by Stripe, Polar.sh, Paddle, or Lemon Squeezy.
