# HookGuard v1.0.0

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ngrey9-hookguard-46214a9d/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ngrey9-hookguard-46214a9d)

**Zero-dependency, local-first Webhook Signature Verifier, Replay-Window & Idempotency Static Auditor, Loopback Chaos Runner, Official MCP `stdio` Server (`io.github.NGrey9/hookguard`), and 100% Offline Browser Workbench.**

Replace `$50–$500/mo` cloud webhook proxy SaaS with a deterministic local security engine that never sends your signing secrets or payloads over the network.

- **Live Offline Workbench:** `https://ngrey9.github.io/hookguard/`
- **MCP Registry ID:** `io.github.NGrey9/hookguard` (`ghcr.io/ngrey9/hookguard:v1.0.0`)
- **License:** MIT Open Core (`"dependencies": {}`, `"devDependencies": {}`, Node.js 24+)

## Features

1. **7 Production Webhook Schemes (Pure-JS RFC 4231 HMAC-SHA256 + Constant-Time Compare)**
   - **Stripe** (`Stripe-Signature: t=...,v1=...`, `${t}.${rawBody}`, default `300s` replay window)
   - **Standard Webhooks / Polar.sh / Svix / Clerk** (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>`, `whsec_` base64 secret decoding)
   - **GitHub** (`X-Hub-Signature-256: sha256=<hex>`)
   - **Shopify** (`X-Shopify-Hmac-Sha256: <base64>`)
   - **Slack** (`X-Slack-Request-Timestamp` + `X-Slack-Signature: v0=<hex>`)
   - **Linear** (`Linear-Signature: <hex>` + timestamp check)
   - **Generic HMAC-SHA256** (`hex` or `base64`, configurable header)
   - Exact diagnostics: `VERIFIED`, `MISSING_HEADER`, `MALFORMED_SIGNATURE`, `STALE_TIMESTAMP`, `FUTURE_TIMESTAMP`, `HMAC_MISMATCH`, `RAW_BODY_MUTATION_HINT`.

2. **Linear-Time `O(n)` Static Webhook Handler Security Auditor (`HG-*`)**
   - `HG-SIG-001` (Critical, CWE-208): Missing signature verification or `===`/`==` non-constant-time comparison
   - `HG-RAW-001` (Critical, CWE-345): Computing HMAC over `JSON.stringify(req.body)` instead of raw bytes
   - `HG-RPL-001` (High, CWE-294): Missing timestamp replay-window check or tolerance `>300s`
   - `HG-IDM-001` (High, CWE-841): Missing idempotency deduplication before billing/order/DB writes
   - `HG-ERR-001` (Medium, CWE-755): Premature `200 OK` or swallowed verification errors in `catch {}`
   - `HG-SSRF-001` (Critical, CWE-918): Outbound `fetch`/`axios` to unvalidated `req.body.callback_url`
   - `HG-LOG-001` (High, CWE-532): Logging raw secrets (`whsec_`, `STRIPE_WEBHOOK_SECRET`, `Authorization`) or PII/PAN
   - Exporters: **SARIF 2.1.0**, **JSON**, **Markdown**, and **CWE-1236 formula-safe CSV**.

3. **Loopback-Only 6-Scenario Chaos & Idempotency Test Runner**
   - Strictly enforces `127.0.0.1` / `[::1]` / `localhost` targets (blocks all external hosts to prevent SSRF).
   - Tests: Valid delivery, 3x exact duplicate storm, 1-byte tampered HMAC, stale replay (`-900s`), missing signature header, and raw-body whitespace probe -> **0–100 Resilience Score**.

4. **Native `stdio` MCP Server (`2025-03-26`)**
   - `hookguard_verify_signature`
   - `hookguard_audit_handler`
   - `hookguard_generate_chaos_plan`

## Quick Start (Node.js 24+, Zero Install)

```bash
# Audit webhook handlers (exit 0 = PASS, exit 2 = BLOCK)
node src/cli.ts audit fixtures/vulnerable-express-webhook.ts --profile agency-client --format md
node src/cli.ts audit fixtures/hardened-express-webhook.ts --profile ci-strict-gate --format sarif

# Run loopback chaos suite against local endpoint
node src/cli.ts chaos --url http://127.0.0.1:8787/webhooks/stripe --scheme stripe --secret whsec_local_test

# Start native stdio MCP server
node src/mcp-server.ts

# Run full test suite
npm test
```

## Pro Packs (One-Time Purchase, No Subscription)

- **$0 MIT Open Core:** Complete CLI, 7-scheme verifier, static auditor, loopback chaos runner, MCP server, and offline workbench.
- **[$9 Solo Dev Pack](https://buy.polar.sh/polar_cl_SCZ6ZLmC8eRfGQ1fe49DccxICfYUJ3kukCEWi1QSbQL):** Drop-in hardened middleware for Express, Next.js App Router, Fastify, and FastAPI with SQLite/Redis idempotency ledgers + Claude Code/Cursor MCP configs (`HGUARD-SOLO-`, 3 activations).
- **[$19 Agency Multi-Client Pack](https://buy.polar.sh/polar_cl_duoVpgA2BjqWziYoAp2i1WjfDuYfGk7MzcrnY4VG8y6):** Everything in Solo + multi-client batch resilience auditor (branded printable HTML + CWE-1236 CSV), n8n dead-letter & signature sub-workflow, and Shopify/Stripe/Polar checklists (`HGUARD-AGENCY-`, 10 activations).
- **[$39 Startup CI & Compliance Pack](https://buy.polar.sh/polar_cl_uolJvjcmuBO3twa6qvjjBTvs0hTohrnmh8tFA1wk5xr):** Everything in Agency + SHA-pinned GitHub Actions SARIF webhook CI gate, PostgreSQL transactional outbox/idempotency migration SQL, custom scheme rule compiler, and PCI/SOC 2 audit evidence pack (`HGUARD-TEAM-`, 50 activations).
- **[$49 All-in-One VeriStack Bundle](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC):** Instant access to all VeriStack Pro Packs. Manage orders via [Polar Customer Portal](https://polar.sh/ngrey9-studio/portal).

---

## VeriStack 4-Pillar Local Guardrail Suite

All 4 local-first guardrails run with **0 runtime dependencies**, **Node.js 24+**, **Strict CSP offline browser workbenches**, **MIT Open Core**, and verified **Official MCP Registry** (`io.github.NGrey9/*`) + **GHCR** OCI images:

| Pillar | Focus | Offline Workbench | GitHub & Official MCP Registry |
| :--- | :--- | :--- | :--- |
| **BurnClamp** | AI Agent & MCP FinOps · `BigInt` Micro-USD · Bloat X-Ray | [ngrey9.github.io/burnclamp/](https://ngrey9.github.io/burnclamp/) | [NGrey9/burnclamp](https://github.com/NGrey9/burnclamp) (`io.github.NGrey9/burnclamp`) |
| **PinFence** | MCP Tool-Poisoning · `O(n)` Tag-Block Decoder · `mcp.lock.json` | [ngrey9.github.io/pinfence/](https://ngrey9.github.io/pinfence/) | [NGrey9/pinfence](https://github.com/NGrey9/pinfence) (`io.github.NGrey9/pinfence`) |
| **HookGuard** *(this repo)* | 7-Scheme RFC 4231 HMAC Verifier · `20->100` Loopback Chaos | [ngrey9.github.io/hookguard/](https://ngrey9.github.io/hookguard/) | `io.github.NGrey9/hookguard` |
| **RowFence** | 12 Postgres/Supabase RLS Rules · 4×4 Matrix · pgTAP Gen | [ngrey9.github.io/rowfence/](https://ngrey9.github.io/rowfence/) | [NGrey9/rowfence](https://github.com/NGrey9/rowfence) (`io.github.NGrey9/rowfence`) |

Explore all 14 local-first kits & 8 Official MCP Registry servers at **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)** or save `$48` with the **[$49 All-in-One Bundle (Polar.sh)](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)**.
