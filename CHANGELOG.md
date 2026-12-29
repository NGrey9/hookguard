# Changelog

## [1.0.0] - 2026-12-29

### Added
- Pure-JS RFC 4231 SHA-256 + HMAC-SHA256 + `timingSafeEqualBytes` cryptographic engine verified bit-for-bit against `node:crypto`.
- Full signing and verification for 7 production webhook schemes: Stripe, Standard Webhooks (Polar.sh/Svix/Clerk with `whsec_` base64 decoding), GitHub, Shopify, Slack, Linear, and Generic HMAC-SHA256.
- Exact diagnostic failure statuses including `RAW_BODY_MUTATION_HINT`, `STALE_TIMESTAMP`, `FUTURE_TIMESTAMP`, `HMAC_MISMATCH`, `MALFORMED_SIGNATURE`, and `MISSING_HEADER`.
- Linear-time `O(n)` static webhook handler security auditor (`HG-SIG-001` through `HG-LOG-001`) with 4 customizable policy profiles (`solo-dev`, `agency-client`, `ecommerce-billing`, `ci-strict-gate`) and SARIF 2.1.0, JSON, Markdown, and CWE-1236 formula-safe CSV exporters.
- Loopback-only deterministic 6-scenario Chaos & Idempotency Test Runner with 0–100 Resilience Score.
- Native `stdio` JSON-RPC 2.0 MCP Server (`io.github.NGrey9/hookguard`, Protocol `2025-03-26`) with 3 read-only tools and non-root Alpine Node 24 Dockerfile.
- 100% offline Strict-CSP 4-tab browser workbench (`docs/index.html`).
