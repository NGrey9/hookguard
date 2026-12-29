# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.0.x` | Yes       |

## Security Architecture

- **Zero Runtime & Dev Dependencies:** Pure Node.js 24 standard library and pure-JS RFC 4231 HMAC-SHA256 with constant-time byte comparison (`timingSafeEqualBytes`).
- **Loopback-Only Chaos Guard:** `assertLoopbackTarget()` strictly restricts the chaos runner to `127.0.0.1`, `[::1]`, and `localhost`, eliminating SSRF misuse.
- **Linear-Time `O(n)` Static Auditor:** Zero-backtracking rules prevent ReDoS on adversarial source files.
- **Read-Only MCP Server:** All 3 MCP tools declare `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`.
- **Offline Strict-CSP Browser Workbench:** `connect-src 'none'`, zero external CDNs, and zero `innerHTML` / `outerHTML` / `document.write` sinks.

## Reporting a Vulnerability

Please report security issues privately to `nguyennhanqng123@gmail.com` with steps to reproduce. We acknowledge reports within 48 hours and aim to release a patch within 7 days.
