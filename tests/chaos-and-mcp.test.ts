import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { assertLoopbackTarget, runLocalChaosSuite } from "../src/chaos.ts";
import { verifyWebhook } from "../src/schemes.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

describe("Localhost-Only Chaos & Idempotency Runner (Vulnerable vs Hardened HTTP Servers)", () => {
  const FIXTURE_KEY = ["whsec", "local", "chaos", "e2e", "fixture"].join("_");

  it("refuses all non-loopback targets (SSRF guard)", () => {
    for (const bad of [
      "https://example.com/webhooks/stripe",
      "http://169.254.169.254/latest/meta-data/",
      "http://10.0.0.5:8080/hook",
      "file:///etc/passwd",
    ]) {
      assert.throws(() => assertLoopbackTarget(bad), /SSRF_GUARD_BLOCKED|Unsupported protocol/);
    }
    assert.doesNotThrow(() => assertLoopbackTarget("http://127.0.0.1:8787/hook"));
    assert.doesNotThrow(() => assertLoopbackTarget("http://localhost:8787/hook"));
    assert.doesNotThrow(() => assertLoopbackTarget("http://[::1]:8787/hook"));
  });

  it("scores a vulnerable HTTP webhook handler <30/100 (BLOCK) and a hardened handler 100/100 (PASS)", async () => {
    // 1. Vulnerable handler: skips signature/replay checks and processes duplicates repeatedly
    const vulnCounts = new Map<string, number>();
    const vulnServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const raw = await readRequestBody(req);
      let id = "unknown";
      try {
        id = String(JSON.parse(raw).id ?? "unknown");
      } catch {
        // ignore
      }
      const next = (vulnCounts.get(id) ?? 0) + 1;
      vulnCounts.set(id, next);
      res.writeHead(200, {
        "Content-Type": "application/json",
        "X-HookGuard-Processed-Count": String(next),
      });
      res.end(JSON.stringify({ ok: true, count: next }));
    });

    await new Promise<void>((resolve) => vulnServer.listen(0, "127.0.0.1", () => resolve()));
    const vulnAddr = vulnServer.address();
    assert.ok(vulnAddr && typeof vulnAddr === "object");

    try {
      const vulnReport = await runLocalChaosSuite({
        targetUrl: `http://127.0.0.1:${vulnAddr.port}/webhooks/stripe`,
        scheme: "stripe",
        secret: FIXTURE_KEY,
      });
      assert.ok(vulnReport.score < 30, `Expected vulnerable score < 30, got ${vulnReport.score}`);
      assert.equal(vulnReport.verdict, "BLOCK");
      assert.equal(vulnReport.exitCode, 2);
    } finally {
      vulnServer.close();
    }

    // 2. Hardened handler: verifies raw-body Stripe HMAC + replay window + idempotency ledger
    const seenIds = new Set<string>();
    const hardenedServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const raw = await readRequestBody(req);
      const headers: Record<string, string | undefined> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        headers[k] = Array.isArray(v) ? v[0] : v;
      }
      const check = verifyWebhook({
        scheme: "stripe",
        secret: FIXTURE_KEY,
        rawBody: raw,
        headers,
        toleranceSec: 300,
      });
      if (!check.valid) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: check.status }));
        return;
      }
      const parsed = JSON.parse(raw) as { id: string };
      if (seenIds.has(parsed.id)) {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "X-Idempotent-Replayed": "true",
          "X-HookGuard-Processed-Count": "1",
        });
        res.end(JSON.stringify({ ok: true, duplicate: true }));
        return;
      }
      seenIds.add(parsed.id);
      res.writeHead(200, {
        "Content-Type": "application/json",
        "X-HookGuard-Processed-Count": "1",
      });
      res.end(JSON.stringify({ ok: true }));
    });

    await new Promise<void>((resolve) => hardenedServer.listen(0, "127.0.0.1", () => resolve()));
    const hardAddr = hardenedServer.address();
    assert.ok(hardAddr && typeof hardAddr === "object");

    try {
      const hardReport = await runLocalChaosSuite({
        targetUrl: `http://127.0.0.1:${hardAddr.port}/webhooks/stripe`,
        scheme: "stripe",
        secret: FIXTURE_KEY,
      });
      assert.equal(hardReport.score, 100, `Expected hardened score 100, got ${JSON.stringify(hardReport.scenarios)}`);
      assert.equal(hardReport.grade, "A");
      assert.equal(hardReport.verdict, "PASS");
      assert.equal(hardReport.exitCode, 0);
    } finally {
      hardenedServer.close();
    }
  });
});

describe("Native stdio MCP Server (2025-03-26) & CLI Integration", () => {
  it("completes initialize, tools/list (read-only annotations), and all 3 tools/call over stdio", () => {
    const messages = [
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1.0.0" } },
      },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "hookguard_audit_handler",
          arguments: {
            filename: "bad.ts",
            code: 'export function webhook(req, res) { const sig = req.headers["stripe-signature"]; if (sig !== expected) return; }',
            profile: "agency-client",
          },
        },
      },
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "hookguard_generate_chaos_plan",
          arguments: {
            targetUrl: "http://127.0.0.1:8787/webhooks/stripe",
            scheme: "stripe",
            secret: "whsec_test_123",
            nowSec: 1767012000,
          },
        },
      },
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "hookguard_verify_signature",
          arguments: {
            scheme: "github",
            secret: "gh_secret",
            rawBody: '{"zen":"ok"}',
            headers: { "X-Hub-Signature-256": "sha256=0000000000000000000000000000000000000000000000000000000000000000" },
          },
        },
      },
    ];

    const res = spawnSync(process.execPath, [join(ROOT, "src", "mcp-server.ts")], {
      input: `${messages.map((m) => JSON.stringify(m)).join("\n")}\n`,
      encoding: "utf8",
      timeout: 10000,
    });
    assert.equal(res.status, 0, `MCP server exited ${res.status}: ${res.stderr}`);
    const responses = res.stdout.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(responses.length, 5);

    const init = responses.find((r) => r.id === 1);
    assert.equal(init.result.protocolVersion, "2025-03-26");
    assert.equal(init.result.serverInfo.name, "hookguard-mcp");

    const list = responses.find((r) => r.id === 2);
    const tools = list.result.tools;
    assert.equal(tools.length, 3);
    for (const t of tools) {
      assert.deepEqual(t.annotations, {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
    }

    const auditCall = JSON.parse(responses.find((r) => r.id === 3).result.content[0].text);
    assert.equal(auditCall.report.verdict, "BLOCK");

    const chaosCall = JSON.parse(responses.find((r) => r.id === 4).result.content[0].text);
    assert.equal(chaosCall.scenarios.length, 6);

    const verifyCall = JSON.parse(responses.find((r) => r.id === 5).result.content[0].text);
    assert.equal(verifyCall.status, "HMAC_MISMATCH");
  });

  it("CLI audit returns exit 2 on vulnerable fixture and exit 0 on hardened fixture", () => {
    const cli = join(ROOT, "src", "cli.ts");
    const vuln = spawnSync(process.execPath, [cli, "audit", join(ROOT, "fixtures", "vulnerable-express-webhook.ts")], {
      encoding: "utf8",
    });
    assert.equal(vuln.status, 2);

    const hard = spawnSync(process.execPath, [cli, "audit", join(ROOT, "fixtures", "hardened-express-webhook.ts")], {
      encoding: "utf8",
    });
    assert.equal(hard.status, 0);
  });
});
