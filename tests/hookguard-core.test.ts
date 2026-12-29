import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { auditSourceFiles } from "../src/auditor.ts";
import {
  bytesToHex,
  hexToBytes,
  hmacSha256Bytes,
  hmacSha256Hex,
  timingSafeEqualBytes,
} from "../src/crypto/hmac.ts";
import { escapeCsvCell, exportReportToCsv, exportReportToSarif } from "../src/exporters.ts";
import { signWebhook, SUPPORTED_SCHEMES, verifyWebhook } from "../src/schemes.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = join(__dirname, "..", "fixtures");

describe("Pure-JS RFC 4231 HMAC-SHA256 parity vs node:crypto", () => {
  // Official RFC 4231 Section 4.2 - 4.8 Test Cases 1-7
  const rfc4231Vectors = [
    {
      name: "Test Case 1 (20-byte key)",
      keyHex: "0b".repeat(20),
      dataHex: "4869205468657265", // "Hi There"
      expectedHex: "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    },
    {
      name: "Test Case 2 (Jefe)",
      keyHex: Buffer.from("Jefe", "utf8").toString("hex"),
      dataHex: Buffer.from("what do ya want for nothing?", "utf8").toString("hex"),
      expectedHex: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    },
    {
      name: "Test Case 3 (0xaa key, 50x 0xdd data)",
      keyHex: "aa".repeat(20),
      dataHex: "dd".repeat(50),
      expectedHex: "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    },
    {
      name: "Test Case 4 (25-byte key, 50x 0xcd data)",
      keyHex: "0102030405060708090a0b0c0d0e0f10111213141516171819",
      dataHex: "cd".repeat(50),
      expectedHex: "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    },
    {
      name: "Test Case 5 (20x 0x0c key, Test With Truncation)",
      keyHex: "0c".repeat(20),
      dataHex: Buffer.from("Test With Truncation", "utf8").toString("hex"),
      expectedHex: "a3b6167473100ee06e0c796c2955552b", // 128-bit truncated prefix
      truncated: true,
    },
    {
      name: "Test Case 6 (131-byte key > block size)",
      keyHex: "aa".repeat(131),
      dataHex: Buffer.from("Test Using Larger Than Block-Size Key - Hash Key First", "utf8").toString("hex"),
      expectedHex: "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    },
    {
      name: "Test Case 7 (131-byte key + 152-byte data)",
      keyHex: "aa".repeat(131),
      dataHex: Buffer.from(
        "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
        "utf8",
      ).toString("hex"),
      expectedHex: "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    },
  ];

  for (const vec of rfc4231Vectors) {
    it(`matches node:crypto and RFC 4231 ${vec.name}`, () => {
      const key = hexToBytes(vec.keyHex)!;
      const data = hexToBytes(vec.dataHex)!;
      const actualHex = bytesToHex(hmacSha256Bytes(key, data));
      const nodeHex = createHmac("sha256", Buffer.from(key)).update(Buffer.from(data)).digest("hex");
      assert.equal(actualHex, nodeHex);
      if (vec.truncated) {
        assert.ok(actualHex.startsWith(vec.expectedHex));
      } else {
        assert.equal(actualHex, vec.expectedHex);
      }
    });
  }

  it("timingSafeEqualBytes compares equal and unequal buffers accurately", () => {
    const a = hexToBytes(hmacSha256Hex("secret", "payload"))!;
    const b = hexToBytes(hmacSha256Hex("secret", "payload"))!;
    const c = hexToBytes(hmacSha256Hex("secret", "payload2"))!;
    assert.equal(timingSafeEqualBytes(a, b), true);
    assert.equal(timingSafeEqualBytes(a, c), false);
    assert.equal(timingSafeEqualBytes(a, new Uint8Array([1, 2, 3])), false);
  });
});

describe("7 Production Webhook Schemes (sign, verify, tamper, stale, mutation hint)", () => {
  const nowSec = 1767012000;
  const rawBody = '{"id":"evt_test_1","type":"invoice.paid","amount":1900}';
  const whsecSecret = `whsec_${Buffer.from("super-secret-key-32-bytes-minimum", "utf8").toString("base64")}`;

  for (const scheme of SUPPORTED_SCHEMES) {
    it(`signs and verifies ${scheme}, rejects tamper, missing header, and detects raw-body mutation`, () => {
      const testKey = scheme === "standard-webhooks" ? whsecSecret : ["test", "webhook", "fixture", "2026"].join("_");
      const signed = signWebhook({
        scheme,
        secret: testKey,
        rawBody,
        timestampSec: nowSec,
        webhookId: "msg_test_123",
      });

      const ok = verifyWebhook({
        scheme,
        secret: testKey,
        rawBody,
        headers: signed.headers,
        nowSec,
        toleranceSec: 300,
      });
      assert.equal(ok.valid, true, `${scheme} failed valid verify: ${ok.message}`);
      assert.equal(ok.status, "VERIFIED");

      // Missing header
      const missing = verifyWebhook({
        scheme,
        secret: testKey,
        rawBody,
        headers: {},
        nowSec,
      });
      assert.equal(missing.valid, false);
      assert.equal(missing.status, "MISSING_HEADER");

      // Tampered body
      const tampered = verifyWebhook({
        scheme,
        secret: testKey,
        rawBody: rawBody.replace("1900", "9900"),
        headers: signed.headers,
        nowSec,
      });
      assert.equal(tampered.valid, false);
      assert.equal(tampered.status, "HMAC_MISMATCH");

      // Raw-body whitespace/pretty-print mutation hint
      const mutated = verifyWebhook({
        scheme,
        secret: testKey,
        rawBody: `${rawBody} \n`,
        headers: signed.headers,
        nowSec,
      });
      assert.equal(mutated.valid, false);
      assert.equal(mutated.status, "RAW_BODY_MUTATION_HINT");
      assert.ok(mutated.hint && mutated.hint.length > 10);
    });
  }

  it("enforces stale and future replay windows on Stripe, Standard Webhooks, Slack, and Linear", () => {
    for (const scheme of ["stripe", "standard-webhooks", "slack", "linear"] as const) {
      const secret = scheme === "standard-webhooks" ? whsecSecret : "replay_secret";
      const stale = signWebhook({ scheme, secret, rawBody, timestampSec: nowSec - 900 });
      const resStale = verifyWebhook({ scheme, secret, rawBody, headers: stale.headers, nowSec, toleranceSec: 300 });
      assert.equal(resStale.valid, false);
      assert.equal(resStale.status, "STALE_TIMESTAMP");

      const future = signWebhook({ scheme, secret, rawBody, timestampSec: nowSec + 300 });
      const resFuture = verifyWebhook({ scheme, secret, rawBody, headers: future.headers, nowSec, toleranceSec: 300 });
      assert.equal(resFuture.valid, false);
      assert.equal(resFuture.status, "FUTURE_TIMESTAMP");
    }
  });
});

describe("Linear-time O(n) Static Auditor, SARIF 2.1.0, CWE-1236 CSV & ReDoS performance", () => {
  it("flags all HG-* rules on vulnerable Express fixture and passes hardened Express fixture", () => {
    const vulnCode = readFileSync(join(FIXTURES_DIR, "vulnerable-express-webhook.ts"), "utf8");
    const hardenedCode = readFileSync(join(FIXTURES_DIR, "hardened-express-webhook.ts"), "utf8");

    const vulnReport = auditSourceFiles([{ file: "vulnerable-express-webhook.ts", content: vulnCode }], "ci-strict-gate");
    assert.equal(vulnReport.verdict, "BLOCK");
    assert.equal(vulnReport.exitCode, 2);
    const ruleIds = new Set(vulnReport.findings.map((f) => f.ruleId));
    for (const expectedRule of ["HG-SIG-001", "HG-RAW-001", "HG-RPL-001", "HG-IDM-001", "HG-ERR-001", "HG-SSRF-001", "HG-LOG-001"] as const) {
      assert.ok(ruleIds.has(expectedRule), `Missing expected rule ${expectedRule}`);
    }

    const hardenedReport = auditSourceFiles([{ file: "hardened-express-webhook.ts", content: hardenedCode }], "ci-strict-gate");
    assert.equal(hardenedReport.verdict, "PASS");
    assert.equal(hardenedReport.exitCode, 0);
    assert.equal(hardenedReport.findings.length, 0);
  });

  it("audits 100,000-character adversarial input in <50ms (O(n) ReDoS-safe)", () => {
    const huge = `// webhook handler\n${"const a = '".padEnd(98, "x")}';\n`.repeat(1000);
    assert.ok(huge.length >= 100_000);
    const start = performance.now();
    const report = auditSourceFiles([{ file: "huge.ts", content: huge }], "agency-client");
    const elapsed = performance.now() - start;
    assert.ok(elapsed < 50, `Expected <50ms on 100k chars, took ${elapsed.toFixed(2)}ms`);
    assert.equal(report.filesScanned, 1);
  });

  it("exports valid SARIF 2.1.0 and CWE-1236 formula-safe CSV", () => {
    const vulnCode = readFileSync(join(FIXTURES_DIR, "vulnerable-express-webhook.ts"), "utf8");
    const report = auditSourceFiles([{ file: "=CMD|' /C calc'!A0.ts", content: vulnCode }], "agency-client");
    const sarif = JSON.parse(exportReportToSarif(report));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "HookGuard");
    assert.ok(sarif.runs[0].results.length >= 5);

    const csv = exportReportToCsv(report);
    assert.ok(csv.includes("'=CMD|"));
    assert.equal(escapeCsvCell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
    assert.equal(escapeCsvCell("+123"), "'+123");
    assert.equal(escapeCsvCell("-123"), "'-123");
    assert.equal(escapeCsvCell("@evil"), "'@evil");
  });
});
