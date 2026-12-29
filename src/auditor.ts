import { getPolicyProfile } from "./profiles.ts";
import type {
  AuditFinding,
  AuditReport,
  HookGuardRuleId,
  PolicyProfile,
  PolicyProfileId,
  Severity,
} from "./types.ts";

export const HOOKGUARD_VERSION = "1.0.0";

export interface SourceFileInput {
  file: string;
  content: string;
}

interface RuleMeta {
  id: HookGuardRuleId;
  severity: Severity;
  cwe: string;
  title: string;
  remediation: string;
}

export const RULE_CATALOG: Record<HookGuardRuleId, RuleMeta> = {
  "HG-SIG-001": {
    id: "HG-SIG-001",
    severity: "CRITICAL",
    cwe: "CWE-208",
    title: "Missing signature verification or non-constant-time HMAC comparison",
    remediation:
      "Verify the webhook HMAC signature using timing-safe comparison (crypto.timingSafeEqual, hmac.compare_digest, hmac.Equal, or HookGuard verifyWebhook) before processing events.",
  },
  "HG-RAW-001": {
    id: "HG-RAW-001",
    severity: "CRITICAL",
    cwe: "CWE-345",
    title: "Signature computed over re-serialized JSON.stringify(req.body) instead of raw bytes",
    remediation:
      "Capture the raw request bytes (e.g., express.raw({ type: 'application/json' }), await req.text(), or await request.body()) and verify the HMAC directly over the untouched byte stream.",
  },
  "HG-RPL-001": {
    id: "HG-RPL-001",
    severity: "HIGH",
    cwe: "CWE-294",
    title: "Missing timestamp replay-window check or excessive replay tolerance (>300s)",
    remediation:
      "Validate the webhook timestamp header against the current Unix epoch and reject deliveries older than 300 seconds (or stricter for billing endpoints).",
  },
  "HG-IDM-001": {
    id: "HG-IDM-001",
    severity: "HIGH",
    cwe: "CWE-841",
    title: "Missing idempotency / event-ID deduplication before billing, order, or DB writes",
    remediation:
      "Record the provider event/delivery ID (event.id, webhook-id, X-GitHub-Delivery) in a unique DB/Redis idempotency ledger inside the same transaction before mutating state.",
  },
  "HG-ERR-001": {
    id: "HG-ERR-001",
    severity: "MEDIUM",
    cwe: "CWE-755",
    title: "Premature 200 OK before durable commit or swallowed verification error in catch block",
    remediation:
      "Return 400/401 on signature errors without swallowing exceptions, and only return 200 OK after durable persistence or enqueue succeeds.",
  },
  "HG-SSRF-001": {
    id: "HG-SSRF-001",
    severity: "CRITICAL",
    cwe: "CWE-918",
    title: "Unvalidated user-controlled callback/webhook URL forwarded in outbound request",
    remediation:
      "Validate outbound URLs against an explicit HTTPS hostname allowlist and block loopback, link-local (169.254.169.254), and RFC1918 private IP ranges.",
  },
  "HG-LOG-001": {
    id: "HG-LOG-001",
    severity: "HIGH",
    cwe: "CWE-532",
    title: "Logging raw webhook secrets, auth headers, or unredacted PII/PAN payloads",
    remediation:
      "Never log signing secrets (whsec_, STRIPE_WEBHOOK_SECRET), Authorization/signature headers, or raw card/PII payloads. Log only event ID, type, and verification status.",
  },
};

function makeFinding(
  ruleId: HookGuardRuleId,
  file: string,
  line: number,
  column: number,
  snippet: string,
  message: string,
): AuditFinding {
  const meta = RULE_CATALOG[ruleId];
  return {
    ruleId,
    severity: meta.severity,
    cwe: meta.cwe,
    title: meta.title,
    message,
    remediation: meta.remediation,
    file,
    line,
    column,
    snippet: snippet.trim().slice(0, 180),
  };
}

function isCommentLine(trimmed: string): boolean {
  return (
    trimmed.startsWith("//") ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*")
  );
}

/**
 * Linear-time O(n) single-pass static analyzer for webhook handlers
 * (Node/Express/Next.js/Fastify, Python/FastAPI, Go).
 * Avoids nested quantifiers so 100k-char inputs complete well under 20ms.
 */
export function auditSourceFiles(
  files: SourceFileInput[],
  profileOrId?: PolicyProfile | PolicyProfileId | string,
): AuditReport {
  const start = performance.now();
  const profile: PolicyProfile =
    typeof profileOrId === "object" && profileOrId !== null
      ? profileOrId
      : getPolicyProfile(profileOrId);
  const enabled = new Set<HookGuardRuleId>(profile.enabledRules);
  const findings: AuditFinding[] = [];

  for (const input of files) {
    const rawLines = input.content.split("\n");
    const lowerFull = input.content.toLowerCase();

    // File-level context flags accumulated in O(n)
    let looksLikeWebhookHandler = false;
    let hasCryptoVerify = false;
    let hasTimingSafeCompare = false;
    let hasReplayCheck = false;
    let hasIdempotencyGuard = false;
    let hasStateWrite = false;
    let firstStateWriteLine = 1;
    let firstStateWriteSnippet = "";
    let firstHandlerLine = 1;
    let firstHandlerSnippet = "";

    let hasDirectSigEqFinding = false;
    let hasReplayToleranceFinding = false;

    for (let idx = 0; idx < rawLines.length; idx += 1) {
      const lineNum = idx + 1;
      const line = rawLines[idx];
      const trimmed = line.trim();
      if (trimmed.length === 0 || isCommentLine(trimmed)) continue;
      const lower = trimmed.toLowerCase();

      // Detect webhook handler context
      if (
        !looksLikeWebhookHandler &&
        (lower.includes("webhook") ||
          lower.includes("stripe-signature") ||
          lower.includes("x-hub-signature") ||
          lower.includes("x-shopify-hmac") ||
          lower.includes("x-slack-signature") ||
          lower.includes("linear-signature") ||
          lower.includes("constructevent"))
      ) {
        looksLikeWebhookHandler = true;
        firstHandlerLine = lineNum;
        firstHandlerSnippet = trimmed;
      }

      // Track positive security controls
      if (
        lower.includes("timingsafeequal") ||
        lower.includes("compare_digest") ||
        lower.includes("hmac.equal") ||
        lower.includes("constructevent(") ||
        lower.includes("verifywebhook(") ||
        lower.includes("timingsafeequalbytes")
      ) {
        hasCryptoVerify = true;
        hasTimingSafeCompare = true;
      } else if (
        lower.includes("createhmac(") ||
        lower.includes("hmac.new(") ||
        lower.includes("hmac.new (") ||
        lower.includes("hmacsha256")
      ) {
        hasCryptoVerify = true;
      }

      if (
        lower.includes("timestamp") &&
        (lower.includes("tolerance") ||
          lower.includes("replay") ||
          lower.includes("math.abs(") ||
          lower.includes("date.now()") ||
          lower.includes("time.time()") ||
          lower.includes("time.since(") ||
          lower.includes("300"))
      ) {
        hasReplayCheck = true;
      }
      if (lower.includes("constructevent(") || lower.includes("verifywebhook(")) {
        hasReplayCheck = true;
      }

      if (
        lower.includes("idempotenc") ||
        lower.includes("processed_events") ||
        lower.includes("processedevents") ||
        lower.includes("dedup") ||
        lower.includes("event_id") && (lower.includes("unique") || lower.includes("exists") || lower.includes("has(") || lower.includes("setnx") || lower.includes("on conflict")) ||
        lower.includes("seen_events") ||
        lower.includes("seenevents") ||
        lower.includes("webhook_events")
      ) {
        hasIdempotencyGuard = true;
      }

      // Track billing/order/DB mutations
      if (
        lower.includes(".insert(") ||
        lower.includes(".update(") ||
        lower.includes(".create(") ||
        lower.includes(".upsert(") ||
        lower.includes("insert into ") ||
        lower.includes("update ") && lower.includes(" set ") ||
        lower.includes("grantcredits") ||
        lower.includes("fulfillorder") ||
        lower.includes("chargecustomer") ||
        lower.includes("activateplan") ||
        lower.includes("db.query(") ||
        lower.includes("prisma.") ||
        lower.includes("stripe.subscriptions")
      ) {
        if (!hasStateWrite) {
          hasStateWrite = true;
          firstStateWriteLine = lineNum;
          firstStateWriteSnippet = trimmed;
        }
      }

      // Rule HG-SIG-001: Non-constant-time comparison on signature/hmac/digest
      if (enabled.has("HG-SIG-001")) {
        const hasSigIdent =
          lower.includes("sig") ||
          lower.includes("hmac") ||
          lower.includes("digest") ||
          lower.includes("mac");
        const hasNaiveEq =
          trimmed.includes("===") ||
          trimmed.includes("!==") ||
          trimmed.includes("==") ||
          trimmed.includes("!=");
        const isNullOrTypeCheck =
          lower.includes("=== null") ||
          lower.includes("!== null") ||
          lower.includes("=== undefined") ||
          lower.includes("!== undefined") ||
          lower.includes("typeof ") ||
          lower.includes(".length") ||
          lower.includes("== none") ||
          lower.includes("!= none") ||
          lower.includes("== nil") ||
          lower.includes("!= nil") ||
          lower.includes("=== \"\"") ||
          lower.includes("!== \"\"") ||
          lower.includes("=== ''") ||
          lower.includes("!== ''");
        const hasExpectedOrHeader =
          lower.includes("expected") ||
          lower.includes("computed") ||
          lower.includes("signature") ||
          lower.includes("header") ||
          lower.includes("provided") ||
          lower.includes("received");

        if (hasSigIdent && hasNaiveEq && hasExpectedOrHeader && !isNullOrTypeCheck) {
          hasDirectSigEqFinding = true;
          const col = Math.max(1, line.indexOf("=") + 1);
          findings.push(
            makeFinding(
              "HG-SIG-001",
              input.file,
              lineNum,
              col,
              trimmed,
              "Non-constant-time equality operator used to compare webhook signature/HMAC values (vulnerable to CWE-208 timing attacks).",
            ),
          );
        }
      }

      // Rule HG-RAW-001: JSON.stringify(req.body) or json.dumps(body) in HMAC/verify
      if (enabled.has("HG-RAW-001")) {
        const hasReserializedBody =
          lower.includes("json.stringify(req.body") ||
          lower.includes("json.stringify(request.body") ||
          lower.includes("json.stringify(body") ||
          lower.includes("json.dumps(payload") ||
          lower.includes("json.dumps(body") ||
          lower.includes("json.dumps(data") ||
          lower.includes("json.marshal(payload");
        if (hasReserializedBody) {
          const col = Math.max(1, lower.indexOf("json.") + 1);
          findings.push(
            makeFinding(
              "HG-RAW-001",
              input.file,
              lineNum,
              col,
              trimmed,
              "Webhook body is re-serialized via JSON.stringify/json.dumps instead of verifying the raw request byte stream.",
            ),
          );
        }
      }

      // Rule HG-RPL-001: Excessive replay tolerance (> maxReplayWindowSec)
      if (enabled.has("HG-RPL-001")) {
        if (
          (lower.includes("tolerance") || lower.includes("replay") || lower.includes("maxage") || lower.includes("max_age")) &&
          !lower.includes("0")
        ) {
          const numMatch = /\b(\d{3,6})\b/.exec(trimmed);
          if (numMatch) {
            const val = Number.parseInt(numMatch[1], 10);
            // Detect seconds > profile.maxReplayWindowSec (ignoring obvious millisecond constants like 300000 only if > max*1000)
            const effectiveSec = lower.includes("ms") || val >= 60_000 ? Math.floor(val / 1000) : val;
            if (effectiveSec > profile.maxReplayWindowSec) {
              hasReplayToleranceFinding = true;
              findings.push(
                makeFinding(
                  "HG-RPL-001",
                  input.file,
                  lineNum,
                  Math.max(1, numMatch.index + 1),
                  trimmed,
                  `Replay-window tolerance (${effectiveSec}s) exceeds policy limit (${profile.maxReplayWindowSec}s).`,
                ),
              );
            }
          }
        }
      }

      // Rule HG-ERR-001: Swallowed errors in catch {} or premature 200 OK before async processing
      if (enabled.has("HG-ERR-001")) {
        const emptyCatch =
          trimmed.includes("catch {}") ||
          trimmed.includes("catch { }") ||
          trimmed.includes("catch (e) {}") ||
          trimmed.includes("catch (err) {}") ||
          trimmed.includes("catch(e) {}") ||
          trimmed.includes("catch(err) {}") ||
          lower === "except:" ||
          lower === "except exception:";
        const nextLine = idx + 1 < rawLines.length ? rawLines[idx + 1].trim().toLowerCase() : "";
        const pythonPassCatch = (lower.startsWith("except") && nextLine === "pass");
        const swallowedReturn200 =
          (lower.includes("catch") && (lower.includes("200") || nextLine.includes("status(200)") || nextLine.includes("sendstatus(200)")));

        if (emptyCatch || pythonPassCatch || swallowedReturn200) {
          findings.push(
            makeFinding(
              "HG-ERR-001",
              input.file,
              lineNum,
              1,
              trimmed,
              "Exception swallowed or converted to HTTP 200 inside catch/except block, masking signature or persistence failures.",
            ),
          );
        }

        // Premature 200 OK followed by unawaited fire-and-forget work
        if (
          (lower.includes("res.status(200)") || lower.includes("res.sendstatus(200)") || lower.includes("status: 200")) &&
          (nextLine.includes("settimeout(") || nextLine.includes("setimmediate(") || nextLine.includes("processwebhook(") || nextLine.includes("fulfillorder("))
        ) {
          findings.push(
            makeFinding(
              "HG-ERR-001",
              input.file,
              lineNum,
              1,
              trimmed,
              "Handler returns 200 OK before durable queue/DB commit completes; crashes will silently drop paid webhook events.",
            ),
          );
        }
      }

      // Rule HG-SSRF-001: Outbound fetch/axios/http call using user-controlled callback URL
      if (enabled.has("HG-SSRF-001")) {
        const hasOutboundCall =
          lower.includes("fetch(") ||
          lower.includes("axios.") ||
          lower.includes("requests.post(") ||
          lower.includes("requests.get(") ||
          lower.includes("httpx.") ||
          lower.includes("http.post(") ||
          lower.includes("http.get(");
        const hasUserUrl =
          lower.includes("callback_url") ||
          lower.includes("callbackurl") ||
          lower.includes("webhook_url") ||
          lower.includes("webhookurl") ||
          lower.includes("target_url") ||
          lower.includes("req.body.url") ||
          lower.includes("event.url") ||
          lower.includes("payload.url");
        if (hasOutboundCall && hasUserUrl) {
          findings.push(
            makeFinding(
              "HG-SSRF-001",
              input.file,
              lineNum,
              1,
              trimmed,
              "Outbound HTTP request uses unvalidated user-controlled callback/webhook URL (CWE-918 SSRF risk).",
            ),
          );
        }
      }

      // Rule HG-LOG-001: Logging secrets, auth headers, or raw PII/PAN
      if (enabled.has("HG-LOG-001")) {
        const isLogStmt =
          lower.includes("console.log(") ||
          lower.includes("console.info(") ||
          lower.includes("console.debug(") ||
          lower.includes("logger.info(") ||
          lower.includes("logger.debug(") ||
          lower.includes("logging.info(") ||
          lower.includes("print(") ||
          lower.includes("fmt.println(");
        const logsSensitive =
          lower.includes("whsec_") ||
          lower.includes("webhook_secret") ||
          lower.includes("stripe_webhook_secret") ||
          lower.includes("signing_secret") ||
          lower.includes("authorization") ||
          lower.includes("x-signature") ||
          lower.includes("stripe-signature") ||
          lower.includes("req.headers") ||
          lower.includes("card_number") ||
          lower.includes("credit_card") ||
          lower.includes("pan");
        if (isLogStmt && logsSensitive) {
          findings.push(
            makeFinding(
              "HG-LOG-001",
              input.file,
              lineNum,
              1,
              trimmed,
              "Logging statement exposes raw webhook secrets, authentication headers, or sensitive PII/PAN data (CWE-532).",
            ),
          );
        }
      }
    }

    // File-level absence checks for files that look like webhook handlers
    if (looksLikeWebhookHandler) {
      if (enabled.has("HG-SIG-001") && !hasCryptoVerify && !hasDirectSigEqFinding) {
        findings.push(
          makeFinding(
            "HG-SIG-001",
            input.file,
            firstHandlerLine,
            1,
            firstHandlerSnippet,
            "Webhook handler processes incoming events without cryptographic HMAC signature verification.",
          ),
        );
      } else if (enabled.has("HG-SIG-001") && hasCryptoVerify && !hasTimingSafeCompare && !hasDirectSigEqFinding) {
        findings.push(
          makeFinding(
            "HG-SIG-001",
            input.file,
            firstHandlerLine,
            1,
            firstHandlerSnippet,
            "Webhook handler computes HMAC but does not use a constant-time comparison primitive (timingSafeEqual / compare_digest / hmac.Equal).",
          ),
        );
      }

      if (enabled.has("HG-RPL-001") && !hasReplayCheck && !hasReplayToleranceFinding) {
        // Only flag if file doesn't explicitly handle GitHub/Shopify-only without timestamp
        const isTimestampedScheme =
          lowerFull.includes("stripe") ||
          lowerFull.includes("slack") ||
          lowerFull.includes("standard-webhooks") ||
          lowerFull.includes("polar") ||
          lowerFull.includes("svix") ||
          lowerFull.includes("linear") ||
          lowerFull.includes("webhook");
        if (isTimestampedScheme) {
          findings.push(
            makeFinding(
              "HG-RPL-001",
              input.file,
              firstHandlerLine,
              1,
              firstHandlerSnippet,
              `Webhook handler does not enforce a timestamp replay window (<= ${profile.maxReplayWindowSec}s), allowing captured requests to be replayed indefinitely.`,
            ),
          );
        }
      }

      if (enabled.has("HG-IDM-001") && profile.requireIdempotency && hasStateWrite && !hasIdempotencyGuard) {
        findings.push(
          makeFinding(
            "HG-IDM-001",
            input.file,
            firstStateWriteLine,
            1,
            firstStateWriteSnippet,
            "Webhook handler performs DB/billing/order mutations without event-ID idempotency deduplication, risking duplicate charges or double grants on retries.",
          ),
        );
      }
    }
  }

  const summary = {
    total: findings.length,
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    medium: findings.filter((f) => f.severity === "MEDIUM").length,
    low: findings.filter((f) => f.severity === "LOW").length,
  };

  const failSet = new Set<Severity>(profile.failOnSeverities);
  const blocked = findings.some((f) => failSet.has(f.severity));
  const durationMs = Math.round((performance.now() - start) * 100) / 100;

  return {
    tool: "HookGuard",
    version: HOOKGUARD_VERSION,
    profile: profile.id,
    verdict: blocked ? "BLOCK" : "PASS",
    exitCode: blocked ? 2 : 0,
    filesScanned: files.length,
    durationMs,
    summary,
    findings,
  };
}
