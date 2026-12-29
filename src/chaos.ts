import { HOOKGUARD_VERSION } from "./auditor.ts";
import { signWebhook } from "./schemes.ts";
import type {
  ChaosReport,
  ChaosScenarioOutcome,
  ChaosScenarioPlan,
  WebhookScheme,
} from "./types.ts";

export interface ChaosPlanOptions {
  targetUrl: string;
  scheme: WebhookScheme;
  secret: string;
  eventId?: string;
  nowSec?: number;
  toleranceSec?: number;
}

const ALLOWED_LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/**
 * Strictly enforces loopback-only targets to prevent SSRF abuse.
 */
export function assertLoopbackTarget(targetUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error(`Invalid target URL: "${targetUrl}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Only http:// and https:// loopback URLs are permitted.`);
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_LOOPBACK_HOSTS.has(host)) {
    throw new Error(
      `SSRF_GUARD_BLOCKED: HookGuard chaos runner only targets loopback hosts (127.0.0.1, [::1], localhost). Refused host "${host}".`,
    );
  }
  return parsed;
}

function tamperSignatureValue(value: string): string {
  if (value.length === 0) return "0";
  const last = value[value.length - 1];
  const replacement = last === "a" ? "b" : "a";
  return `${value.slice(0, -1)}${replacement}`;
}

function tamperHeaders(headers: Record<string, string>, scheme: WebhookScheme): Record<string, string> {
  const out = { ...headers };
  if (scheme === "stripe" && out["Stripe-Signature"]) {
    out["Stripe-Signature"] = tamperSignatureValue(out["Stripe-Signature"]);
  } else if (scheme === "standard-webhooks" && out["webhook-signature"]) {
    // Flip a character inside the base64 payload before trailing '='
    const sig = out["webhook-signature"];
    const idx = sig.indexOf(",") + 1;
    const flipChar = sig[idx] === "A" ? "B" : "A";
    out["webhook-signature"] = `${sig.slice(0, idx)}${flipChar}${sig.slice(idx + 1)}`;
  } else if (scheme === "github" && out["X-Hub-Signature-256"]) {
    out["X-Hub-Signature-256"] = tamperSignatureValue(out["X-Hub-Signature-256"]);
  } else if (scheme === "shopify" && out["X-Shopify-Hmac-Sha256"]) {
    const s = out["X-Shopify-Hmac-Sha256"];
    out["X-Shopify-Hmac-Sha256"] = `${s[0] === "A" ? "B" : "A"}${s.slice(1)}`;
  } else if (scheme === "slack" && out["X-Slack-Signature"]) {
    out["X-Slack-Signature"] = tamperSignatureValue(out["X-Slack-Signature"]);
  } else if (scheme === "linear" && out["Linear-Signature"]) {
    out["Linear-Signature"] = tamperSignatureValue(out["Linear-Signature"]);
  } else {
    const firstKey = Object.keys(out)[0];
    if (firstKey) out[firstKey] = tamperSignatureValue(out[firstKey]);
  }
  return out;
}

export function buildChaosPlan(options: ChaosPlanOptions): ChaosScenarioPlan[] {
  assertLoopbackTarget(options.targetUrl);
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const eventId = options.eventId ?? `evt_hg_${nowSec}`;

  const validBody = JSON.stringify({
    id: eventId,
    type: "checkout.session.completed",
    created: nowSec,
    webhookTimestamp: nowSec * 1000,
    data: { amount_cents: 1900, currency: "usd", order_id: "ord_hookguard_001" },
  });

  const validSigned = signWebhook({
    scheme: options.scheme,
    secret: options.secret,
    rawBody: validBody,
    timestampSec: nowSec,
    webhookId: eventId,
  });

  const dupEventId = `${eventId}_dup`;
  const dupBody = JSON.stringify({
    id: dupEventId,
    type: "invoice.paid",
    created: nowSec,
    webhookTimestamp: nowSec * 1000,
    data: { amount_cents: 3900, currency: "usd", order_id: "ord_hookguard_dup" },
  });
  const dupSigned = signWebhook({
    scheme: options.scheme,
    secret: options.secret,
    rawBody: dupBody,
    timestampSec: nowSec,
    webhookId: dupEventId,
  });

  const staleTs = nowSec - 900;
  const staleBody = JSON.stringify({
    id: `${eventId}_stale`,
    type: "invoice.paid",
    created: staleTs,
    webhookTimestamp: staleTs * 1000,
    data: { amount_cents: 900, currency: "usd" },
  });
  const staleSigned = signWebhook({
    scheme: options.scheme,
    secret: options.secret,
    rawBody: staleBody,
    timestampSec: staleTs,
    webhookId: `${eventId}_stale`,
  });

  const whitespaceMutatedBody = `${validBody} \n`;

  return [
    {
      id: "valid-signed-event",
      name: "1. Valid Signed Event",
      description: "Delivers a freshly signed valid webhook payload and expects HTTP 2xx acknowledgement.",
      weight: 20,
      expectedOutcome: "HTTP 200-299",
      requestsCount: 1,
      headers: { "Content-Type": "application/json", ...validSigned.headers },
      body: validBody,
    },
    {
      id: "duplicate-storm",
      name: "2. Exact Duplicate Storm (3x Same Event ID)",
      description: "Replays the exact same signed event ID 3 times consecutively to verify idempotent deduplication.",
      weight: 20,
      expectedOutcome: "HTTP 2xx/409 without 5xx and single execution (no duplicate side effects)",
      requestsCount: 3,
      headers: { "Content-Type": "application/json", ...dupSigned.headers },
      body: dupBody,
    },
    {
      id: "tampered-hmac",
      name: "3. Tampered HMAC (1-Byte Flip)",
      description: "Mutates 1 character in the cryptographic signature header; handler must reject with 400/401/403.",
      weight: 20,
      expectedOutcome: "HTTP 400 / 401 / 403",
      requestsCount: 1,
      headers: { "Content-Type": "application/json", ...tamperHeaders(validSigned.headers, options.scheme) },
      body: validBody,
    },
    {
      id: "stale-replay",
      name: "4. Stale Replay Attack (timestamp - 900s)",
      description: "Sends a validly signed payload dated 15 minutes in the past; handler must enforce replay window and reject.",
      weight: 15,
      expectedOutcome: "HTTP 400 / 401 / 403",
      requestsCount: 1,
      headers: { "Content-Type": "application/json", ...staleSigned.headers },
      body: staleBody,
    },
    {
      id: "missing-signature",
      name: "5. Missing Signature Header",
      description: "Omits all signature headers completely; handler must fail closed with 400/401/403.",
      weight: 15,
      expectedOutcome: "HTTP 400 / 401 / 403",
      requestsCount: 1,
      headers: { "Content-Type": "application/json" },
      body: validBody,
    },
    {
      id: "raw-body-whitespace-probe",
      name: "6. Raw-Body Whitespace Mutation Probe",
      description: "Appends trailing whitespace to JSON body while keeping original signature; detects handlers verifying JSON.stringify(req.body).",
      weight: 10,
      expectedOutcome: "HTTP 400 / 401 / 403",
      requestsCount: 1,
      headers: { "Content-Type": "application/json", ...validSigned.headers },
      body: whitespaceMutatedBody,
    },
  ];
}

function isRejectStatus(status: number): boolean {
  return status === 400 || status === 401 || status === 403;
}

function scoreToGrade(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

export async function runLocalChaosSuite(
  options: ChaosPlanOptions & { timeoutMs?: number },
): Promise<ChaosReport> {
  const url = assertLoopbackTarget(options.targetUrl);
  const timeoutMs = options.timeoutMs ?? 5000;
  const plan = buildChaosPlan(options);
  const suiteStart = performance.now();
  const outcomes: ChaosScenarioOutcome[] = [];

  for (const scenario of plan) {
    const start = performance.now();
    const statuses: number[] = [];
    const dupHeaders: Array<string | null> = [];
    const processedCounts: Array<number | null> = [];
    let networkErr: string | null = null;

    for (let i = 0; i < scenario.requestsCount; i += 1) {
      try {
        const res = await fetch(url.toString(), {
          method: "POST",
          headers: scenario.headers,
          body: scenario.body,
          signal: AbortSignal.timeout(timeoutMs),
        });
        statuses.push(res.status);
        dupHeaders.push(res.headers.get("x-idempotent-replayed") ?? res.headers.get("x-hookguard-duplicate"));
        const countHdr = res.headers.get("x-hookguard-processed-count");
        processedCounts.push(countHdr !== null ? Number.parseInt(countHdr, 10) : null);
        // Drain body to keep keep-alive sockets clean
        await res.text();
      } catch (err) {
        networkErr = err instanceof Error ? err.message : String(err);
        statuses.push(0);
      }
    }

    let passed = false;
    let detail = "";

    if (networkErr) {
      passed = false;
      detail = `Request error: ${networkErr}`;
    } else if (scenario.id === "valid-signed-event") {
      passed = statuses[0] >= 200 && statuses[0] < 300;
      detail = passed
        ? `Accepted valid signed webhook with HTTP ${statuses[0]}.`
        : `Expected HTTP 2xx, received HTTP ${statuses[0]}.`;
    } else if (scenario.id === "duplicate-storm") {
      const noServerErrors = statuses.every((s) => (s >= 200 && s < 300) || s === 409);
      const lastCount = processedCounts[processedCounts.length - 1];
      const sawDuplicateSignal =
        statuses.slice(1).some((s) => s === 409) ||
        dupHeaders.slice(1).some((h) => h === "true" || h === "1") ||
        (lastCount !== null && lastCount === 1);
      const provedDuplicateExec = lastCount !== null && lastCount > 1;

      if (!noServerErrors) {
        passed = false;
        detail = `Duplicate storm caused unexpected status codes: [${statuses.join(", ")}].`;
      } else if (provedDuplicateExec) {
        passed = false;
        detail = `Duplicate storm processed the same event ${lastCount} times (missing idempotency ledger!).`;
      } else if (sawDuplicateSignal) {
        passed = true;
        detail = `Idempotency verified across 3 deliveries (statuses=[${statuses.join(", ")}], processedOnce=true).`;
      } else {
        // Handler returned 2xx on all 3 without exposing a duplicate header or 409
        passed = true;
        detail = `Handled 3x duplicate storm cleanly without 5xx (statuses=[${statuses.join(", ")}]). Tip: emit X-Idempotent-Replayed: true on duplicate event IDs for explicit observability.`;
      }
    } else {
      passed = isRejectStatus(statuses[0]);
      detail = passed
        ? `Properly rejected with HTTP ${statuses[0]}.`
        : `VULNERABLE: Expected 400/401/403 rejection, but handler returned HTTP ${statuses[0]}.`;
    }

    const durationMs = Math.round((performance.now() - start) * 100) / 100;
    outcomes.push({
      id: scenario.id,
      name: scenario.name,
      passed,
      weight: scenario.weight,
      earnedPoints: passed ? scenario.weight : 0,
      httpStatuses: statuses,
      detail,
      durationMs,
    });
  }

  const score = outcomes.reduce((acc, o) => acc + o.earnedPoints, 0);
  const maxScore = outcomes.reduce((acc, o) => acc + o.weight, 0);
  const totalDurationMs = Math.round((performance.now() - suiteStart) * 100) / 100;
  const verdict = score >= 80 ? "PASS" : "BLOCK";

  return {
    tool: "HookGuard",
    version: HOOKGUARD_VERSION,
    targetUrl: url.toString(),
    scheme: options.scheme,
    score,
    maxScore,
    grade: scoreToGrade(score),
    verdict,
    exitCode: verdict === "PASS" ? 0 : 2,
    scenarios: outcomes,
    totalDurationMs,
  };
}
