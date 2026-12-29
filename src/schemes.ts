import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  hexToBytes,
  hmacSha256Bytes,
  timingSafeEqualBytes,
  utf8ToBytes,
} from "./crypto/hmac.ts";
import type {
  SignWebhookInput,
  SignedWebhookResult,
  VerifyWebhookInput,
  VerifyWebhookResult,
  WebhookScheme,
} from "./types.ts";

export const SUPPORTED_SCHEMES: readonly WebhookScheme[] = [
  "stripe",
  "standard-webhooks",
  "github",
  "shopify",
  "slack",
  "linear",
  "generic",
] as const;

const DEFAULT_TOLERANCE_SEC = 300;
const DEFAULT_FUTURE_SKEW_SEC = 60;

function normalizeHeaders(headers: Record<string, string | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string") {
      out[k.toLowerCase()] = v.trim();
    }
  }
  return out;
}

function decodeStandardWebhookSecret(secret: string): Uint8Array | null {
  const trimmed = secret.trim();
  if (trimmed.startsWith("whsec_")) {
    const rawB64 = trimmed.slice("whsec_".length);
    const decoded = base64ToBytes(rawB64);
    if (decoded && decoded.length > 0) return decoded;
    return null;
  }
  return utf8ToBytes(trimmed);
}

function parseStrictInt(value: string): number | null {
  if (!/^-?\d+$/.test(value.trim())) return null;
  const num = Number.parseInt(value.trim(), 10);
  return Number.isSafeInteger(num) ? num : null;
}

function checkReplayWindow(
  timestampSec: number,
  nowSec: number,
  toleranceSec: number,
  futureSkewSec: number,
): { ok: true; ageSec: number } | { ok: false; status: "STALE_TIMESTAMP" | "FUTURE_TIMESTAMP"; ageSec: number; message: string } {
  const ageSec = nowSec - timestampSec;
  if (ageSec > toleranceSec) {
    return {
      ok: false,
      status: "STALE_TIMESTAMP",
      ageSec,
      message: `Webhook timestamp is stale by ${ageSec}s (max tolerance ${toleranceSec}s).`,
    };
  }
  if (ageSec < -futureSkewSec) {
    return {
      ok: false,
      status: "FUTURE_TIMESTAMP",
      ageSec,
      message: `Webhook timestamp is ${Math.abs(ageSec)}s in the future (max skew ${futureSkewSec}s).`,
    };
  }
  return { ok: true, ageSec };
}

function detectRawBodyMutation(
  rawBody: string,
  computeForBody: (candidateBody: string) => Uint8Array,
  candidateSigs: Uint8Array[],
): string | null {
  const candidates: Array<{ label: string; body: string }> = [];
  const trimmed = rawBody.trim();
  if (trimmed !== rawBody) {
    candidates.push({ label: "leading/trailing whitespace trimmed", body: trimmed });
  }
  if (rawBody.includes("\r\n")) {
    candidates.push({ label: "CRLF normalized to LF", body: rawBody.replaceAll("\r\n", "\n") });
  } else if (rawBody.includes("\n")) {
    candidates.push({ label: "LF normalized to CRLF", body: rawBody.replaceAll("\n", "\r\n") });
  }
  try {
    const parsed = JSON.parse(rawBody);
    const compact = JSON.stringify(parsed);
    if (compact !== rawBody) {
      candidates.push({ label: "JSON.stringify compact re-serialization", body: compact });
    }
    const pretty = JSON.stringify(parsed, null, 2);
    if (pretty !== rawBody) {
      candidates.push({ label: "JSON.stringify(obj, null, 2) pretty-print", body: pretty });
    }
  } catch {
    // Non-JSON payload; skip JSON mutation checks
  }

  for (const cand of candidates) {
    const expected = computeForBody(cand.body);
    for (const provided of candidateSigs) {
      if (timingSafeEqualBytes(expected, provided)) {
        return `Signature matches after ${cand.label}. Your handler likely parsed or mutated req.body instead of verifying raw bytes.`;
      }
    }
  }
  return null;
}

export function signWebhook(input: SignWebhookInput): SignedWebhookResult {
  const timestampSec = input.timestampSec ?? Math.floor(Date.now() / 1000);
  const webhookId = input.webhookId ?? `msg_${timestampSec}_hookguard`;
  const rawBody = input.rawBody;

  switch (input.scheme) {
    case "stripe": {
      const signedPayload = `${timestampSec}.${rawBody}`;
      const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(input.secret), utf8ToBytes(signedPayload)));
      return {
        scheme: "stripe",
        headers: {
          "Stripe-Signature": `t=${timestampSec},v1=${mac}`,
        },
        signedPayload,
        signature: mac,
        timestampSec,
      };
    }

    case "standard-webhooks": {
      const keyBytes = decodeStandardWebhookSecret(input.secret);
      if (!keyBytes) {
        throw new Error("Invalid Standard Webhooks secret: whsec_ suffix must be valid base64.");
      }
      const signedPayload = `${webhookId}.${timestampSec}.${rawBody}`;
      const mac = bytesToBase64(hmacSha256Bytes(keyBytes, utf8ToBytes(signedPayload)));
      return {
        scheme: "standard-webhooks",
        headers: {
          "webhook-id": webhookId,
          "webhook-timestamp": String(timestampSec),
          "webhook-signature": `v1,${mac}`,
        },
        signedPayload,
        signature: `v1,${mac}`,
        timestampSec,
        webhookId,
      };
    }

    case "github": {
      const signedPayload = rawBody;
      const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(input.secret), utf8ToBytes(signedPayload)));
      return {
        scheme: "github",
        headers: {
          "X-Hub-Signature-256": `sha256=${mac}`,
        },
        signedPayload,
        signature: `sha256=${mac}`,
        timestampSec,
      };
    }

    case "shopify": {
      const signedPayload = rawBody;
      const mac = bytesToBase64(hmacSha256Bytes(utf8ToBytes(input.secret), utf8ToBytes(signedPayload)));
      return {
        scheme: "shopify",
        headers: {
          "X-Shopify-Hmac-Sha256": mac,
        },
        signedPayload,
        signature: mac,
        timestampSec,
      };
    }

    case "slack": {
      const signedPayload = `v0:${timestampSec}:${rawBody}`;
      const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(input.secret), utf8ToBytes(signedPayload)));
      return {
        scheme: "slack",
        headers: {
          "X-Slack-Request-Timestamp": String(timestampSec),
          "X-Slack-Signature": `v0=${mac}`,
        },
        signedPayload,
        signature: `v0=${mac}`,
        timestampSec,
      };
    }

    case "linear": {
      const signedPayload = rawBody;
      const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(input.secret), utf8ToBytes(signedPayload)));
      return {
        scheme: "linear",
        headers: {
          "Linear-Signature": mac,
          "Linear-Delivery": webhookId,
          "X-Webhook-Timestamp": String(timestampSec),
        },
        signedPayload,
        signature: mac,
        timestampSec,
        webhookId,
      };
    }

    case "generic": {
      const headerName = input.genericHeader ?? "X-Webhook-Signature";
      const encoding = input.genericEncoding ?? "hex";
      const signedPayload = rawBody;
      const macBytes = hmacSha256Bytes(utf8ToBytes(input.secret), utf8ToBytes(signedPayload));
      const mac = encoding === "base64" ? bytesToBase64(macBytes) : bytesToHex(macBytes);
      const headers: Record<string, string> = {
        [headerName]: mac,
      };
      if (input.genericTimestampHeader) {
        headers[input.genericTimestampHeader] = String(timestampSec);
      }
      return {
        scheme: "generic",
        headers,
        signedPayload,
        signature: mac,
        timestampSec,
      };
    }
  }
}

export function verifyWebhook(input: VerifyWebhookInput): VerifyWebhookResult {
  const headers = normalizeHeaders(input.headers);
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const toleranceSec = input.toleranceSec ?? DEFAULT_TOLERANCE_SEC;
  const futureSkewSec = input.futureSkewSec ?? DEFAULT_FUTURE_SKEW_SEC;

  switch (input.scheme) {
    case "stripe": {
      const sigHeader = headers["stripe-signature"];
      if (!sigHeader) {
        return {
          valid: false,
          status: "MISSING_HEADER",
          scheme: "stripe",
          message: "Missing required Stripe-Signature header.",
        };
      }
      const parts = sigHeader.split(",").map((p) => p.trim()).filter(Boolean);
      let timestampStr: string | undefined;
      const v1Sigs: string[] = [];
      for (const part of parts) {
        const eqIdx = part.indexOf("=");
        if (eqIdx <= 0) continue;
        const k = part.slice(0, eqIdx).trim();
        const v = part.slice(eqIdx + 1).trim();
        if (k === "t") timestampStr = v;
        if (k === "v1" && v.length > 0) v1Sigs.push(v);
      }
      if (!timestampStr || v1Sigs.length === 0) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "stripe",
          message: "Stripe-Signature header must include both t=<unix> and v1=<hex>.",
        };
      }
      const ts = parseStrictInt(timestampStr);
      if (ts === null) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "stripe",
          message: "Stripe-Signature t= timestamp is not a valid integer.",
        };
      }
      const replay = checkReplayWindow(ts, nowSec, toleranceSec, futureSkewSec);
      if (!replay.ok) {
        return {
          valid: false,
          status: replay.status,
          scheme: "stripe",
          timestampSec: ts,
          ageSec: replay.ageSec,
          message: replay.message,
        };
      }
      const parsedSigs: Uint8Array[] = [];
      for (const s of v1Sigs) {
        const b = hexToBytes(s);
        if (b && b.length === 32) parsedSigs.push(b);
      }
      if (parsedSigs.length === 0) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "stripe",
          timestampSec: ts,
          ageSec: replay.ageSec,
          message: "Stripe-Signature v1 value is not valid 64-char hex.",
        };
      }
      const keyBytes = utf8ToBytes(input.secret);
      const compute = (body: string) => hmacSha256Bytes(keyBytes, utf8ToBytes(`${ts}.${body}`));
      const expected = compute(input.rawBody);
      for (const cand of parsedSigs) {
        if (timingSafeEqualBytes(expected, cand)) {
          return {
            valid: true,
            status: "VERIFIED",
            scheme: "stripe",
            timestampSec: ts,
            ageSec: replay.ageSec,
            expectedSignature: bytesToHex(expected),
            providedSignatures: v1Sigs,
            message: `Stripe signature verified (age ${replay.ageSec}s <= ${toleranceSec}s).`,
          };
        }
      }
      const mutationHint = detectRawBodyMutation(input.rawBody, compute, parsedSigs);
      return {
        valid: false,
        status: mutationHint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH",
        scheme: "stripe",
        timestampSec: ts,
        ageSec: replay.ageSec,
        expectedSignature: bytesToHex(expected),
        providedSignatures: v1Sigs,
        hint: mutationHint ?? undefined,
        message: mutationHint ?? "Stripe HMAC-SHA256 digest mismatch.",
      };
    }

    case "standard-webhooks": {
      const msgId = headers["webhook-id"];
      const tsHeader = headers["webhook-timestamp"];
      const sigHeader = headers["webhook-signature"];
      if (!msgId || !tsHeader || !sigHeader) {
        const missing = [
          !msgId ? "webhook-id" : null,
          !tsHeader ? "webhook-timestamp" : null,
          !sigHeader ? "webhook-signature" : null,
        ].filter(Boolean);
        return {
          valid: false,
          status: "MISSING_HEADER",
          scheme: "standard-webhooks",
          message: `Missing required Standard Webhooks header(s): ${missing.join(", ")}.`,
        };
      }
      const ts = parseStrictInt(tsHeader);
      if (ts === null) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "standard-webhooks",
          message: "webhook-timestamp header is not a valid Unix epoch integer.",
        };
      }
      const replay = checkReplayWindow(ts, nowSec, toleranceSec, futureSkewSec);
      if (!replay.ok) {
        return {
          valid: false,
          status: replay.status,
          scheme: "standard-webhooks",
          timestampSec: ts,
          ageSec: replay.ageSec,
          message: replay.message,
        };
      }
      const keyBytes = decodeStandardWebhookSecret(input.secret);
      if (!keyBytes) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "standard-webhooks",
          timestampSec: ts,
          ageSec: replay.ageSec,
          message: "Secret with whsec_ prefix has invalid base64 encoding.",
        };
      }
      const tokens = sigHeader.split(/\s+/).filter(Boolean);
      const parsedSigs: Uint8Array[] = [];
      const providedSigs: string[] = [];
      for (const tok of tokens) {
        const commaIdx = tok.indexOf(",");
        if (commaIdx <= 0) continue;
        const version = tok.slice(0, commaIdx);
        const b64 = tok.slice(commaIdx + 1);
        if (version !== "v1") continue;
        const decoded = base64ToBytes(b64);
        if (decoded && decoded.length === 32) {
          parsedSigs.push(decoded);
          providedSigs.push(tok);
        }
      }
      if (parsedSigs.length === 0) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "standard-webhooks",
          timestampSec: ts,
          ageSec: replay.ageSec,
          message: "webhook-signature must contain at least one valid v1,<base64> 32-byte digest.",
        };
      }
      const compute = (body: string) => hmacSha256Bytes(keyBytes, utf8ToBytes(`${msgId}.${ts}.${body}`));
      const expected = compute(input.rawBody);
      for (const cand of parsedSigs) {
        if (timingSafeEqualBytes(expected, cand)) {
          return {
            valid: true,
            status: "VERIFIED",
            scheme: "standard-webhooks",
            timestampSec: ts,
            ageSec: replay.ageSec,
            expectedSignature: `v1,${bytesToBase64(expected)}`,
            providedSignatures: providedSigs,
            message: `Standard Webhooks signature verified (id=${msgId}, age ${replay.ageSec}s).`,
          };
        }
      }
      const mutationHint = detectRawBodyMutation(input.rawBody, compute, parsedSigs);
      return {
        valid: false,
        status: mutationHint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH",
        scheme: "standard-webhooks",
        timestampSec: ts,
        ageSec: replay.ageSec,
        expectedSignature: `v1,${bytesToBase64(expected)}`,
        providedSignatures: providedSigs,
        hint: mutationHint ?? undefined,
        message: mutationHint ?? "Standard Webhooks HMAC-SHA256 digest mismatch.",
      };
    }

    case "github": {
      const sigHeader = headers["x-hub-signature-256"];
      if (!sigHeader) {
        return {
          valid: false,
          status: "MISSING_HEADER",
          scheme: "github",
          message: "Missing required X-Hub-Signature-256 header.",
        };
      }
      if (!sigHeader.startsWith("sha256=")) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "github",
          message: "X-Hub-Signature-256 must start with sha256= prefix.",
        };
      }
      const hexPart = sigHeader.slice("sha256=".length);
      const sigBytes = hexToBytes(hexPart);
      if (!sigBytes || sigBytes.length !== 32) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "github",
          message: "X-Hub-Signature-256 digest must be 64-char hex.",
        };
      }
      const keyBytes = utf8ToBytes(input.secret);
      const compute = (body: string) => hmacSha256Bytes(keyBytes, utf8ToBytes(body));
      const expected = compute(input.rawBody);
      if (timingSafeEqualBytes(expected, sigBytes)) {
        return {
          valid: true,
          status: "VERIFIED",
          scheme: "github",
          expectedSignature: `sha256=${bytesToHex(expected)}`,
          providedSignatures: [sigHeader],
          message: "GitHub X-Hub-Signature-256 verified.",
        };
      }
      const mutationHint = detectRawBodyMutation(input.rawBody, compute, [sigBytes]);
      return {
        valid: false,
        status: mutationHint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH",
        scheme: "github",
        expectedSignature: `sha256=${bytesToHex(expected)}`,
        providedSignatures: [sigHeader],
        hint: mutationHint ?? undefined,
        message: mutationHint ?? "GitHub HMAC-SHA256 digest mismatch.",
      };
    }

    case "shopify": {
      const sigHeader = headers["x-shopify-hmac-sha256"];
      if (!sigHeader) {
        return {
          valid: false,
          status: "MISSING_HEADER",
          scheme: "shopify",
          message: "Missing required X-Shopify-Hmac-Sha256 header.",
        };
      }
      const sigBytes = base64ToBytes(sigHeader);
      if (!sigBytes || sigBytes.length !== 32) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "shopify",
          message: "X-Shopify-Hmac-Sha256 must be valid base64 encoding of 32 bytes.",
        };
      }
      const keyBytes = utf8ToBytes(input.secret);
      const compute = (body: string) => hmacSha256Bytes(keyBytes, utf8ToBytes(body));
      const expected = compute(input.rawBody);
      if (timingSafeEqualBytes(expected, sigBytes)) {
        return {
          valid: true,
          status: "VERIFIED",
          scheme: "shopify",
          expectedSignature: bytesToBase64(expected),
          providedSignatures: [sigHeader],
          message: "Shopify X-Shopify-Hmac-Sha256 verified.",
        };
      }
      const mutationHint = detectRawBodyMutation(input.rawBody, compute, [sigBytes]);
      return {
        valid: false,
        status: mutationHint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH",
        scheme: "shopify",
        expectedSignature: bytesToBase64(expected),
        providedSignatures: [sigHeader],
        hint: mutationHint ?? undefined,
        message: mutationHint ?? "Shopify HMAC-SHA256 digest mismatch.",
      };
    }

    case "slack": {
      const tsHeader = headers["x-slack-request-timestamp"];
      const sigHeader = headers["x-slack-signature"];
      if (!tsHeader || !sigHeader) {
        const missing = [
          !tsHeader ? "X-Slack-Request-Timestamp" : null,
          !sigHeader ? "X-Slack-Signature" : null,
        ].filter(Boolean);
        return {
          valid: false,
          status: "MISSING_HEADER",
          scheme: "slack",
          message: `Missing required Slack header(s): ${missing.join(", ")}.`,
        };
      }
      const ts = parseStrictInt(tsHeader);
      if (ts === null) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "slack",
          message: "X-Slack-Request-Timestamp is not a valid Unix epoch integer.",
        };
      }
      const replay = checkReplayWindow(ts, nowSec, toleranceSec, futureSkewSec);
      if (!replay.ok) {
        return {
          valid: false,
          status: replay.status,
          scheme: "slack",
          timestampSec: ts,
          ageSec: replay.ageSec,
          message: replay.message,
        };
      }
      if (!sigHeader.startsWith("v0=")) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "slack",
          timestampSec: ts,
          ageSec: replay.ageSec,
          message: "X-Slack-Signature must start with v0= prefix.",
        };
      }
      const sigBytes = hexToBytes(sigHeader.slice("v0=".length));
      if (!sigBytes || sigBytes.length !== 32) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "slack",
          timestampSec: ts,
          ageSec: replay.ageSec,
          message: "X-Slack-Signature digest must be 64-char hex.",
        };
      }
      const keyBytes = utf8ToBytes(input.secret);
      const compute = (body: string) => hmacSha256Bytes(keyBytes, utf8ToBytes(`v0:${ts}:${body}`));
      const expected = compute(input.rawBody);
      if (timingSafeEqualBytes(expected, sigBytes)) {
        return {
          valid: true,
          status: "VERIFIED",
          scheme: "slack",
          timestampSec: ts,
          ageSec: replay.ageSec,
          expectedSignature: `v0=${bytesToHex(expected)}`,
          providedSignatures: [sigHeader],
          message: `Slack v0 signature verified (age ${replay.ageSec}s <= ${toleranceSec}s).`,
        };
      }
      const mutationHint = detectRawBodyMutation(input.rawBody, compute, [sigBytes]);
      return {
        valid: false,
        status: mutationHint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH",
        scheme: "slack",
        timestampSec: ts,
        ageSec: replay.ageSec,
        expectedSignature: `v0=${bytesToHex(expected)}`,
        providedSignatures: [sigHeader],
        hint: mutationHint ?? undefined,
        message: mutationHint ?? "Slack HMAC-SHA256 digest mismatch.",
      };
    }

    case "linear": {
      const sigHeader = headers["linear-signature"];
      if (!sigHeader) {
        return {
          valid: false,
          status: "MISSING_HEADER",
          scheme: "linear",
          message: "Missing required Linear-Signature header.",
        };
      }
      const sigBytes = hexToBytes(sigHeader);
      if (!sigBytes || sigBytes.length !== 32) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "linear",
          message: "Linear-Signature must be 64-char hex.",
        };
      }
      // Linear sends webhookTimestamp (ms) inside JSON payload or optional header
      let tsSec: number | undefined;
      let ageSec: number | undefined;
      const headerTs = headers["x-webhook-timestamp"];
      if (headerTs) {
        const parsedTs = parseStrictInt(headerTs);
        if (parsedTs === null) {
          return {
            valid: false,
            status: "MALFORMED_SIGNATURE",
            scheme: "linear",
            message: "X-Webhook-Timestamp is not a valid integer.",
          };
        }
        tsSec = parsedTs > 1_000_000_000_000 ? Math.floor(parsedTs / 1000) : parsedTs;
      } else {
        try {
          const parsedBody = JSON.parse(input.rawBody) as { webhookTimestamp?: unknown };
          if (typeof parsedBody?.webhookTimestamp === "number" && Number.isFinite(parsedBody.webhookTimestamp)) {
            tsSec = parsedBody.webhookTimestamp > 1_000_000_000_000
              ? Math.floor(parsedBody.webhookTimestamp / 1000)
              : Math.floor(parsedBody.webhookTimestamp);
          }
        } catch {
          // Ignore non-JSON bodies
        }
      }
      if (tsSec !== undefined) {
        const replay = checkReplayWindow(tsSec, nowSec, toleranceSec, futureSkewSec);
        if (!replay.ok) {
          return {
            valid: false,
            status: replay.status,
            scheme: "linear",
            timestampSec: tsSec,
            ageSec: replay.ageSec,
            message: replay.message,
          };
        }
        ageSec = replay.ageSec;
      }
      const keyBytes = utf8ToBytes(input.secret);
      const compute = (body: string) => hmacSha256Bytes(keyBytes, utf8ToBytes(body));
      const expected = compute(input.rawBody);
      if (timingSafeEqualBytes(expected, sigBytes)) {
        return {
          valid: true,
          status: "VERIFIED",
          scheme: "linear",
          timestampSec: tsSec,
          ageSec,
          expectedSignature: bytesToHex(expected),
          providedSignatures: [sigHeader],
          message: tsSec !== undefined
            ? `Linear signature verified (age ${ageSec}s <= ${toleranceSec}s).`
            : "Linear signature verified.",
        };
      }
      const mutationHint = detectRawBodyMutation(input.rawBody, compute, [sigBytes]);
      return {
        valid: false,
        status: mutationHint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH",
        scheme: "linear",
        timestampSec: tsSec,
        ageSec,
        expectedSignature: bytesToHex(expected),
        providedSignatures: [sigHeader],
        hint: mutationHint ?? undefined,
        message: mutationHint ?? "Linear HMAC-SHA256 digest mismatch.",
      };
    }

    case "generic": {
      const headerName = (input.genericHeader ?? "X-Webhook-Signature").toLowerCase();
      const encoding = input.genericEncoding ?? "hex";
      const sigHeader = headers[headerName];
      if (!sigHeader) {
        return {
          valid: false,
          status: "MISSING_HEADER",
          scheme: "generic",
          message: `Missing required ${input.genericHeader ?? "X-Webhook-Signature"} header.`,
        };
      }
      let tsSec: number | undefined;
      let ageSec: number | undefined;
      if (input.genericTimestampHeader) {
        const tsVal = headers[input.genericTimestampHeader.toLowerCase()];
        if (!tsVal) {
          return {
            valid: false,
            status: "MISSING_HEADER",
            scheme: "generic",
            message: `Missing required timestamp header ${input.genericTimestampHeader}.`,
          };
        }
        const parsedTs = parseStrictInt(tsVal);
        if (parsedTs === null) {
          return {
            valid: false,
            status: "MALFORMED_SIGNATURE",
            scheme: "generic",
            message: `Timestamp header ${input.genericTimestampHeader} is not a valid integer.`,
          };
        }
        const replay = checkReplayWindow(parsedTs, nowSec, toleranceSec, futureSkewSec);
        if (!replay.ok) {
          return {
            valid: false,
            status: replay.status,
            scheme: "generic",
            timestampSec: parsedTs,
            ageSec: replay.ageSec,
            message: replay.message,
          };
        }
        tsSec = parsedTs;
        ageSec = replay.ageSec;
      }

      const rawSig = sigHeader.startsWith("sha256=") ? sigHeader.slice("sha256=".length) : sigHeader;
      const sigBytes = encoding === "base64" ? base64ToBytes(rawSig) : hexToBytes(rawSig);
      if (!sigBytes || sigBytes.length !== 32) {
        return {
          valid: false,
          status: "MALFORMED_SIGNATURE",
          scheme: "generic",
          timestampSec: tsSec,
          ageSec,
          message: `Generic signature must be a valid 32-byte ${encoding} HMAC-SHA256 digest.`,
        };
      }
      const keyBytes = utf8ToBytes(input.secret);
      const compute = (body: string) => hmacSha256Bytes(keyBytes, utf8ToBytes(body));
      const expected = compute(input.rawBody);
      const expectedStr = encoding === "base64" ? bytesToBase64(expected) : bytesToHex(expected);
      if (timingSafeEqualBytes(expected, sigBytes)) {
        return {
          valid: true,
          status: "VERIFIED",
          scheme: "generic",
          timestampSec: tsSec,
          ageSec,
          expectedSignature: expectedStr,
          providedSignatures: [sigHeader],
          message: `Generic HMAC-SHA256 (${encoding}) signature verified.`,
        };
      }
      const mutationHint = detectRawBodyMutation(input.rawBody, compute, [sigBytes]);
      return {
        valid: false,
        status: mutationHint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH",
        scheme: "generic",
        timestampSec: tsSec,
        ageSec,
        expectedSignature: expectedStr,
        providedSignatures: [sigHeader],
        hint: mutationHint ?? undefined,
        message: mutationHint ?? "Generic HMAC-SHA256 digest mismatch.",
      };
    }
  }
}
