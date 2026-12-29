"use strict";
/* HookGuard v1.0.0 — 100% Offline Pure-JS Browser Workbench (Strict CSP, 0 raw HTML sinks) */
(function () {
  // === 1. Pure-JS SHA-256 + HMAC-SHA256 + Constant-Time Compare ===
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const SHA256_IV = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const HEX_CHARS = "0123456789abcdef";

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function utf8ToBytes(str) {
    return new TextEncoder().encode(str);
  }

  function bytesToHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) {
      out += HEX_CHARS[bytes[i] >>> 4] + HEX_CHARS[bytes[i] & 0x0f];
    }
    return out;
  }

  function hexNibble(code) {
    if (code >= 48 && code <= 57) return code - 48;
    if (code >= 65 && code <= 70) return code - 55;
    if (code >= 97 && code <= 102) return code - 87;
    return -1;
  }

  function hexToBytes(hex) {
    const clean = hex.trim();
    if (!clean || (clean.length & 1) !== 0) return null;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      const hi = hexNibble(clean.charCodeAt(i * 2));
      const lo = hexNibble(clean.charCodeAt(i * 2 + 1));
      if (hi < 0 || lo < 0) return null;
      out[i] = (hi << 4) | lo;
    }
    return out;
  }

  function bytesToBase64(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const b0 = bytes[i];
      const has1 = i + 1 < bytes.length;
      const has2 = i + 2 < bytes.length;
      const b1 = has1 ? bytes[i + 1] : 0;
      const b2 = has2 ? bytes[i + 2] : 0;
      const triple = (b0 << 16) | (b1 << 8) | b2;
      out += B64_CHARS[(triple >>> 18) & 0x3f];
      out += B64_CHARS[(triple >>> 12) & 0x3f];
      out += has1 ? B64_CHARS[(triple >>> 6) & 0x3f] : "=";
      out += has2 ? B64_CHARS[triple & 0x3f] : "=";
    }
    return out;
  }

  function b64Val(code) {
    if (code >= 65 && code <= 90) return code - 65;
    if (code >= 97 && code <= 122) return code - 71;
    if (code >= 48 && code <= 57) return code + 4;
    if (code === 43) return 62;
    if (code === 47) return 63;
    return -1;
  }

  function base64ToBytes(b64) {
    const clean = b64.trim();
    if (!clean || clean.length % 4 !== 0) return null;
    let pad = 0;
    if (clean.endsWith("==")) pad = 2;
    else if (clean.endsWith("=")) pad = 1;
    const len = (clean.length / 4) * 3 - pad;
    if (len < 0) return null;
    const out = new Uint8Array(len);
    let idx = 0;
    for (let i = 0; i < clean.length; i += 4) {
      const c0 = b64Val(clean.charCodeAt(i));
      const c1 = b64Val(clean.charCodeAt(i + 1));
      const isLast = i + 4 === clean.length;
      const ch2 = clean.charCodeAt(i + 2);
      const ch3 = clean.charCodeAt(i + 3);
      const c2 = isLast && ch2 === 61 ? 0 : b64Val(ch2);
      const c3 = isLast && ch3 === 61 ? 0 : b64Val(ch3);
      if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) return null;
      const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
      if (idx < len) out[idx++] = (triple >>> 16) & 0xff;
      if (idx < len) out[idx++] = (triple >>> 8) & 0xff;
      if (idx < len) out[idx++] = triple & 0xff;
    }
    return out;
  }

  function sha256Bytes(data) {
    const bitLenHi = Math.floor((data.length * 8) / 0x100000000);
    const bitLenLo = (data.length * 8) >>> 0;
    const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(data, 0);
    padded[data.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = SHA256_IV[0], h1 = SHA256_IV[1], h2 = SHA256_IV[2], h3 = SHA256_IV[3];
    let h4 = SHA256_IV[4], h5 = SHA256_IV[5], h6 = SHA256_IV[6], h7 = SHA256_IV[7];
    const w = new Uint32Array(64);

    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i += 1) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i += 1) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    ov.setUint32(0, h0, false); ov.setUint32(4, h1, false); ov.setUint32(8, h2, false); ov.setUint32(12, h3, false);
    ov.setUint32(16, h4, false); ov.setUint32(20, h5, false); ov.setUint32(24, h6, false); ov.setUint32(28, h7, false);
    return out;
  }

  function hmacSha256Bytes(key, msg) {
    let k = key.length > 64 ? sha256Bytes(key) : key;
    const oPad = new Uint8Array(64);
    const iPad = new Uint8Array(64);
    for (let i = 0; i < 64; i += 1) {
      const kb = i < k.length ? k[i] : 0;
      oPad[i] = kb ^ 0x5c;
      iPad[i] = kb ^ 0x36;
    }
    const inner = new Uint8Array(64 + msg.length);
    inner.set(iPad, 0);
    inner.set(msg, 64);
    const innerHash = sha256Bytes(inner);
    const outer = new Uint8Array(96);
    outer.set(oPad, 0);
    outer.set(innerHash, 64);
    return sha256Bytes(outer);
  }

  function timingSafeEqualBytes(a, b) {
    const maxLen = Math.max(a.length, b.length);
    let diff = a.length ^ b.length;
    for (let i = 0; i < maxLen; i += 1) {
      diff |= (i < a.length ? a[i] : 0) ^ (i < b.length ? b[i] : 0);
    }
    return diff === 0;
  }

  function decodeStdSecret(secret) {
    const s = secret.trim();
    if (s.startsWith("whsec_")) {
      return base64ToBytes(s.slice(6));
    }
    return utf8ToBytes(s);
  }

  // === 2. 7-Scheme Signer & Verifier ===
  function signWebhook(scheme, secret, rawBody, tsSec) {
    const ts = tsSec || Math.floor(Date.now() / 1000);
    const id = "msg_hg_" + ts;
    if (scheme === "stripe") {
      const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(secret), utf8ToBytes(ts + "." + rawBody)));
      return { headers: { "Stripe-Signature": "t=" + ts + ",v1=" + mac }, timestampSec: ts };
    }
    if (scheme === "standard-webhooks") {
      const key = decodeStdSecret(secret) || utf8ToBytes(secret);
      const mac = bytesToBase64(hmacSha256Bytes(key, utf8ToBytes(id + "." + ts + "." + rawBody)));
      return {
        headers: { "webhook-id": id, "webhook-timestamp": String(ts), "webhook-signature": "v1," + mac },
        timestampSec: ts,
      };
    }
    if (scheme === "github") {
      const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(secret), utf8ToBytes(rawBody)));
      return { headers: { "X-Hub-Signature-256": "sha256=" + mac }, timestampSec: ts };
    }
    if (scheme === "shopify") {
      const mac = bytesToBase64(hmacSha256Bytes(utf8ToBytes(secret), utf8ToBytes(rawBody)));
      return { headers: { "X-Shopify-Hmac-Sha256": mac }, timestampSec: ts };
    }
    if (scheme === "slack") {
      const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(secret), utf8ToBytes("v0:" + ts + ":" + rawBody)));
      return {
        headers: { "X-Slack-Request-Timestamp": String(ts), "X-Slack-Signature": "v0=" + mac },
        timestampSec: ts,
      };
    }
    if (scheme === "linear") {
      const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(secret), utf8ToBytes(rawBody)));
      return { headers: { "Linear-Signature": mac, "X-Webhook-Timestamp": String(ts) }, timestampSec: ts };
    }
    const mac = bytesToHex(hmacSha256Bytes(utf8ToBytes(secret), utf8ToBytes(rawBody)));
    return { headers: { "X-Webhook-Signature": mac }, timestampSec: ts };
  }

  function detectMutationHint(rawBody, computeFn, providedList) {
    const cands = [];
    if (rawBody.trim() !== rawBody) cands.push({ label: "whitespace trimmed", body: rawBody.trim() });
    try {
      const obj = JSON.parse(rawBody);
      const compact = JSON.stringify(obj);
      if (compact !== rawBody) cands.push({ label: "JSON.stringify compact re-serialization", body: compact });
      const pretty = JSON.stringify(obj, null, 2);
      if (pretty !== rawBody) cands.push({ label: "JSON.stringify pretty-print", body: pretty });
    } catch (_e) { /* non-JSON */ }
    for (let i = 0; i < cands.length; i += 1) {
      const exp = computeFn(cands[i].body);
      for (let j = 0; j < providedList.length; j += 1) {
        if (timingSafeEqualBytes(exp, providedList[j])) {
          return "Signature matches after " + cands[i].label + ". Verify untouched raw request bytes instead of parsed JSON.";
        }
      }
    }
    return null;
  }

  function verifyWebhook(scheme, secret, rawBody, headersObj, toleranceSec) {
    const headers = {};
    Object.keys(headersObj || {}).forEach(function (k) {
      if (typeof headersObj[k] === "string") headers[k.toLowerCase()] = headersObj[k].trim();
    });
    const nowSec = Math.floor(Date.now() / 1000);
    const tol = Number(toleranceSec) || 300;

    function checkTs(ts) {
      const age = nowSec - ts;
      if (age > tol) return { ok: false, status: "STALE_TIMESTAMP", ageSec: age, message: "Timestamp stale by " + age + "s (tolerance " + tol + "s)." };
      if (age < -60) return { ok: false, status: "FUTURE_TIMESTAMP", ageSec: age, message: "Timestamp is " + Math.abs(age) + "s in the future." };
      return { ok: true, ageSec: age };
    }

    if (scheme === "stripe") {
      const hdr = headers["stripe-signature"];
      if (!hdr) return { valid: false, status: "MISSING_HEADER", message: "Missing Stripe-Signature header." };
      let tsStr = null;
      const sigs = [];
      hdr.split(",").forEach(function (part) {
        const idx = part.indexOf("=");
        if (idx > 0) {
          const k = part.slice(0, idx).trim();
          const v = part.slice(idx + 1).trim();
          if (k === "t") tsStr = v;
          if (k === "v1") sigs.push(v);
        }
      });
      if (!tsStr || !sigs.length || !/^-?\d+$/.test(tsStr)) {
        return { valid: false, status: "MALFORMED_SIGNATURE", message: "Stripe-Signature must contain t=<unix> and v1=<hex>." };
      }
      const ts = parseInt(tsStr, 10);
      const r = checkTs(ts);
      if (!r.ok) return { valid: false, status: r.status, ageSec: r.ageSec, message: r.message };
      const parsed = sigs.map(hexToBytes).filter(function (b) { return b && b.length === 32; });
      if (!parsed.length) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Invalid 64-char hex in v1." };
      const key = utf8ToBytes(secret);
      const compute = function (b) { return hmacSha256Bytes(key, utf8ToBytes(ts + "." + b)); };
      const exp = compute(rawBody);
      for (let i = 0; i < parsed.length; i += 1) {
        if (timingSafeEqualBytes(exp, parsed[i])) {
          return { valid: true, status: "VERIFIED", ageSec: r.ageSec, expectedSignature: bytesToHex(exp), message: "Stripe signature verified." };
        }
      }
      const hint = detectMutationHint(rawBody, compute, parsed);
      return { valid: false, status: hint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH", ageSec: r.ageSec, expectedSignature: bytesToHex(exp), message: hint || "Stripe HMAC-SHA256 mismatch." };
    }

    if (scheme === "standard-webhooks") {
      const id = headers["webhook-id"];
      const tsStr = headers["webhook-timestamp"];
      const sigHdr = headers["webhook-signature"];
      if (!id || !tsStr || !sigHdr) return { valid: false, status: "MISSING_HEADER", message: "Missing webhook-id, webhook-timestamp, or webhook-signature." };
      if (!/^-?\d+$/.test(tsStr)) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Invalid webhook-timestamp." };
      const ts = parseInt(tsStr, 10);
      const r = checkTs(ts);
      if (!r.ok) return { valid: false, status: r.status, ageSec: r.ageSec, message: r.message };
      const key = decodeStdSecret(secret);
      if (!key) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Invalid whsec_ base64 secret." };
      const parsed = sigHdr.split(/\s+/).map(function (tok) {
        if (!tok.startsWith("v1,")) return null;
        return base64ToBytes(tok.slice(3));
      }).filter(function (b) { return b && b.length === 32; });
      if (!parsed.length) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Expected v1,<base64> signature." };
      const compute = function (b) { return hmacSha256Bytes(key, utf8ToBytes(id + "." + ts + "." + b)); };
      const exp = compute(rawBody);
      for (let i = 0; i < parsed.length; i += 1) {
        if (timingSafeEqualBytes(exp, parsed[i])) {
          return { valid: true, status: "VERIFIED", ageSec: r.ageSec, expectedSignature: "v1," + bytesToBase64(exp), message: "Standard Webhooks signature verified." };
        }
      }
      const hint = detectMutationHint(rawBody, compute, parsed);
      return { valid: false, status: hint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH", ageSec: r.ageSec, expectedSignature: "v1," + bytesToBase64(exp), message: hint || "Standard Webhooks HMAC mismatch." };
    }

    if (scheme === "github") {
      const hdr = headers["x-hub-signature-256"];
      if (!hdr) return { valid: false, status: "MISSING_HEADER", message: "Missing X-Hub-Signature-256." };
      if (!hdr.startsWith("sha256=")) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Expected sha256= prefix." };
      const sigBytes = hexToBytes(hdr.slice(7));
      if (!sigBytes || sigBytes.length !== 32) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Invalid 64-char hex." };
      const key = utf8ToBytes(secret);
      const compute = function (b) { return hmacSha256Bytes(key, utf8ToBytes(b)); };
      const exp = compute(rawBody);
      if (timingSafeEqualBytes(exp, sigBytes)) return { valid: true, status: "VERIFIED", expectedSignature: "sha256=" + bytesToHex(exp), message: "GitHub signature verified." };
      const hint = detectMutationHint(rawBody, compute, [sigBytes]);
      return { valid: false, status: hint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH", expectedSignature: "sha256=" + bytesToHex(exp), message: hint || "GitHub HMAC mismatch." };
    }

    if (scheme === "shopify") {
      const hdr = headers["x-shopify-hmac-sha256"];
      if (!hdr) return { valid: false, status: "MISSING_HEADER", message: "Missing X-Shopify-Hmac-Sha256." };
      const sigBytes = base64ToBytes(hdr);
      if (!sigBytes || sigBytes.length !== 32) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Invalid base64 HMAC." };
      const key = utf8ToBytes(secret);
      const compute = function (b) { return hmacSha256Bytes(key, utf8ToBytes(b)); };
      const exp = compute(rawBody);
      if (timingSafeEqualBytes(exp, sigBytes)) return { valid: true, status: "VERIFIED", expectedSignature: bytesToBase64(exp), message: "Shopify signature verified." };
      const hint = detectMutationHint(rawBody, compute, [sigBytes]);
      return { valid: false, status: hint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH", expectedSignature: bytesToBase64(exp), message: hint || "Shopify HMAC mismatch." };
    }

    if (scheme === "slack") {
      const tsStr = headers["x-slack-request-timestamp"];
      const hdr = headers["x-slack-signature"];
      if (!tsStr || !hdr) return { valid: false, status: "MISSING_HEADER", message: "Missing Slack timestamp or signature header." };
      if (!/^-?\d+$/.test(tsStr) || !hdr.startsWith("v0=")) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Malformed Slack signature or timestamp." };
      const ts = parseInt(tsStr, 10);
      const r = checkTs(ts);
      if (!r.ok) return { valid: false, status: r.status, ageSec: r.ageSec, message: r.message };
      const sigBytes = hexToBytes(hdr.slice(3));
      if (!sigBytes || sigBytes.length !== 32) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Invalid Slack hex digest." };
      const key = utf8ToBytes(secret);
      const compute = function (b) { return hmacSha256Bytes(key, utf8ToBytes("v0:" + ts + ":" + b)); };
      const exp = compute(rawBody);
      if (timingSafeEqualBytes(exp, sigBytes)) return { valid: true, status: "VERIFIED", ageSec: r.ageSec, expectedSignature: "v0=" + bytesToHex(exp), message: "Slack v0 signature verified." };
      const hint = detectMutationHint(rawBody, compute, [sigBytes]);
      return { valid: false, status: hint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH", ageSec: r.ageSec, expectedSignature: "v0=" + bytesToHex(exp), message: hint || "Slack HMAC mismatch." };
    }

    if (scheme === "linear") {
      const hdr = headers["linear-signature"];
      if (!hdr) return { valid: false, status: "MISSING_HEADER", message: "Missing Linear-Signature header." };
      const sigBytes = hexToBytes(hdr);
      if (!sigBytes || sigBytes.length !== 32) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Linear-Signature must be 64-char hex." };
      let ageSec;
      if (headers["x-webhook-timestamp"] && /^-?\d+$/.test(headers["x-webhook-timestamp"])) {
        const r = checkTs(parseInt(headers["x-webhook-timestamp"], 10));
        if (!r.ok) return { valid: false, status: r.status, ageSec: r.ageSec, message: r.message };
        ageSec = r.ageSec;
      }
      const key = utf8ToBytes(secret);
      const compute = function (b) { return hmacSha256Bytes(key, utf8ToBytes(b)); };
      const exp = compute(rawBody);
      if (timingSafeEqualBytes(exp, sigBytes)) return { valid: true, status: "VERIFIED", ageSec: ageSec, expectedSignature: bytesToHex(exp), message: "Linear signature verified." };
      const hint = detectMutationHint(rawBody, compute, [sigBytes]);
      return { valid: false, status: hint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH", ageSec: ageSec, expectedSignature: bytesToHex(exp), message: hint || "Linear HMAC mismatch." };
    }

    const hdr = headers["x-webhook-signature"];
    if (!hdr) return { valid: false, status: "MISSING_HEADER", message: "Missing X-Webhook-Signature header." };
    const sigBytes = hexToBytes(hdr.replace(/^sha256=/, ""));
    if (!sigBytes || sigBytes.length !== 32) return { valid: false, status: "MALFORMED_SIGNATURE", message: "Invalid 64-char hex digest." };
    const key = utf8ToBytes(secret);
    const compute = function (b) { return hmacSha256Bytes(key, utf8ToBytes(b)); };
    const exp = compute(rawBody);
    if (timingSafeEqualBytes(exp, sigBytes)) return { valid: true, status: "VERIFIED", expectedSignature: bytesToHex(exp), message: "Generic HMAC-SHA256 verified." };
    const hint = detectMutationHint(rawBody, compute, [sigBytes]);
    return { valid: false, status: hint ? "RAW_BODY_MUTATION_HINT" : "HMAC_MISMATCH", expectedSignature: bytesToHex(exp), message: hint || "Generic HMAC mismatch." };
  }

  // === 3. Linear-Time Static Auditor (HG-SIG-001 .. HG-LOG-001) ===
  const PROFILES = {
    "solo-dev": { failOn: ["CRITICAL"], maxReplay: 300 },
    "agency-client": { failOn: ["CRITICAL", "HIGH"], maxReplay: 300 },
    "ecommerce-billing": { failOn: ["CRITICAL", "HIGH"], maxReplay: 180 },
    "ci-strict-gate": { failOn: ["CRITICAL", "HIGH", "MEDIUM"], maxReplay: 300 },
  };

  function auditCode(code, profileId) {
    const t0 = performance.now();
    const prof = PROFILES[profileId] || PROFILES["agency-client"];
    const lines = code.split("\n");
    const findings = [];
    let looksLikeHook = false, hasCrypto = false, hasTimingSafe = false, hasReplay = false, hasIdem = false, hasWrite = false;
    let firstHookLine = 1, firstWriteLine = 1, hasDirectSig = false;

    for (let i = 0; i < lines.length; i += 1) {
      const ln = i + 1;
      const trimmed = lines[i].trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) continue;
      const lower = trimmed.toLowerCase();

      if (!looksLikeHook && (lower.includes("webhook") || lower.includes("stripe-signature") || lower.includes("x-hub-signature") || lower.includes("constructevent"))) {
        looksLikeHook = true;
        firstHookLine = ln;
      }
      if (lower.includes("timingsafeequal") || lower.includes("compare_digest") || lower.includes("hmac.equal") || lower.includes("verifywebhook(") || lower.includes("constructevent(")) {
        hasCrypto = true; hasTimingSafe = true;
      } else if (lower.includes("createhmac(") || lower.includes("hmac.new(")) {
        hasCrypto = true;
      }
      if (lower.includes("verifywebhook(") || lower.includes("constructevent(") || (lower.includes("timestamp") && (lower.includes("tolerance") || lower.includes("300")))) {
        hasReplay = true;
      }
      if (lower.includes("processed_events") || lower.includes("idempotenc") || lower.includes("dedup") || lower.includes("on conflict")) {
        hasIdem = true;
      }
      if (!hasWrite && (lower.includes(".insert(") || lower.includes("insert into ") || lower.includes("db.query(") || lower.includes("prisma."))) {
        hasWrite = true;
        firstWriteLine = ln;
      }

      if ((lower.includes("sig") || lower.includes("hmac") || lower.includes("digest")) &&
          (trimmed.includes("===") || trimmed.includes("!==") || trimmed.includes("==") || trimmed.includes("!=")) &&
          (lower.includes("expected") || lower.includes("computed") || lower.includes("signature")) &&
          !lower.includes("null") && !lower.includes("undefined") && !lower.includes("none")) {
        hasDirectSig = true;
        findings.push({ ruleId: "HG-SIG-001", severity: "CRITICAL", cwe: "CWE-208", line: ln, message: "Non-constant-time comparison on webhook signature/HMAC.", remediation: "Use crypto.timingSafeEqual, hmac.compare_digest, or HookGuard verifyWebhook()." });
      }
      if (lower.includes("json.stringify(req.body") || lower.includes("json.dumps(payload") || lower.includes("json.dumps(body")) {
        findings.push({ ruleId: "HG-RAW-001", severity: "CRITICAL", cwe: "CWE-345", line: ln, message: "HMAC computed over re-serialized JSON instead of raw request bytes.", remediation: "Verify signature directly on raw request bytes (express.raw / req.text())." });
      }
      const nextLower = i + 1 < lines.length ? lines[i + 1].trim().toLowerCase() : "";
      if (trimmed.includes("catch {}") || trimmed.includes("catch (err) {}") || trimmed.includes("catch (e) {}") || (lower.startsWith("except") && nextLower === "pass")) {
        findings.push({ ruleId: "HG-ERR-001", severity: "MEDIUM", cwe: "CWE-755", line: ln, message: "Swallowed exception in catch/except block masks verification or DB errors.", remediation: "Return 400/401 on invalid signatures and 500 on persistence failures." });
      }
      if ((lower.includes("fetch(") || lower.includes("axios.") || lower.includes("requests.post(")) && (lower.includes("callback_url") || lower.includes("callbackurl") || lower.includes("webhook_url"))) {
        findings.push({ ruleId: "HG-SSRF-001", severity: "CRITICAL", cwe: "CWE-918", line: ln, message: "Outbound HTTP request forwards unvalidated user-controlled callback URL.", remediation: "Enforce an explicit HTTPS allowlist and block private/loopback IP ranges." });
      }
      if ((lower.includes("console.log(") || lower.includes("print(") || lower.includes("logger.info(")) && (lower.includes("whsec_") || lower.includes("webhook_secret") || lower.includes("req.headers") || lower.includes("authorization") || lower.includes("signature"))) {
        findings.push({ ruleId: "HG-LOG-001", severity: "HIGH", cwe: "CWE-532", line: ln, message: "Logging statement exposes raw webhook secrets or auth/signature headers.", remediation: "Redact secrets/headers; log only event ID, type, and verification status." });
      }
    }

    if (looksLikeHook) {
      if (!hasCrypto && !hasDirectSig) {
        findings.push({ ruleId: "HG-SIG-001", severity: "CRITICAL", cwe: "CWE-208", line: firstHookLine, message: "Webhook handler lacks cryptographic signature verification.", remediation: "Verify HMAC signature using constant-time comparison." });
      } else if (hasCrypto && !hasTimingSafe && !hasDirectSig) {
        findings.push({ ruleId: "HG-SIG-001", severity: "CRITICAL", cwe: "CWE-208", line: firstHookLine, message: "HMAC computed without constant-time comparison primitive.", remediation: "Use timingSafeEqual / compare_digest." });
      }
      if (!hasReplay) {
        findings.push({ ruleId: "HG-RPL-001", severity: "HIGH", cwe: "CWE-294", line: firstHookLine, message: "Missing timestamp replay-window check (<=" + prof.maxReplay + "s).", remediation: "Reject deliveries older than " + prof.maxReplay + " seconds." });
      }
      if (hasWrite && !hasIdem) {
        findings.push({ ruleId: "HG-IDM-001", severity: "HIGH", cwe: "CWE-841", line: firstWriteLine, message: "DB/billing write lacks event-ID idempotency deduplication.", remediation: "Insert event_id into a unique processed_events ledger before mutating state." });
      }
    }

    const blocked = findings.some(function (f) { return prof.failOn.indexOf(f.severity) !== -1; });
    return {
      tool: "HookGuard",
      version: "1.0.0",
      profile: profileId,
      verdict: blocked ? "BLOCK" : "PASS",
      exitCode: blocked ? 2 : 0,
      durationMs: Math.round((performance.now() - t0) * 100) / 100,
      findings: findings,
    };
  }

  function escapeCsvCell(val) {
    let s = String(val);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    if (s.indexOf('"') !== -1 || s.indexOf(",") !== -1 || s.indexOf("\n") !== -1) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function triggerDownload(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 500);
  }

  // === 4. Fixtures ===
  const FIXTURES = {
    vulnExpress: [
      'import crypto from "node:crypto";',
      "export async function handleStripeWebhook(req, res, db) {",
      '  const sig = req.headers["stripe-signature"];',
      '  console.log("Debug secret:", process.env.STRIPE_WEBHOOK_SECRET, req.headers);',
      '  const expected = crypto.createHmac("sha256", process.env.STRIPE_WEBHOOK_SECRET).update(JSON.stringify(req.body)).digest("hex");',
      '  if (sig !== expected) return res.status(401).send("Invalid");',
      "  try {",
      '    await db.insert("orders", { eventId: req.body.id, amount: req.body.amount });',
      '    if (req.body.callback_url) await fetch(req.body.callback_url, { method: "POST" });',
      "  } catch (err) {}",
      "  return res.status(200).json({ ok: true });",
      "}",
    ].join("\n"),
    hardenedExpress: [
      'import { verifyWebhook } from "@veristack/hookguard";',
      "export async function handleHardenedStripeWebhook(req, res, db) {",
      '  const rawBody = Buffer.isBuffer(req.body) ? req.body.toString("utf8") : String(req.body);',
      '  const check = verifyWebhook({ scheme: "stripe", secret: process.env.STRIPE_WEBHOOK_SECRET, rawBody, headers: req.headers, toleranceSec: 300 });',
      "  if (!check.valid) return res.status(401).json({ error: check.status });",
      "  const event = JSON.parse(rawBody);",
      '  const seen = await db.query("SELECT 1 FROM processed_events WHERE event_id = $1", [event.id]);',
      "  if (seen.rowCount > 0) return res.status(200).json({ ok: true, duplicate: true });",
      '  await db.query("INSERT INTO processed_events (event_id) VALUES ($1) ON CONFLICT (event_id) DO NOTHING", [event.id]);',
      '  await db.insert("orders", { eventId: event.id });',
      "  return res.status(200).json({ ok: true });",
      "}",
    ].join("\n"),
    vulnFastApi: [
      "import hashlib, hmac, json, os, requests",
      "async def polar_webhook(request, db):",
      "    payload = await request.json()",
      '    signature = request.headers.get("webhook-signature", "")',
      '    print("Secret:", os.getenv("WEBHOOK_SECRET"), signature)',
      '    computed = hmac.new(b"whsec_demo", json.dumps(payload).encode(), hashlib.sha256).hexdigest()',
      "    if signature != computed:",
      '        return {"error": "bad"}, 401',
      "    try:",
      '        db.query("INSERT INTO orders (id) VALUES (?)", [payload["id"]])',
      '        requests.post(payload["callback_url"], json={"ok": True})',
      "    except Exception:",
      "        pass",
      '    return {"ok": True}',
    ].join("\n"),
  };

  // === 5. Tab Wiring ===
  const tabBtns = document.querySelectorAll(".tab-btn");
  const tabPanels = document.querySelectorAll(".tab-panel");
  tabBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const targetId = btn.getAttribute("data-tab");
      tabBtns.forEach(function (b) { b.classList.toggle("active", b === btn); });
      tabPanels.forEach(function (p) { p.classList.toggle("active", p.id === targetId); });
    });
  });

  // === 6. Tab 1 Controller ===
  const elScheme = document.getElementById("verify-scheme");
  const elSecret = document.getElementById("verify-secret");
  const elTol = document.getElementById("verify-tolerance");
  const elBody = document.getElementById("verify-body");
  const elHeaders = document.getElementById("verify-headers");
  const elVerifyOut = document.getElementById("verify-output");
  const elStatusKpi = document.getElementById("verify-status-kpi");
  const elSchemeKpi = document.getElementById("verify-scheme-kpi");
  const elAgeKpi = document.getElementById("verify-age-kpi");

  function renderVerifyResult(res) {
    elStatusKpi.textContent = res.status;
    elStatusKpi.className = "kpi-value " + (res.valid ? "status-pass" : "status-block");
    elSchemeKpi.textContent = elScheme.value;
    elAgeKpi.textContent = typeof res.ageSec === "number" ? res.ageSec + "s / " + (elTol.value || "300") + "s" : "n/a";
    elVerifyOut.textContent = JSON.stringify(res, null, 2);
  }

  function runSignAndVerify(overrideTs) {
    const signed = signWebhook(elScheme.value, elSecret.value, elBody.value, overrideTs);
    elHeaders.value = JSON.stringify(signed.headers, null, 2);
    const res = verifyWebhook(elScheme.value, elSecret.value, elBody.value, signed.headers, elTol.value);
    renderVerifyResult(res);
  }

  function runVerifyCurrent() {
    try {
      const parsedHeaders = JSON.parse(elHeaders.value || "{}");
      const res = verifyWebhook(elScheme.value, elSecret.value, elBody.value, parsedHeaders, elTol.value);
      renderVerifyResult(res);
    } catch (err) {
      renderVerifyResult({ valid: false, status: "MALFORMED_SIGNATURE", message: "Invalid Headers JSON: " + err.message });
    }
  }

  document.getElementById("btn-sign-verify").addEventListener("click", function () { runSignAndVerify(); });
  document.getElementById("btn-verify-only").addEventListener("click", runVerifyCurrent);
  elScheme.addEventListener("change", function () { runSignAndVerify(); });

  document.getElementById("btn-tamper-byte").addEventListener("click", function () {
    try {
      const hdrs = JSON.parse(elHeaders.value || "{}");
      const keys = Object.keys(hdrs);
      for (let i = 0; i < keys.length; i += 1) {
        const k = keys[i];
        if (k.toLowerCase().indexOf("sig") !== -1 || k.toLowerCase().indexOf("hmac") !== -1) {
          const val = String(hdrs[k]);
          if (val.length > 4) {
            const idx = val.length - 3;
            hdrs[k] = val.slice(0, idx) + (val[idx] === "a" ? "b" : "a") + val.slice(idx + 1);
          }
        }
      }
      elHeaders.value = JSON.stringify(hdrs, null, 2);
      runVerifyCurrent();
    } catch (_e) {
      runVerifyCurrent();
    }
  });

  document.getElementById("btn-stale-replay").addEventListener("click", function () {
    const staleTs = Math.floor(Date.now() / 1000) - 900;
    runSignAndVerify(staleTs);
  });

  document.getElementById("btn-mutate-raw").addEventListener("click", function () {
    runSignAndVerify();
    elBody.value = elBody.value + " ";
    runVerifyCurrent();
  });

  // === 7. Tab 2 Controller ===
  const elAuditCode = document.getElementById("audit-code");
  const elAuditProfile = document.getElementById("audit-profile");
  const elAuditList = document.getElementById("audit-findings-list");
  const elAuditVerdict = document.getElementById("audit-verdict-kpi");
  const elAuditTotal = document.getElementById("audit-total-kpi");
  const elAuditCritHigh = document.getElementById("audit-crit-high-kpi");
  const elAuditTime = document.getElementById("audit-time-kpi");
  const elAuditCountLabel = document.getElementById("audit-count-label");
  let lastAuditReport = null;

  function renderAudit() {
    const report = auditCode(elAuditCode.value, elAuditProfile.value);
    lastAuditReport = report;
    const crit = report.findings.filter(function (f) { return f.severity === "CRITICAL"; }).length;
    const high = report.findings.filter(function (f) { return f.severity === "HIGH"; }).length;
    elAuditVerdict.textContent = report.verdict;
    elAuditVerdict.className = "kpi-value " + (report.verdict === "PASS" ? "status-pass" : "status-block");
    elAuditTotal.textContent = String(report.findings.length);
    elAuditCritHigh.textContent = crit + " / " + high;
    elAuditTime.textContent = report.durationMs + " ms";
    elAuditCountLabel.textContent = String(report.findings.length);

    while (elAuditList.firstChild) elAuditList.removeChild(elAuditList.firstChild);
    if (report.findings.length === 0) {
      const okBox = document.createElement("div");
      okBox.className = "finding-item";
      const okTitle = document.createElement("div");
      okTitle.className = "finding-head status-pass";
      okTitle.textContent = "PASS — Zero webhook security findings detected.";
      okBox.appendChild(okTitle);
      elAuditList.appendChild(okBox);
      return;
    }

    report.findings.forEach(function (f) {
      const card = document.createElement("div");
      card.className = "finding-item sev-" + f.severity;
      const head = document.createElement("div");
      head.className = "finding-head";
      head.textContent = f.ruleId + " [" + f.severity + "] · " + f.cwe + " · Line " + f.line;
      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;
      const rem = document.createElement("p");
      rem.className = "finding-rem";
      rem.textContent = "Remediation: " + f.remediation;
      card.appendChild(head);
      card.appendChild(msg);
      card.appendChild(rem);
      elAuditList.appendChild(card);
    });
  }

  document.getElementById("fixture-vuln-express").addEventListener("click", function () { elAuditCode.value = FIXTURES.vulnExpress; renderAudit(); });
  document.getElementById("fixture-hardened-express").addEventListener("click", function () { elAuditCode.value = FIXTURES.hardenedExpress; renderAudit(); });
  document.getElementById("fixture-vuln-fastapi").addEventListener("click", function () { elAuditCode.value = FIXTURES.vulnFastApi; renderAudit(); });
  document.getElementById("btn-run-audit").addEventListener("click", renderAudit);
  elAuditProfile.addEventListener("change", renderAudit);

  document.getElementById("btn-dl-json").addEventListener("click", function () {
    if (!lastAuditReport) renderAudit();
    triggerDownload("hookguard-audit.json", JSON.stringify(lastAuditReport, null, 2), "application/json");
  });
  document.getElementById("btn-dl-csv").addEventListener("click", function () {
    if (!lastAuditReport) renderAudit();
    const rows = ["rule_id,severity,cwe,line,message,remediation"];
    lastAuditReport.findings.forEach(function (f) {
      rows.push([f.ruleId, f.severity, f.cwe, f.line, f.message, f.remediation].map(escapeCsvCell).join(","));
    });
    triggerDownload("hookguard-audit.csv", rows.join("\n") + "\n", "text/csv");
  });
  document.getElementById("btn-dl-sarif").addEventListener("click", function () {
    if (!lastAuditReport) renderAudit();
    const sarif = {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [{
        tool: { driver: { name: "HookGuard", version: "1.0.0", informationUri: "https://ngrey9.github.io/hookguard/" } },
        results: lastAuditReport.findings.map(function (f) {
          return {
            ruleId: f.ruleId,
            level: f.severity === "MEDIUM" ? "warning" : "error",
            message: { text: f.message },
            locations: [{ physicalLocation: { artifactLocation: { uri: "webhook-handler.ts" }, region: { startLine: f.line, startColumn: 1 } } }],
          };
        }),
      }],
    };
    triggerDownload("hookguard-audit.sarif", JSON.stringify(sarif, null, 2), "application/sarif+json");
  });

  // === 8. Tab 3 Chaos Blueprint Controller ===
  const CHAOS_SCENARIOS = [
    { id: "valid-signed-event", name: "1. Valid Signed Event", weight: 20, desc: "Freshly signed webhook expects HTTP 2xx.", pass: true },
    { id: "duplicate-storm", name: "2. Exact Duplicate Storm (3x)", weight: 20, desc: "Replays same event ID 3x to verify idempotency.", pass: true },
    { id: "tampered-hmac", name: "3. Tampered HMAC (1-Byte Flip)", weight: 20, desc: "Mutated signature must return 400/401/403.", pass: true },
    { id: "stale-replay", name: "4. Stale Replay (-900s)", weight: 15, desc: "Timestamp 15m old must be rejected.", pass: true },
    { id: "missing-signature", name: "5. Missing Signature Header", weight: 15, desc: "Unsigned request must fail closed.", pass: true },
    { id: "raw-body-whitespace-probe", name: "6. Raw-Body Whitespace Probe", weight: 10, desc: "Trailing space catches JSON.stringify(req.body) bugs.", pass: true },
  ];

  const elChaosUrl = document.getElementById("chaos-url");
  const elChaosScheme = document.getElementById("chaos-scheme");
  const elChaosSecret = document.getElementById("chaos-secret");
  const elChaosList = document.getElementById("chaos-scenarios-list");
  const elChaosScore = document.getElementById("chaos-score-kpi");
  const elChaosGrade = document.getElementById("chaos-grade-kpi");
  const elChaosVerdict = document.getElementById("chaos-verdict-kpi");
  const elChaosCli = document.getElementById("chaos-cli-preview");
  const elChaosPlan = document.getElementById("chaos-plan-preview");

  function renderChaos() {
    let score = 0;
    while (elChaosList.firstChild) elChaosList.removeChild(elChaosList.firstChild);

    CHAOS_SCENARIOS.forEach(function (sc) {
      if (sc.pass) score += sc.weight;
      const row = document.createElement("div");
      row.className = "scenario-row";
      const meta = document.createElement("div");
      meta.className = "scenario-meta";
      const title = document.createElement("div");
      title.className = "scenario-title";
      title.textContent = sc.name + " (" + sc.weight + " pts)";
      const desc = document.createElement("div");
      desc.className = "scenario-desc";
      desc.textContent = sc.desc;
      meta.appendChild(title);
      meta.appendChild(desc);

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn " + (sc.pass ? "btn-primary" : "btn-danger");
      toggleBtn.textContent = sc.pass ? "PASS (+" + sc.weight + ")" : "FAIL (0)";
      toggleBtn.addEventListener("click", function () {
        sc.pass = !sc.pass;
        renderChaos();
      });

      row.appendChild(meta);
      row.appendChild(toggleBtn);
      elChaosList.appendChild(row);
    });

    const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
    const verdict = score >= 80 ? "PASS" : "BLOCK";
    elChaosScore.textContent = score + " / 100";
    elChaosScore.className = "kpi-value " + (verdict === "PASS" ? "status-pass" : "status-block");
    elChaosGrade.textContent = grade;
    elChaosVerdict.textContent = verdict;
    elChaosVerdict.className = "kpi-value " + (verdict === "PASS" ? "status-pass" : "status-block");

    elChaosCli.textContent =
      "node src/cli.ts chaos --url " + elChaosUrl.value +
      " --scheme " + elChaosScheme.value +
      " --secret " + elChaosSecret.value;

    elChaosPlan.textContent = JSON.stringify({
      tool: "hookguard_generate_chaos_plan",
      arguments: {
        targetUrl: elChaosUrl.value,
        scheme: elChaosScheme.value,
        secret: elChaosSecret.value,
      },
      simulatedScore: score,
      simulatedGrade: grade,
      scenarios: CHAOS_SCENARIOS.map(function (s) {
        return { id: s.id, weight: s.weight, simulatedPass: s.pass };
      }),
    }, null, 2);
  }

  document.getElementById("btn-chaos-all-pass").addEventListener("click", function () {
    CHAOS_SCENARIOS.forEach(function (s) { s.pass = true; });
    renderChaos();
  });
  document.getElementById("btn-chaos-vuln").addEventListener("click", function () {
    CHAOS_SCENARIOS.forEach(function (s, idx) { s.pass = idx === 0; });
    renderChaos();
  });
  document.getElementById("btn-copy-cli").addEventListener("click", function () {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(elChaosCli.textContent).catch(function () {});
    }
  });
  elChaosUrl.addEventListener("input", renderChaos);
  elChaosScheme.addEventListener("change", renderChaos);
  elChaosSecret.addEventListener("input", renderChaos);

  // === Initialize ===
  runSignAndVerify();
  elAuditCode.value = FIXTURES.vulnExpress;
  renderAudit();
  renderChaos();
})();
