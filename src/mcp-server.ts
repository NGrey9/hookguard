#!/usr/bin/env node
/**
 * HookGuard Native stdio JSON-RPC 2.0 MCP Server (Protocol 2025-03-26).
 * Zero external dependencies, 100% read-only local verification, static handler auditing & chaos planning.
 */
import { createInterface } from "node:readline";
import { auditSourceFiles, HOOKGUARD_VERSION } from "./auditor.ts";
import { buildChaosPlan } from "./chaos.ts";
import { exportReportToSarif } from "./exporters.ts";
import { SUPPORTED_SCHEMES, verifyWebhook } from "./schemes.ts";
import type { WebhookScheme } from "./types.ts";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

const TOOLS = [
  {
    name: "hookguard_verify_signature",
    description:
      "Cryptographically verify a webhook signature and replay-window timestamp locally across 7 production schemes (Stripe, Standard Webhooks/Polar/Svix/Clerk, GitHub, Shopify, Slack, Linear, Generic HMAC-SHA256) with exact diagnostic reasons including raw-body mutation hints.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["scheme", "secret", "rawBody", "headers"],
      properties: {
        scheme: {
          type: "string",
          enum: [...SUPPORTED_SCHEMES],
          description: "Webhook signing scheme.",
        },
        secret: {
          type: "string",
          description: "Webhook signing secret (supports whsec_ base64 secrets for standard-webhooks).",
        },
        rawBody: {
          type: "string",
          description: "Exact raw request body string as received over HTTP.",
        },
        headers: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "HTTP headers map (case-insensitive).",
        },
        toleranceSec: {
          type: "integer",
          minimum: 1,
          maximum: 86400,
          default: 300,
          description: "Maximum allowed timestamp age in seconds (default 300).",
        },
        nowSec: {
          type: "integer",
          description: "Optional Unix epoch seconds override for deterministic verification.",
        },
        genericHeader: {
          type: "string",
          description: "Header name for generic scheme (default X-Webhook-Signature).",
        },
        genericEncoding: {
          type: "string",
          enum: ["hex", "base64"],
          default: "hex",
          description: "Digest encoding for generic scheme.",
        },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "hookguard_audit_handler",
    description:
      "Run linear-time O(n) static security audit (rules HG-SIG-001 through HG-LOG-001) on Node/Express/Next.js/Fastify/Python/FastAPI/Go webhook handler source code, returning deterministic PASS/BLOCK verdict, findings, and optional SARIF 2.1.0.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["code"],
      properties: {
        code: {
          type: "string",
          description: "Webhook handler source code to audit.",
        },
        filename: {
          type: "string",
          default: "webhook-handler.ts",
          description: "Logical filename for report locations.",
        },
        profile: {
          type: "string",
          enum: ["solo-dev", "agency-client", "ecommerce-billing", "ci-strict-gate"],
          default: "agency-client",
          description: "Policy profile controlling blocking severity thresholds and replay window.",
        },
        includeSarif: {
          type: "boolean",
          default: false,
          description: "Include SARIF 2.1.0 JSON string in the response.",
        },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "hookguard_generate_chaos_plan",
    description:
      "Generate a deterministic 6-scenario localhost-only webhook chaos & idempotency test plan (valid delivery, 3x duplicate storm, tampered HMAC, stale replay -900s, missing signature, raw-body whitespace probe) without issuing any network requests.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["targetUrl", "scheme", "secret"],
      properties: {
        targetUrl: {
          type: "string",
          description: "Loopback-only target URL (127.0.0.1, [::1], or localhost).",
        },
        scheme: {
          type: "string",
          enum: [...SUPPORTED_SCHEMES],
          description: "Webhook signing scheme to synthesize headers for.",
        },
        secret: {
          type: "string",
          description: "Local test signing secret.",
        },
        eventId: {
          type: "string",
          description: "Optional deterministic event ID prefix.",
        },
        nowSec: {
          type: "integer",
          description: "Optional deterministic Unix epoch timestamp in seconds.",
        },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
] as const;

function writeJsonRpc(msg: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function sendResult(id: string | number | null, result: unknown): void {
  writeJsonRpc({ jsonrpc: "2.0", id, result });
}

function sendError(id: string | number | null, code: number, message: string): void {
  writeJsonRpc({ jsonrpc: "2.0", id, error: { code, message } });
}

function handleToolCall(name: string, args: Record<string, unknown>): { text: string; isError?: boolean } {
  try {
    if (name === "hookguard_verify_signature") {
      const scheme = String(args.scheme ?? "") as WebhookScheme;
      if (!(SUPPORTED_SCHEMES as readonly string[]).includes(scheme)) {
        return { text: JSON.stringify({ error: `Unsupported scheme: ${scheme}` }), isError: true };
      }
      const result = verifyWebhook({
        scheme,
        secret: String(args.secret ?? ""),
        rawBody: String(args.rawBody ?? ""),
        headers: (args.headers as Record<string, string>) ?? {},
        toleranceSec: typeof args.toleranceSec === "number" ? args.toleranceSec : undefined,
        nowSec: typeof args.nowSec === "number" ? args.nowSec : undefined,
        genericHeader: typeof args.genericHeader === "string" ? args.genericHeader : undefined,
        genericEncoding: args.genericEncoding === "base64" ? "base64" : "hex",
      });
      return { text: JSON.stringify(result, null, 2) };
    }

    if (name === "hookguard_audit_handler") {
      const code = String(args.code ?? "");
      const filename = typeof args.filename === "string" ? args.filename : "webhook-handler.ts";
      const profile = typeof args.profile === "string" ? args.profile : "agency-client";
      const report = auditSourceFiles([{ file: filename, content: code }], profile);
      const payload: Record<string, unknown> = { report };
      if (args.includeSarif === true) {
        payload.sarif = JSON.parse(exportReportToSarif(report));
      }
      return { text: JSON.stringify(payload, null, 2) };
    }

    if (name === "hookguard_generate_chaos_plan") {
      const scheme = String(args.scheme ?? "") as WebhookScheme;
      if (!(SUPPORTED_SCHEMES as readonly string[]).includes(scheme)) {
        return { text: JSON.stringify({ error: `Unsupported scheme: ${scheme}` }), isError: true };
      }
      const plan = buildChaosPlan({
        targetUrl: String(args.targetUrl ?? ""),
        scheme,
        secret: String(args.secret ?? ""),
        eventId: typeof args.eventId === "string" ? args.eventId : undefined,
        nowSec: typeof args.nowSec === "number" ? args.nowSec : undefined,
      });
      return {
        text: JSON.stringify(
          {
            tool: "HookGuard",
            version: HOOKGUARD_VERSION,
            targetUrl: String(args.targetUrl ?? ""),
            scheme,
            scenarios: plan,
          },
          null,
          2,
        ),
      };
    }

    return { text: JSON.stringify({ error: `Unknown tool: ${name}` }), isError: true };
  } catch (err) {
    return {
      text: JSON.stringify({ error: err instanceof Error ? err.message : String(err) }),
      isError: true,
    };
  }
}

function handleMessage(rawLine: string): void {
  const trimmed = rawLine.trim();
  if (!trimmed) return;

  let req: JsonRpcRequest;
  try {
    req = JSON.parse(trimmed) as JsonRpcRequest;
  } catch {
    sendError(null, -32700, "Parse error");
    return;
  }

  const id = req.id !== undefined ? req.id : null;
  const method = req.method;

  // Notifications have no id and require no response
  if (req.id === undefined && method?.startsWith("notifications/")) {
    return;
  }

  if (method === "initialize") {
    sendResult(id, {
      protocolVersion: "2025-03-26",
      capabilities: {
        tools: { listChanged: false },
      },
      serverInfo: {
        name: "hookguard-mcp",
        version: HOOKGUARD_VERSION,
      },
    });
    return;
  }

  if (method === "ping") {
    sendResult(id, {});
    return;
  }

  if (method === "tools/list") {
    sendResult(id, { tools: TOOLS });
    return;
  }

  if (method === "tools/call") {
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      typeof params.arguments === "object" && params.arguments !== null
        ? (params.arguments as Record<string, unknown>)
        : {};
    const outcome = handleToolCall(toolName, toolArgs);
    sendResult(id, {
      content: [{ type: "text", text: outcome.text }],
      ...(outcome.isError ? { isError: true } : {}),
    });
    return;
  }

  sendError(id, -32601, `Method not found: ${String(method)}`);
}

const rl = createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on("line", handleMessage);
