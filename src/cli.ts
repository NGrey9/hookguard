#!/usr/bin/env node
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { extname, resolve } from "node:path";
import { auditSourceFiles, HOOKGUARD_VERSION } from "./auditor.ts";
import { buildChaosPlan, runLocalChaosSuite } from "./chaos.ts";
import {
  exportReportToCsv,
  exportReportToJson,
  exportReportToMarkdown,
  exportReportToSarif,
} from "./exporters.ts";
import { POLICY_PROFILES } from "./profiles.ts";
import { signWebhook, SUPPORTED_SCHEMES, verifyWebhook } from "./schemes.ts";
import type { WebhookScheme } from "./types.ts";

const SUPPORTED_CODE_EXTS = new Set([".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx", ".py", ".go"]);

function parseArgs(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq > 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith("--")) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function collectSourceFiles(targetPath: string): Array<{ file: string; content: string }> {
  const abs = resolve(targetPath);
  const st = statSync(abs);
  if (st.isFile()) {
    return [{ file: targetPath, content: readFileSync(abs, "utf8") }];
  }
  const results: Array<{ file: string; content: string }> = [];
  const walk = (dir: string, relBase: string) => {
    for (const entry of readdirSync(dir).sort()) {
      if (entry === "node_modules" || entry === ".git" || entry === "dist") continue;
      const full = resolve(dir, entry);
      const rel = relBase ? `${relBase}/${entry}` : entry;
      const fst = statSync(full);
      if (fst.isDirectory()) {
        walk(full, rel);
      } else if (SUPPORTED_CODE_EXTS.has(extname(entry).toLowerCase())) {
        results.push({ file: rel, content: readFileSync(full, "utf8") });
      }
    }
  };
  walk(abs, "");
  return results;
}

function printHelp(): void {
  process.stdout.write(
    `HookGuard v${HOOKGUARD_VERSION} — Local-first Webhook Signature, Replay-Window, Idempotency & Chaos Security Auditor\n\n` +
      `Usage:\n` +
      `  hookguard audit <file-or-dir> [--profile solo-dev|agency-client|ecommerce-billing|ci-strict-gate] [--format json|sarif|csv|md] [--out <file>]\n` +
      `  hookguard verify --scheme <scheme> --secret <secret> --body <raw-or-@file> --headers <json> [--tolerance 300]\n` +
      `  hookguard sign --scheme <scheme> --secret <secret> --body <raw-or-@file> [--timestamp <unix>] [--id <webhook-id>]\n` +
      `  hookguard chaos --url <http://127.0.0.1:PORT/webhook> --scheme <scheme> --secret <secret> [--plan-only]\n` +
      `  hookguard profiles\n` +
      `  hookguard --version\n\n` +
      `Schemes: ${SUPPORTED_SCHEMES.join(", ")}\n` +
      `Exit codes: 0 = PASS, 2 = BLOCK (findings or chaos score < 80), 1 = CLI usage/runtime error\n`,
  );
}

function readBodyArg(raw: string): string {
  if (raw.startsWith("@")) {
    return readFileSync(resolve(raw.slice(1)), "utf8");
  }
  return raw;
}

function assertScheme(value: string): WebhookScheme {
  if ((SUPPORTED_SCHEMES as readonly string[]).includes(value)) {
    return value as WebhookScheme;
  }
  throw new Error(`Unsupported scheme "${value}". Supported: ${SUPPORTED_SCHEMES.join(", ")}`);
}

async function main(): Promise<void> {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  if (flags.version) {
    process.stdout.write(`hookguard ${HOOKGUARD_VERSION}\n`);
    return;
  }
  const cmd = positional[0];
  if (!cmd || flags.help) {
    printHelp();
    return;
  }

  if (cmd === "profiles") {
    process.stdout.write(`${JSON.stringify(POLICY_PROFILES, null, 2)}\n`);
    return;
  }

  if (cmd === "sign") {
    const scheme = assertScheme(String(flags.scheme ?? "stripe"));
    const secret = String(flags.secret ?? "");
    const bodyArg = String(flags.body ?? "");
    if (!secret || !bodyArg) {
      throw new Error("sign requires --secret and --body");
    }
    const res = signWebhook({
      scheme,
      secret,
      rawBody: readBodyArg(bodyArg),
      timestampSec: flags.timestamp ? Number.parseInt(String(flags.timestamp), 10) : undefined,
      webhookId: flags.id ? String(flags.id) : undefined,
      genericHeader: flags["generic-header"] ? String(flags["generic-header"]) : undefined,
      genericEncoding: flags.encoding === "base64" ? "base64" : "hex",
    });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    return;
  }

  if (cmd === "verify") {
    const scheme = assertScheme(String(flags.scheme ?? "stripe"));
    const secret = String(flags.secret ?? "");
    const bodyArg = String(flags.body ?? "");
    const headersArg = String(flags.headers ?? "{}");
    if (!secret || !bodyArg) {
      throw new Error("verify requires --secret and --body");
    }
    const headers = JSON.parse(headersArg) as Record<string, string>;
    const res = verifyWebhook({
      scheme,
      secret,
      rawBody: readBodyArg(bodyArg),
      headers,
      toleranceSec: flags.tolerance ? Number.parseInt(String(flags.tolerance), 10) : undefined,
      nowSec: flags.now ? Number.parseInt(String(flags.now), 10) : undefined,
      genericHeader: flags["generic-header"] ? String(flags["generic-header"]) : undefined,
      genericEncoding: flags.encoding === "base64" ? "base64" : "hex",
    });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exitCode = res.valid ? 0 : 2;
    return;
  }

  if (cmd === "audit") {
    const target = positional[1];
    if (!target) {
      throw new Error("audit requires a target file or directory path");
    }
    const profile = typeof flags.profile === "string" ? flags.profile : "agency-client";
    const format = typeof flags.format === "string" ? flags.format.toLowerCase() : "json";
    const files = collectSourceFiles(target);
    const report = auditSourceFiles(files, profile);

    let output: string;
    if (format === "sarif") output = exportReportToSarif(report);
    else if (format === "csv") output = exportReportToCsv(report);
    else if (format === "md" || format === "markdown") output = exportReportToMarkdown(report);
    else if (format === "json") output = exportReportToJson(report);
    else throw new Error(`Unsupported format "${format}". Use json, sarif, csv, or md.`);

    if (typeof flags.out === "string") {
      writeFileSync(resolve(flags.out), output, "utf8");
    } else {
      process.stdout.write(output);
    }
    process.exitCode = report.exitCode;
    return;
  }

  if (cmd === "chaos") {
    const targetUrl = String(flags.url ?? "");
    const scheme = assertScheme(String(flags.scheme ?? "stripe"));
    const secret = String(flags.secret ?? "");
    if (!targetUrl || !secret) {
      throw new Error("chaos requires --url and --secret");
    }
    if (flags["plan-only"]) {
      const plan = buildChaosPlan({ targetUrl, scheme, secret });
      process.stdout.write(`${JSON.stringify({ targetUrl, scheme, scenarios: plan }, null, 2)}\n`);
      return;
    }
    const report = await runLocalChaosSuite({ targetUrl, scheme, secret });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    process.exitCode = report.exitCode;
    return;
  }

  throw new Error(`Unknown command "${cmd}". Run "hookguard --help" for usage.`);
}

main().catch((err) => {
  process.stderr.write(`HookGuard error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
