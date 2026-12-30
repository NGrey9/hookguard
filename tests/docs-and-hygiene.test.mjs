import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

function walkFiles(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === ".git" || name === "node_modules") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walkFiles(full, out);
    else out.push(full);
  }
  return out;
}

describe("HookGuard Public Core Hygiene, Strict CSP, MCP Registry & SHA-Pinned Workflows", () => {
  it("has zero runtime/dev dependencies and zero pro-pack or archive leaks", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
    assert.equal(existsSync(join(ROOT, "pro-packs")), false);
    assert.equal(existsSync(join(ROOT, "pro-pack")), false);
    for (const f of walkFiles(ROOT)) {
      assert.equal(f.endsWith(".zip"), false, `Unexpected .zip in public-core: ${f}`);
      assert.equal(f.endsWith(".sha256"), false, `Unexpected .sha256 in public-core: ${f}`);
    }
  });

  it("enforces strict CSP connect-src 'none', 0 CDNs, and 0 raw HTML sinks in docs/", () => {
    const docsDir = join(ROOT, "docs");
    for (const htmlFile of ["index.html", "privacy.html", "terms.html", "refund.html"]) {
      const html = readFileSync(join(docsDir, htmlFile), "utf8");
      assert.ok(html.includes("connect-src 'none'"), `${htmlFile} missing connect-src 'none'`);
      assert.equal(/https?:\/\/(cdn\.|unpkg\.|jsdelivr|fonts\.googleapis)/.test(html), false, `${htmlFile} references CDN`);
    }
    const appJs = readFileSync(join(docsDir, "app.js"), "utf8");
    assert.equal(/\b(innerHTML|outerHTML|document\.write|insertAdjacentHTML)\b/.test(appJs), false, "Raw HTML sink found in docs/app.js");
    const indexHtml = readFileSync(join(docsDir, "index.html"), "utf8");
    assert.equal(indexHtml.includes("pending-mint"), false, "pending-mint placeholder still present in docs/index.html");
    for (const url of [
      "https://buy.polar.sh/polar_cl_SCZ6ZLmC8eRfGQ1fe49DccxICfYUJ3kukCEWi1QSbQL",
      "https://buy.polar.sh/polar_cl_duoVpgA2BjqWziYoAp2i1WjfDuYfGk7MzcrnY4VG8y6",
      "https://buy.polar.sh/polar_cl_uolJvjcmuBO3twa6qvjjBTvs0hTohrnmh8tFA1wk5xr",
      "https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC",
    ]) {
      assert.ok(indexHtml.includes(url), `Missing live Polar checkout URL in docs/index.html: ${url}`);
    }
  });

  it("validates server.json, glama.json, and non-root Dockerfile OCI label", () => {
    const server = JSON.parse(readFileSync(join(ROOT, "server.json"), "utf8"));
    assert.equal(server.$schema, "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json");
    assert.equal(server.name, "io.github.NGrey9/hookguard");
    assert.equal(server.version, "1.0.0");
    assert.equal(server.packages.length, 1);
    const oci = server.packages[0];
    assert.equal(oci.registryType, "oci");
    assert.equal(oci.identifier, "ghcr.io/ngrey9/hookguard:v1.0.0");
    assert.equal(oci.runtimeHint, "docker");
    assert.deepEqual(oci.transport, { type: "stdio" });
    assert.equal("registryBaseUrl" in oci, false);
    assert.equal("version" in oci, false);

    const glama = JSON.parse(readFileSync(join(ROOT, "glama.json"), "utf8"));
    assert.ok(glama.maintainers.includes("NGrey9"));

    const dockerfile = readFileSync(join(ROOT, "Dockerfile"), "utf8");
    assert.ok(dockerfile.includes('io.modelcontextprotocol.server.name="io.github.NGrey9/hookguard"'));
    assert.ok(dockerfile.includes("USER hookguard"));
  });

  it("pins every GitHub Action in .github/workflows/ to a full 40-hex commit SHA", () => {
    const wfDir = join(ROOT, ".github", "workflows");
    const files = readdirSync(wfDir).filter((f) => f.endsWith(".yml"));
    assert.ok(files.includes("ci.yml") && files.includes("ghcr.yml") && files.includes("mcp-registry-publish.yml"));
    for (const f of files) {
      const text = readFileSync(join(wfDir, f), "utf8");
      const usesMatches = [...text.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
      assert.ok(usesMatches.length > 0, `${f} has no uses: steps`);
      for (const ref of usesMatches) {
        assert.match(ref, /@[0-9a-f]{40}$/, `Unpinned GitHub Action in ${f}: ${ref}`);
      }
    }
  });

  it("validates 1200x630 docs/og-card.png, OG/Twitter meta tags, llms.txt, robots.txt, sitemap.xml, and 4-Pillar footer strip", () => {
    const docsDir = join(ROOT, "docs");
    const pngBuf = readFileSync(join(docsDir, "og-card.png"));
    assert.equal(pngBuf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "docs/og-card.png missing PNG signature");
    assert.equal(pngBuf.readUInt32BE(16), 1200, "docs/og-card.png width must be 1200");
    assert.equal(pngBuf.readUInt32BE(20), 630, "docs/og-card.png height must be 630");

    const indexHtml = readFileSync(join(docsDir, "index.html"), "utf8");
    for (const meta of [
      '<meta property="og:title"',
      '<meta property="og:description"',
      '<meta property="og:image" content="https://ngrey9.github.io/hookguard/og-card.png">',
      '<meta property="og:url" content="https://ngrey9.github.io/hookguard/">',
      '<meta property="og:type" content="website">',
      '<meta name="twitter:card" content="summary_large_image">',
      '<meta name="twitter:image" content="https://ngrey9.github.io/hookguard/og-card.png">',
      "VeriStack 4-Pillar Local Guardrail Suite",
      "https://ngrey9.github.io/burnclamp/",
      "https://ngrey9.github.io/pinfence/",
      "https://ngrey9.github.io/rowfence/",
      "https://ngrey9.github.io/veristack-studio/",
    ]) {
      assert.ok(indexHtml.includes(meta), `docs/index.html missing ${meta}`);
    }

    const readmeMd = readFileSync(join(ROOT, "README.md"), "utf8");
    for (const tok of [
      "VeriStack 4-Pillar Local Guardrail Suite",
      "https://ngrey9.github.io/burnclamp/",
      "https://ngrey9.github.io/pinfence/",
      "https://ngrey9.github.io/rowfence/",
      "https://ngrey9.github.io/veristack-studio/",
    ]) {
      assert.ok(readmeMd.includes(tok), `README.md missing ${tok}`);
    }

    const robots = readFileSync(join(docsDir, "robots.txt"), "utf8");
    assert.match(robots, /Allow:\s*\//);
    assert.ok(robots.includes("Sitemap: https://ngrey9.github.io/hookguard/sitemap.xml"));

    const sitemap = readFileSync(join(docsDir, "sitemap.xml"), "utf8");
    for (const loc of [
      "https://ngrey9.github.io/hookguard/",
      "https://ngrey9.github.io/hookguard/llms.txt",
      "https://ngrey9.github.io/hookguard/privacy.html",
      "https://ngrey9.github.io/hookguard/terms.html",
      "https://ngrey9.github.io/hookguard/refund.html",
    ]) {
      assert.ok(sitemap.includes(`<loc>${loc}</loc>`), `sitemap.xml missing ${loc}`);
    }

    const llms = readFileSync(join(docsDir, "llms.txt"), "utf8");
    for (const tok of [
      "io.github.NGrey9/hookguard",
      "ghcr.io/ngrey9/hookguard:v1.0.0",
      "https://github.com/NGrey9/hookguard",
      "https://ngrey9.github.io/hookguard/",
      "https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC",
    ]) {
      assert.ok(llms.includes(tok), `llms.txt missing ${tok}`);
    }
  });
});
