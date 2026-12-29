import type { PolicyProfile, PolicyProfileId } from "./types.ts";

export const POLICY_PROFILES: Record<PolicyProfileId, PolicyProfile> = {
  "solo-dev": {
    id: "solo-dev",
    name: "Solo Dev",
    description: "Fast local guardrails blocking critical signature, raw-body, and SSRF vulnerabilities while warning on replay/idempotency.",
    failOnSeverities: ["CRITICAL"],
    enabledRules: [
      "HG-SIG-001",
      "HG-RAW-001",
      "HG-RPL-001",
      "HG-IDM-001",
      "HG-ERR-001",
      "HG-SSRF-001",
      "HG-LOG-001",
    ],
    maxReplayWindowSec: 300,
    requireIdempotency: true,
  },
  "agency-client": {
    id: "agency-client",
    name: "Agency Client",
    description: "Client-delivery baseline blocking CRITICAL and HIGH findings including missing replay windows, idempotency, and secret logging.",
    failOnSeverities: ["CRITICAL", "HIGH"],
    enabledRules: [
      "HG-SIG-001",
      "HG-RAW-001",
      "HG-RPL-001",
      "HG-IDM-001",
      "HG-ERR-001",
      "HG-SSRF-001",
      "HG-LOG-001",
    ],
    maxReplayWindowSec: 300,
    requireIdempotency: true,
  },
  "ecommerce-billing": {
    id: "ecommerce-billing",
    name: "Ecommerce & Billing",
    description: "Strict Stripe/Shopify/Polar billing posture enforcing idempotency ledgers, <=300s replay windows, and zero raw-body drift.",
    failOnSeverities: ["CRITICAL", "HIGH"],
    enabledRules: [
      "HG-SIG-001",
      "HG-RAW-001",
      "HG-RPL-001",
      "HG-IDM-001",
      "HG-ERR-001",
      "HG-SSRF-001",
      "HG-LOG-001",
    ],
    maxReplayWindowSec: 180,
    requireIdempotency: true,
  },
  "ci-strict-gate": {
    id: "ci-strict-gate",
    name: "CI Strict Gate",
    description: "Zero-tolerance CI/CD merge gate blocking CRITICAL, HIGH, and MEDIUM webhook security defects with SARIF 2.1.0 upload.",
    failOnSeverities: ["CRITICAL", "HIGH", "MEDIUM"],
    enabledRules: [
      "HG-SIG-001",
      "HG-RAW-001",
      "HG-RPL-001",
      "HG-IDM-001",
      "HG-ERR-001",
      "HG-SSRF-001",
      "HG-LOG-001",
    ],
    maxReplayWindowSec: 300,
    requireIdempotency: true,
  },
};

export function getPolicyProfile(id?: string): PolicyProfile {
  if (!id) return POLICY_PROFILES["agency-client"];
  if (id in POLICY_PROFILES) {
    return POLICY_PROFILES[id as PolicyProfileId];
  }
  throw new Error(
    `Unknown HookGuard policy profile "${id}". Valid profiles: ${Object.keys(POLICY_PROFILES).join(", ")}`,
  );
}
