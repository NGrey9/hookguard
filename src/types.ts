export type WebhookScheme =
  | "stripe"
  | "standard-webhooks"
  | "github"
  | "shopify"
  | "slack"
  | "linear"
  | "generic";

export type VerifyStatus =
  | "VERIFIED"
  | "MISSING_HEADER"
  | "MALFORMED_SIGNATURE"
  | "STALE_TIMESTAMP"
  | "FUTURE_TIMESTAMP"
  | "HMAC_MISMATCH"
  | "RAW_BODY_MUTATION_HINT";

export interface SignWebhookInput {
  scheme: WebhookScheme;
  secret: string;
  rawBody: string;
  timestampSec?: number;
  webhookId?: string;
  genericHeader?: string;
  genericEncoding?: "hex" | "base64";
  genericTimestampHeader?: string;
}

export interface SignedWebhookResult {
  scheme: WebhookScheme;
  headers: Record<string, string>;
  signedPayload: string;
  signature: string;
  timestampSec: number;
  webhookId?: string;
}

export interface VerifyWebhookInput {
  scheme: WebhookScheme;
  secret: string;
  rawBody: string;
  headers: Record<string, string | undefined>;
  nowSec?: number;
  toleranceSec?: number;
  futureSkewSec?: number;
  genericHeader?: string;
  genericEncoding?: "hex" | "base64";
  genericTimestampHeader?: string;
}

export interface VerifyWebhookResult {
  valid: boolean;
  status: VerifyStatus;
  scheme: WebhookScheme;
  message: string;
  timestampSec?: number;
  ageSec?: number;
  expectedSignature?: string;
  providedSignatures?: string[];
  hint?: string;
}

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type HookGuardRuleId =
  | "HG-SIG-001"
  | "HG-RAW-001"
  | "HG-RPL-001"
  | "HG-IDM-001"
  | "HG-ERR-001"
  | "HG-SSRF-001"
  | "HG-LOG-001";

export interface AuditFinding {
  ruleId: HookGuardRuleId;
  severity: Severity;
  cwe: string;
  title: string;
  message: string;
  remediation: string;
  file: string;
  line: number;
  column: number;
  snippet: string;
}

export type PolicyProfileId =
  | "solo-dev"
  | "agency-client"
  | "ecommerce-billing"
  | "ci-strict-gate";

export interface PolicyProfile {
  id: PolicyProfileId;
  name: string;
  description: string;
  failOnSeverities: Severity[];
  enabledRules: HookGuardRuleId[];
  maxReplayWindowSec: number;
  requireIdempotency: boolean;
}

export interface AuditReport {
  tool: "HookGuard";
  version: string;
  profile: PolicyProfileId;
  verdict: "PASS" | "BLOCK";
  exitCode: 0 | 2;
  filesScanned: number;
  durationMs: number;
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  findings: AuditFinding[];
}

export type ChaosScenarioId =
  | "valid-signed-event"
  | "duplicate-storm"
  | "tampered-hmac"
  | "stale-replay"
  | "missing-signature"
  | "raw-body-whitespace-probe";

export interface ChaosScenarioPlan {
  id: ChaosScenarioId;
  name: string;
  description: string;
  weight: number;
  expectedOutcome: string;
  requestsCount: number;
  headers: Record<string, string>;
  body: string;
}

export interface ChaosScenarioOutcome {
  id: ChaosScenarioId;
  name: string;
  passed: boolean;
  weight: number;
  earnedPoints: number;
  httpStatuses: number[];
  detail: string;
  durationMs: number;
}

export interface ChaosReport {
  tool: "HookGuard";
  version: string;
  targetUrl: string;
  scheme: WebhookScheme;
  score: number;
  maxScore: number;
  grade: "A" | "B" | "C" | "D" | "F";
  verdict: "PASS" | "BLOCK";
  exitCode: 0 | 2;
  scenarios: ChaosScenarioOutcome[];
  totalDurationMs: number;
}
