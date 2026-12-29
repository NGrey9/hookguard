// Intentionally vulnerable Express Stripe webhook handler fixture for HookGuard auditing
import crypto from "node:crypto";

export async function handleStripeWebhook(req: any, res: any, db: any) {
  const sig = req.headers["stripe-signature"];
  console.log("Debug webhook secret:", process.env.STRIPE_WEBHOOK_SECRET, req.headers);

  // HG-RAW-001: Re-serializing parsed JSON body instead of raw bytes
  const expected = crypto
    .createHmac("sha256", process.env.STRIPE_WEBHOOK_SECRET || "")
    .update(JSON.stringify(req.body))
    .digest("hex");

  // HG-SIG-001: Non-constant-time comparison (CWE-208)
  if (sig !== expected) {
    return res.status(401).send("Invalid signature");
  }

  // HG-IDM-001: Missing idempotency deduplication before billing DB write
  // HG-RPL-001: Missing timestamp replay-window enforcement
  try {
    await db.insert("orders", { eventId: req.body.id, amount: req.body.amount });
    if (req.body.callback_url) {
      // HG-SSRF-001: Unvalidated user-controlled callback URL
      await fetch(req.body.callback_url, { method: "POST", body: "ok" });
    }
  } catch (err) {}

  return res.status(200).json({ ok: true });
}
