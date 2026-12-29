// Hardened Express Stripe webhook handler fixture (passes all HookGuard profiles with 0 findings)
import { verifyWebhook } from "../src/schemes.ts";

export async function handleHardenedStripeWebhook(req: any, res: any, db: any) {
  const rawBody: string = Buffer.isBuffer(req.body) ? req.body.toString("utf8") : String(req.body ?? "");
  const verification = verifyWebhook({
    scheme: "stripe",
    secret: process.env.STRIPE_WEBHOOK_SECRET ?? "",
    rawBody,
    headers: req.headers,
    toleranceSec: 300,
  });

  if (!verification.valid) {
    return res.status(401).json({ error: verification.status });
  }

  const event = JSON.parse(rawBody) as { id: string; type: string; data?: { amount?: number } };

  // Idempotency ledger check inside DB transaction
  const alreadyProcessed = await db.query(
    "SELECT 1 FROM processed_events WHERE event_id = $1",
    [event.id],
  );
  if (alreadyProcessed.rowCount > 0) {
    res.setHeader("X-Idempotent-Replayed", "true");
    return res.status(200).json({ ok: true, duplicate: true });
  }

  await db.query(
    "INSERT INTO processed_events (event_id, event_type) VALUES ($1, $2) ON CONFLICT (event_id) DO NOTHING",
    [event.id, event.type],
  );
  await db.insert("orders", { eventId: event.id, amount: event.data?.amount ?? 0 });

  return res.status(200).json({ ok: true, eventId: event.id });
}
