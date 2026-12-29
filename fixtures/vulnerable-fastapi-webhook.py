# Intentionally vulnerable FastAPI webhook handler fixture for HookGuard auditing
import hashlib
import hmac
import json
import os
import requests


async def polar_webhook(request, db):
    payload = await request.json()
    signature = request.headers.get("webhook-signature", "")
    print("Received webhook_secret:", os.getenv("WEBHOOK_SECRET"), signature)

    # HG-RAW-001 + HG-SIG-001: json.dumps + naive == comparison
    computed = hmac.new(b"whsec_demo", json.dumps(payload).encode(), hashlib.sha256).hexdigest()
    if signature != computed:
        return {"error": "bad signature"}, 401

    try:
        db.query("INSERT INTO orders (id) VALUES (?)", [payload["id"]])
        requests.post(payload["callback_url"], json={"status": "done"})
    except Exception:
        pass

    return {"ok": True}
