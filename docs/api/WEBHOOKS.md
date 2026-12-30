# EP Webhooks

Real-time event notifications delivered to your endpoints via signed HTTP POST requests.

## Overview

The EP Webhooks system lets tenants register HTTPS endpoints to receive event notifications as they occur. Each delivery is signed with HMAC-SHA256 so you can verify authenticity, and a failed delivery is sent again (see [Retry Policy](#retry-policy)).

## Registering an Endpoint

```
POST /api/cloud/webhooks
Authorization: Bearer ep_live_...

{
  "url": "https://example.com/webhooks/ep",
  "events": ["signoff.challenge.notification_requested"]
}
```

The response includes a `secret` field (format: `whsec_...`). **Store this immediately** — it is only shown once and is required to verify webhook signatures.

```json
{
  "endpoint": {
    "endpoint_id": "a1b2c3d4-...",
    "url": "https://example.com/webhooks/ep",
    "events": ["signoff.challenge.notification_requested"],
    "status": "active"
  },
  "secret": "whsec_abc123..."
}
```

## Managing Endpoints

| Method | Route | Description |
|--------|-------|-------------|
| `GET` | `/api/cloud/webhooks` | List all endpoints |
| `POST` | `/api/cloud/webhooks` | Create endpoint |
| `GET` | `/api/cloud/webhooks/:id` | Get endpoint details |
| `PUT` | `/api/cloud/webhooks/:id` | Update endpoint |
| `DELETE` | `/api/cloud/webhooks/:id` | Remove endpoint |
| `POST` | `/api/cloud/webhooks/:id/test` | Send test delivery |
| `GET` | `/api/cloud/webhooks/:id/deliveries` | List deliveries |

### Updating an Endpoint

You can update the URL, subscribed events, or status:

```
PUT /api/cloud/webhooks/:endpoint_id
Authorization: Bearer ep_live_...

{
  "url": "https://new-url.example.com/webhook",
  "events": ["signoff.*"],
  "status": "paused"
}
```

Endpoint status values: `active`, `paused`, `disabled`.

## Available Event Types

| Event Type | Description |
|------------|-------------|
| `signoff.challenge.notification_requested` | A reminder for an open signoff challenge was requested with `POST /api/cloud/signoff/notify` |
| `webhook.test` | Test event (sent via the test endpoint, whatever the endpoint subscribes to) |

No other event is sent yet. Registration does not check event names, so an endpoint can subscribe to a name that is never sent. `*` subscribes to every event, and `signoff.*` to every event that begins with `signoff.`.

## Signature Verification

Every webhook delivery includes these headers:

| Header | Description |
|--------|-------------|
| `X-EP-Signature` | HMAC-SHA256 hex digest |
| `X-EP-Timestamp` | Unix timestamp (seconds) of signing |
| `X-EP-Event` | The event type |
| `X-EP-Delivery` | Delivery ID, the same in every attempt of one delivery |

The signature is computed as:

```
HMAC-SHA256(secret, timestamp + "." + JSON.stringify(payload))
```

It covers the timestamp and the body, not the `X-EP-Event` and `X-EP-Delivery` headers.

### Verification Example (JavaScript / Node.js)

```javascript
const crypto = require('crypto');

function verifyWebhook(secret, signature, timestamp, body) {
  // Reject old timestamps (e.g. > 5 minutes) to prevent replay attacks
  const age = Math.floor(Date.now() / 1000) - parseInt(timestamp, 10);
  if (age > 300) {
    throw new Error('Webhook timestamp too old — possible replay attack');
  }

  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${body}`)
    .digest('hex');

  // Use timing-safe comparison
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
    throw new Error('Invalid webhook signature');
  }

  return JSON.parse(body);
}

// Express middleware example
app.post('/webhooks/ep', express.raw({ type: 'application/json' }), (req, res) => {
  try {
    const payload = verifyWebhook(
      process.env.EP_WEBHOOK_SECRET,
      req.headers['x-ep-signature'],
      req.headers['x-ep-timestamp'],
      req.body.toString(),
    );
    console.log('Verified event:', payload);
    res.status(200).send('OK');
  } catch (err) {
    console.error('Webhook verification failed:', err.message);
    res.status(400).send('Invalid signature');
  }
});
```

### Verification Example (Python)

```python
import hmac
import hashlib
import time
import json

def verify_webhook(secret: str, signature: str, timestamp: str, body: str) -> dict:
    # Reject old timestamps (> 5 minutes)
    age = int(time.time()) - int(timestamp)
    if age > 300:
        raise ValueError("Webhook timestamp too old - possible replay attack")

    expected = hmac.new(
        secret.encode(),
        f"{timestamp}.{body}".encode(),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(signature, expected):
        raise ValueError("Invalid webhook signature")

    return json.loads(body)

# Flask example
@app.route("/webhooks/ep", methods=["POST"])
def handle_webhook():
    try:
        payload = verify_webhook(
            secret=os.environ["EP_WEBHOOK_SECRET"],
            signature=request.headers["X-EP-Signature"],
            timestamp=request.headers["X-EP-Timestamp"],
            body=request.get_data(as_text=True),
        )
        print(f"Verified event: {payload}")
        return "OK", 200
    except ValueError as e:
        print(f"Webhook verification failed: {e}")
        return "Invalid signature", 400
```

## Retry Policy

An attempt is considered failed if:
- The endpoint returns a non-2xx status code
- No status arrives within 15 seconds
- A network error occurs

A failed delivery is sent again, up to five times:

| Retry | Earliest time after the failed attempt |
|-------|-------------|
| 1 | 1 minute |
| 2 | 5 minutes |
| 3 | 30 minutes |
| 4 | 2 hours |
| 5 | 12 hours |

A scheduled job sends the retries. It runs every five minutes, so a retry can come a few minutes later than the table says, and later still when many deliveries wait for an endpoint that answers slowly. The last one comes about 15 hours after the first attempt. If it fails too, the delivery is marked as permanently `failed`.

A delivery is also marked `failed`, without another attempt, when:
- The endpoint is not `active` when a retry is due
- The delivery is more than 24 hours old

Every attempt carries the same `X-EP-Delivery` value and the same body. The timestamp and the signature are new. An event can arrive twice, for example when your endpoint accepted it but its answer got lost: remember the `X-EP-Delivery` values you have processed, and answer a repeat with a 2xx status.

On your own deployment, retries need the scheduled job `/api/cron/webhook-retry` (see [Cron Jobs](../operations/DEPLOYMENT.md#cron-jobs)).

## Failure Handling

An endpoint that stays down is automatically **disabled**. All of this must be true:

- An event has not arrived for more than 24 hours, and no delivery has succeeded since it was created.
- At least **10 attempts in a row** have failed. Retries count, and a success sets the count back to zero.
- A delivery runs out of retries: its last attempt fails, or an attempt fails after the time that all retries take (14 hours 36 minutes).

An outage of a few hours therefore does not disable your endpoint, and the deliveries that wait for it get their retries.

A disabled endpoint gets no new events, and a delivery that waits for it is marked `failed` when its retry is due. Re-enable the endpoint before that to keep the delivery.

To re-enable a disabled endpoint:

```
PUT /api/cloud/webhooks/:endpoint_id
Authorization: Bearer ep_live_...

{ "status": "active" }
```

Re-enabling resets the failure counter to zero.

## Testing

Use the test endpoint to verify your integration:

```
POST /api/cloud/webhooks/:endpoint_id/test
Authorization: Bearer ep_live_...
```

This sends a `webhook.test` event with a test payload to your endpoint and returns the delivery result. A failed test is retried like any other delivery, so you can use it to see how your receiver handles a repeat.

## Viewing Delivery History

```
GET /api/cloud/webhooks/:endpoint_id/deliveries?limit=20&status=failed
Authorization: Bearer ep_live_...
```

Query parameters:
- `limit` — Maximum results (default: 50, max: 200)
- `status` — Filter by status:
  - `pending`: the first attempt is under way
  - `retrying`: an attempt failed, and the next one is due at `next_retry_at`
  - `delivered`: your endpoint returned a 2xx status
  - `failed`: given up, not sent again

`attempts` counts the attempts so far. `response_status` and `response_body` show the last answer, or the error if there was none.

## Best Practices

1. **Always verify signatures** — Use the HMAC signature and timestamp to authenticate deliveries.
2. **Respond quickly** — Return a 2xx status within 15 seconds. Process events asynchronously if needed.
3. **Handle duplicates** — Use the `X-EP-Delivery` header to deduplicate. The same event may be delivered more than once during retries.
4. **Use a public HTTPS address** — `http://` URLs and private or internal addresses are refused, also for development.
5. **Monitor your endpoint** — Check delivery history regularly and address failures before auto-disable kicks in. Nothing notifies you when a delivery is given up or an endpoint is disabled.
