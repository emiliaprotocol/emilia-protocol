# EP Overload Behavior

**Status:** Production
**Date:** 2026-12-30

The application does not limit how many requests it handles at once, and it
never returns `503` because it is busy. Rate limits bound the load from each
client. Beyond that, the host decides how many function instances run. When
requests arrive faster than the instances and the database can serve them, they
get slower, and one that takes too long ends with an error from the host.

Trust Desk is the one exception. Each instance reads `.xlsx`, `.xls`, `.pdf` and
`.docx` files one after the other. A file that waits more than 10 seconds goes to
a reviewer, and `POST /api/trust-desk/triage` returns `415`.

---

## Rate limits

`middleware.ts` puts almost every API route in a category. `RATE_LIMITS` in
`lib/rate-limit.ts` sets how many requests one client IP address may make per
category and time window. A request over the limit is refused before the route
runs:

```http
HTTP/1.1 429 Too Many Requests
X-RateLimit-Limit: 60
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 42
Retry-After: 42
Content-Type: application/json

{
  "error": "Rate limit exceeded",
  "limit": 60,
  "window_seconds": 60,
  "retry_after": 42
}
```

On a host other than Vercel, set `EP_TRUSTED_CLIENT_IP_HEADER` to the header in
which your proxy passes the client address. Without it, all clients share one
limit.

If the store that counts requests is unreachable, almost every write route
returns `503` rather than run without a limit. The time to wait is only in the
body; there is no `Retry-After` header:

```json
{
  "error": "Service temporarily unavailable — rate limiting backend offline",
  "retry_after": 60
}
```

---

## What holds under any load

- A handshake is created with its parties, binding and events in one database
  transaction. It exists completely or not at all.
- A handshake and a signoff can each be consumed only once. Unique constraints
  in the database enforce this.
- Authentication and rate limits are not skipped.

---

## Client guidance

1. On `429`, wait the number of seconds in `Retry-After`.
2. On `503`, wait the number of seconds in `retry_after`.
3. After a timeout or a lost connection, the request may still have succeeded.
   Send `POST /api/handshake` again with the same `idempotency_key`: it returns
   the existing handshake and does not create a second one.

---

## The former overload guard

From 28 March to 7 April 2026, `POST /api/handshake` refused more than 50
requests at a time with `503` and `Retry-After: 2`. Each function instance
counted only its own requests, so this did not protect the service as a whole,
and it was removed. The load tests in [PERFORMANCE_PROOF.md](PERFORMANCE_PROOF.md)
and [OPERATING_ENVELOPE.md](OPERATING_ENVELOPE.md) were made while it was there.
