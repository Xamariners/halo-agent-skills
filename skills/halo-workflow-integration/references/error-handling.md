# Error handling

How to handle the responses Halo's APIs return. Generated integration code should treat these correctly — a blanket `except Exception` is wrong because the codes mean different things.

## Status codes

| Code | Meaning | Action |
|---|---|---|
| 200 | Sync v2 success / async-poll success | Save body |
| 201 | Sync v3 success — full rebuild | Save body |
| 202 | Async submit accepted | Save `transactionId`, start polling |
| 204 | Async-poll: still processing | Wait, poll again |
| 206 | Done with issues — partial output | Save body, inspect headers/report. **Not a failure** by default. |
| 400 | Bad request — schema, multipart, body | Surface error to user; don't retry |
| 401 | Auth — token missing/expired | Refresh token and retry once |
| 403 | Auth — role mismatch | Don't retry; user lacks permission |
| 404 | Path or transaction not found | Don't retry |
| 410 | Async result expired | Resubmit if needed |
| 415 | Unsupported Content-Type | Fix Content-Type header |
| 429 | Rate limited | Back off and retry |
| 500/502/503 | Server-side | Retry with exponential backoff (max 3) |

## Error response body

The body shape depends on which Halo controller answered. Three shapes exist in the wild — always lowercase outer keys, and never assume Title-case:

**1. Structured (CDR endpoints: `/api/v3/cdr-file`, `/api/v3/cdr`, async variants).** Each error is an object with `errorCode` + `errorDescription`:

```json
{
  "errors": [
    { "errorCode": 4001, "errorDescription": "Invalid file format" }
  ]
}
```

**2. Flat strings + top-level code (validate-xml, ICAP profiles, some 5xx).** `errors` is an array of strings; the numeric code is a sibling field:

```json
{
  "errors": ["Value cannot be null. (Parameter 'content')"],
  "code": 5000
}
```

**3. Bare array (policy management endpoints: `/api/v1/policies/*`, etc.).** No wrapper object — just a JSON array of strings:

```json
["Policy name should only contain letters and numbers"]
```

When parsing in code, accept all three:

```python
def parse_halo_errors(resp):
    try:
        body = resp.json()
    except ValueError:
        return [{"message": resp.text}]
    if isinstance(body, list):                    # shape 3
        return [{"message": m} for m in body]
    errs = body.get("errors", [])
    code = body.get("code")
    return [
        ({"message": e} if isinstance(e, str) else {"code": e.get("errorCode"), "message": e.get("errorDescription")})
        for e in errs
    ] + ([{"code": code, "message": None}] if code and not any(e.get("code") for e in errs if isinstance(e, dict)) else [])
```

Numeric codes (where present) are Glasswall-defined and stable across releases. Descriptions are human-readable but wording may change.

For 400s, the description usually names the offending field. For 500s, it's a generic message and the support route is the `x-processing-id` from the response headers.

## Important headers to log

Always log these for any non-2xx response — they're what Glasswall support will ask for:

- `processing-id` — Halo's internal correlation ID for the request
- `x-session-id` — your correlation ID (if you sent one)
- `x-transaction-id` — for async submissions

Plus the response status, the URL, and a redacted version of the request headers.

## Retry policy

- **401** — refresh auth, retry once. Don't loop.
- **429** — back off 1s, 2s, 5s, 10s, 30s, give up. Honour `Retry-After` if present.
- **500/502/503** — exponential back-off, max 3 attempts.
- **Network errors / timeouts** — back-off, max 3 attempts, but raise the cap when sending large files (the timeout might be transit time, not Halo).
- **Don't retry** 400, 403, 404, 410, 415 — they're deterministic, retrying just wastes calls.

## 206 partial — handling guidance

A 206 means Halo successfully rebuilt some content but couldn't fully sanitise everything (or rebuilt with deviations from the requested policy). The body is the rebuilt zip / file. The analysis report inside the zip explains what was dropped or flagged.

Most integrations should:

- Treat 206 as a successful response by default
- Optionally surface the analysis report to a security review queue
- Only fail closed (treat as block) if the user has explicitly opted into strict mode

For strict / high-assurance pipelines (e.g. regulated environments), generate code that fails closed on 206. Document the choice in a comment.

## Code-pattern in Python

```python
def call_halo(...):
    last_exc = None
    for attempt in range(3):
        try:
            r = requests.post(url, ...)
        except requests.RequestException as e:
            last_exc = e
            time.sleep(2 ** attempt)
            continue

        if r.status_code in (200, 201):
            return r          # full success
        if r.status_code == 206:
            return r          # partial success — caller decides
        if r.status_code == 401 and attempt == 0:
            refresh_token()
            continue
        if r.status_code == 429:
            time.sleep(int(r.headers.get("Retry-After", 2 ** attempt)))
            continue
        if 500 <= r.status_code < 600:
            time.sleep(2 ** attempt)
            continue
        # 400, 403, 404, 410, 415 — don't retry
        r.raise_for_status()

    if last_exc:
        raise last_exc
    raise RuntimeError(f"Halo failed after retries: {r.status_code}")
```

Adapt to the user's preferred error-handling style (exceptions, Result types, callback). The pattern is what matters — distinguish retriable from non-retriable, refresh auth once, honour `Retry-After`.
